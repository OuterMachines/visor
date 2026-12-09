package visor

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	joinControlFrameBytes      = 65_536
	joinDialTimeout            = 10 * time.Second
	joinHelloTimeout           = 20 * time.Second
	joinSilenceLimit           = 35 * time.Second
	joinPingEvery              = 10 * time.Second
	joinReconnectDefault       = 15 * time.Minute
	joinStreamBacklog          = 64
	joinMaximumSpares          = 16
	joinSparePrefix            = "spare:"
	joinSparesRefillCapability = "spares-refill"
)

var (
	errJoinRefused  = errors.New("join_refused")
	errJoinReleased = errors.New("join_released")
	errJoinLost     = errors.New("join_lost")
)

type Identity struct {
	InstanceID string
	Credential string
	PlaceID    string
	Name       string
}

type Retry struct {
	For   time.Duration
	First time.Duration
	Most  time.Duration
}

type Refusal struct {
	Reason string
}

func (refusal *Refusal) Error() string {
	return refusal.Reason
}

func (refusal *Refusal) Unwrap() error {
	return errJoinRefused
}

type Unreachable struct {
	Reason string
}

func (unreachable *Unreachable) Error() string {
	return unreachable.Reason
}

type Released struct {
	Reason string
}

func (released *Released) Error() string {
	return released.Reason
}

func (released *Released) Unwrap() error {
	return errJoinReleased
}

type joinStaleHost struct {
	answered uint64
	accepted uint64
}

func (stale *joinStaleHost) Error() string {
	return fmt.Sprintf("A %s answered at fence epoch %d, below epoch %d this %s already took, so this %s did not take its control session.", agentNames.Host, stale.answered, stale.accepted, agentNames.Machine, agentNames.Machine)
}

func writeJoinFrame(writer io.Writer, value any) error {
	payload, err := json.Marshal(value)
	if err != nil || len(payload) > joinControlFrameBytes {
		return errInvalidFrame
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame, uint32(len(payload)))
	copy(frame[4:], payload)
	return writeAll(writer, frame)
}

func readJoinFrame(reader io.Reader) (map[string]json.RawMessage, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > joinControlFrameBytes {
		return nil, errFrameTooLarge
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, errFrameTruncated
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload, &fields) != nil {
		return nil, errInvalidFrame
	}
	return fields, nil
}

func joinField(fields map[string]json.RawMessage, name string) string {
	var value string
	if raw, present := fields[name]; present {
		_ = json.Unmarshal(raw, &value)
	}
	return value
}

func describeDialFailure(err error) string {
	var verify *tls.CertificateVerificationError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "nothing listens there"
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		return "no answer within " + joinDialTimeout.String()
	case errors.As(err, &verify):
		return "its certificate did not match the token"
	default:
		return err.Error()
	}
}

type joinedStream struct {
	net.Conn
	session uint64
}

func (connection joinedStream) SetDeadline(deadline time.Time) error {
	return connection.Conn.SetWriteDeadline(deadline)
}

type joinStreamListener struct {
	connections chan deadlineConnection
	closed      chan struct{}
	closeOnce   sync.Once
	inline      atomic.Pointer[func(deadlineConnection) bool]
}

func (listener *joinStreamListener) serveInline(serve func(deadlineConnection) bool) {
	listener.inline.Store(&serve)
}

func (listener *joinStreamListener) serveHere(connection deadlineConnection) bool {
	if serve := listener.inline.Load(); serve != nil {
		select {
		case <-listener.closed:
			return false
		default:
		}
		return (*serve)(connection)
	}
	return listener.offer(connection)
}

func newJoinStreamListener() *joinStreamListener {
	return &joinStreamListener{connections: make(chan deadlineConnection, joinStreamBacklog), closed: make(chan struct{})}
}

func (listener *joinStreamListener) Accept() (deadlineConnection, error) {
	select {
	case connection := <-listener.connections:
		return connection, nil
	case <-listener.closed:
		return nil, errListenerClosed
	}
}

func (listener *joinStreamListener) Close() error {
	listener.closeOnce.Do(func() { close(listener.closed) })
	return nil
}

func (listener *joinStreamListener) offer(connection deadlineConnection) bool {
	select {
	case listener.connections <- connection:
		return true
	case <-listener.closed:
		return false
	}
}

type Transport interface {
	Control(ctx context.Context) (net.Conn, error)
	Stream(ctx context.Context, preamble map[string]string) (net.Conn, error)
}

type Link struct {
	transport     Transport
	name          string
	hooks         LinkHooks
	spares        int
	refillsSpares bool
	listener      *joinStreamListener
	identity      Identity
	server        *Server
	mu            sync.Mutex
	session       uint64
	streams       map[*joinedStream]struct{}
	epoch         uint64
	refills       bool
	spareSeq      atomic.Uint64
}

func (link *Link) acceptedEpoch() uint64 {
	accepted := link.epoch
	if fence := link.server.snapshot(); fence != nil && fence.Epoch > accepted {
		accepted = fence.Epoch
	}
	return accepted
}

func (link *Link) beginControl() uint64 {
	link.mu.Lock()
	defer link.mu.Unlock()
	link.session++
	for stream := range link.streams {
		_ = stream.Conn.Close()
		delete(link.streams, stream)
	}
	return link.session
}

func (link *Link) track(stream *joinedStream) bool {
	link.mu.Lock()
	defer link.mu.Unlock()
	if stream.session != link.session {
		return false
	}
	link.streams[stream] = struct{}{}
	return true
}

func (link *Link) forget(stream *joinedStream) {
	link.mu.Lock()
	defer link.mu.Unlock()
	delete(link.streams, stream)
}

type trackedStream struct {
	joinedStream
	link *Link
	once sync.Once
}

func (stream *trackedStream) Close() error {
	stream.once.Do(func() { stream.link.forget(&stream.joinedStream) })
	return stream.joinedStream.Conn.Close()
}

func (link *Link) openStream(ctx context.Context, control uint64, streamID string) {
	connection, err := link.transport.Stream(ctx, map[string]string{"protocol": agentNames.LinkProtocol, "kind": "stream", "instanceId": link.identity.InstanceID, "credential": link.identity.Credential, "streamId": streamID})
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s:join:stream:%s\n", agentNames.Log, err.Error())
		return
	}
	stream := &trackedStream{joinedStream: joinedStream{Conn: connection, session: control}, link: link}
	if !link.track(&stream.joinedStream) {
		_ = connection.Close()
		return
	}
	first := make([]byte, 1)
	read, err := connection.Read(first)
	if err != nil || read == 0 {
		_ = stream.Close()
		return
	}
	link.mu.Lock()
	stream.joinedStream.Conn = &primedConnection{Conn: connection, pending: first[:read]}
	link.mu.Unlock()
	if link.refills && strings.HasPrefix(streamID, joinSparePrefix) {
		go link.openStream(ctx, control, link.nextSpare(control))
	}
	if !link.listener.serveHere(stream) {
		_ = stream.Close()
	}
}

func (link *Link) nextSpare(control uint64) string {
	return fmt.Sprintf("%s%d:%d", joinSparePrefix, control, link.spareSeq.Add(1))
}

func (link *Link) dialRelay(ctx context.Context, relayID string) (net.Conn, error) {
	return link.transport.Stream(ctx, map[string]string{"protocol": agentNames.LinkProtocol, "kind": "relay", "instanceId": link.identity.InstanceID, "credential": link.identity.Credential, "relayId": relayID})
}

type primedConnection struct {
	net.Conn
	pending []byte
}

func (connection *primedConnection) Read(buffer []byte) (int, error) {
	if len(connection.pending) > 0 {
		copied := copy(buffer, connection.pending)
		connection.pending = connection.pending[copied:]
		return copied, nil
	}
	return connection.Conn.Read(buffer)
}

func joinPlatform() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

func joinArchitecture() string {
	if runtime.GOARCH == "amd64" {
		return "x64"
	}
	return runtime.GOARCH
}

func (link *Link) hello(connection net.Conn) error {
	if link.identity.InstanceID == "" {
		if link.hooks.Hello == nil {
			return errInvalidConfiguration
		}
		return writeJoinFrame(connection, link.hooks.Hello())
	}
	fence := link.server.snapshot()
	resume := map[string]any{
		"protocol":    agentNames.LinkProtocol,
		"kind":        "resume",
		"instanceId":  link.identity.InstanceID,
		"credential":  link.identity.Credential,
		"fence":       nil,
		"runtimeRoot": link.server.runtime.root,
		"runtimes":    heldRuntimes(link.server.runtime.root),
	}
	if link.hooks.Resume != nil {
		link.hooks.Resume(resume)
	}
	capabilities := []string{folderReopenCapability, folderTakeOverCapability, processTerminalCapability}
	if link.refillsSpares {
		capabilities = append([]string{joinSparesRefillCapability}, capabilities...)
	}
	resume["capabilities"] = append(slices.Clone(link.hooks.Capabilities), capabilities...)
	if fence != nil {
		resume["fence"] = map[string]any{"leaseId": fence.LeaseID, "epoch": fence.Epoch}
	}
	return writeJoinFrame(connection, resume)
}

func (link *Link) welcome(connection net.Conn) error {
	_ = connection.SetReadDeadline(time.Now().Add(joinHelloTimeout))
	fields, err := readJoinFrame(connection)
	_ = connection.SetReadDeadline(time.Time{})
	if err != nil {
		return &Unreachable{Reason: "The " + agentNames.Host + " closed the connection before it answered the join."}
	}
	kind := joinField(fields, "kind")
	switch kind {
	case "welcome":
		var epoch uint64
		if raw, present := fields["epoch"]; present {
			if decoded, err := decodeEpoch(raw); err == nil {
				epoch = decoded
			}
		}
		if accepted := link.acceptedEpoch(); epoch < accepted {
			return &joinStaleHost{answered: epoch, accepted: accepted}
		}
		link.epoch = epoch
		var spares int
		if raw, present := fields["spares"]; present && json.Unmarshal(raw, &spares) == nil && spares >= 0 && spares <= joinMaximumSpares {
			link.spares = spares
		}
		link.refills = link.refillsSpares && joinField(fields, "refill") == "place"
		if link.hooks.Welcomed != nil {
			link.hooks.Welcomed(fields)
		}
		if link.identity.InstanceID == "" {
			link.identity = Identity{
				InstanceID: joinField(fields, "instanceId"),
				Credential: joinField(fields, "credential"),
				PlaceID:    joinField(fields, "placeId"),
				Name:       joinField(fields, "name"),
			}
			if link.identity.InstanceID == "" || link.identity.Credential == "" {
				return &Refusal{Reason: "The " + agentNames.Host + " answered the join in a shape this exec server cannot read."}
			}
		}
		return nil
	case "refused":
		reason := joinField(fields, "reason")
		if reason == "" {
			reason = "The " + agentNames.Host + " refused the join."
		}
		return &Refusal{Reason: reason}
	default:
		if link.hooks.Answer != nil {
			if handled, err := link.hooks.Answer(kind, fields); handled {
				return err
			}
		}
		return &Refusal{Reason: "The " + agentNames.Host + " answered the join in a shape this exec server cannot read."}
	}
}

func (link *Link) control(parent context.Context, connection net.Conn, control uint64) error {
	ctx, endSession := context.WithCancel(parent)
	defer endSession()
	frames := make(chan map[string]json.RawMessage)
	failed := make(chan error, 1)
	go func() {
		for {
			fields, err := readJoinFrame(connection)
			if err != nil {
				select {
				case failed <- err:
				default:
				}
				return
			}
			select {
			case frames <- fields:
			case <-ctx.Done():
				return
			}
		}
	}()
	var writeMu sync.Mutex
	send := func(value any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = connection.SetWriteDeadline(time.Now().Add(joinSilenceLimit))
		return writeJoinFrame(connection, value)
	}
	for spare := 0; spare < link.spares; spare++ {
		go link.openStream(ctx, control, link.nextSpare(control))
	}
	ping := time.NewTicker(joinPingEvery)
	defer ping.Stop()
	heard := time.Now()
	for {
		select {
		case <-parent.Done():
			_ = send(map[string]string{"kind": "leaving", "reason": context.Cause(parent).Error()})
			return context.Cause(parent)
		case <-failed:
			return errJoinLost
		case <-ping.C:
			if time.Since(heard) > joinSilenceLimit {
				return errJoinLost
			}
			if send(map[string]string{"kind": "ping"}) != nil {
				return errJoinLost
			}
		case fields := <-frames:
			heard = time.Now()
			switch kind := joinField(fields, "kind"); kind {
			case "stream":
				streamID := joinField(fields, "streamId")
				if streamID != "" {
					go link.openStream(ctx, control, streamID)
				}
			case "ping":
				if send(map[string]string{"kind": "pong"}) != nil {
					return errJoinLost
				}
			case "release":
				reason := joinField(fields, "reason")
				if reason == "" {
					reason = "The " + agentNames.Machine + " was released."
				}
				return &Released{Reason: reason}
			case "refused":
				reason := joinField(fields, "reason")
				if reason == "" {
					reason = "The " + agentNames.Host + " refused the join."
				}
				return &Refusal{Reason: reason}
			default:
				if link.hooks.Control != nil {
					link.hooks.Control(kind, fields, send)
				}
			}
		}
	}
}

func (link *Link) connect(ctx context.Context) (net.Conn, error) {
	for {
		connection, err := link.connectOnce(ctx)
		if err == nil || link.hooks.Retry == nil {
			return connection, err
		}
		again, answered := link.hooks.Retry(err)
		if !again {
			return connection, answered
		}
	}
}

func (link *Link) connectOnce(ctx context.Context) (net.Conn, error) {
	connection, err := link.transport.Control(ctx)
	if err != nil {
		return nil, err
	}
	if err := link.hello(connection); err != nil {
		_ = connection.Close()
		return nil, &Unreachable{Reason: "The " + agentNames.Host + " closed the connection before it took the join."}
	}
	if err := link.welcome(connection); err != nil {
		_ = connection.Close()
		return nil, err
	}
	return connection, nil
}

func (link *Link) run(ctx context.Context, connection net.Conn, retry Retry) error {
	for {
		control := link.beginControl()
		linkHost.arrived()
		if link.hooks.Connected != nil {
			link.hooks.Connected(true)
		}
		err := link.control(ctx, connection, control)
		if link.hooks.Connected != nil {
			link.hooks.Connected(false)
		}
		linkHost.left()
		_ = connection.Close()
		var released *Released
		var refusal *Refusal
		if errors.As(err, &refusal) {
			return err
		}
		if errors.As(err, &released) || ctx.Err() != nil {
			if ctx.Err() != nil && !errors.As(err, &released) {
				return context.Cause(ctx)
			}
			return err
		}
		fmt.Fprintln(os.Stderr, link.name+" join: the connection to the "+agentNames.Host+" was lost; this "+agentNames.Machine+" keeps running and reconnects.")
		connection, err = link.reconnect(ctx, retry)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, link.name+" join: reconnected to the "+agentNames.Host+".")
	}
}

func (link *Link) reconnect(ctx context.Context, retry Retry) (net.Conn, error) {
	deadline := time.Now().Add(retry.For)
	wait := retry.First
	told := ""
	for {
		connection, err := link.connect(ctx)
		if err == nil {
			return connection, nil
		}
		var refusal *Refusal
		if errors.As(err, &refusal) {
			return nil, err
		}
		var stale *joinStaleHost
		if errors.As(err, &stale) {
			fmt.Fprintln(os.Stderr, link.name+" join: "+stale.Error())
		}
		var unreachable *Unreachable
		if errors.As(err, &unreachable) && unreachable.Reason != told {
			told = unreachable.Reason
			fmt.Fprintln(os.Stderr, link.name+" join: "+told+" It tries again.")
		}
		if time.Now().After(deadline) {
			return nil, &Unreachable{Reason: fmt.Sprintf("The %s could not be reached for %s, so the %s left %s.", agentNames.Host, retry.For, agentNames.Machine, agentNames.Owner)}
		}
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-time.After(wait):
		}
		wait *= 2
		if wait > retry.Most {
			wait = retry.Most
		}
	}
}
