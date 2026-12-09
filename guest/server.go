package visor

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maximumRefBytes            = 512
	maximumSafeEpoch           = uint64(9_007_199_254_740_991)
	maximumFramesPerConnection = 64
	maximumConcurrentClients   = 32
	maximumConcurrentStreams   = 256
	connectionDeadline         = 5 * time.Second
	firstFrameDeadline         = 60 * time.Second
)

var (
	errInvalidConfiguration = errors.New("invalid_configuration")
	errInvalidFrame         = errors.New("invalid_frame")
	errFrameTooLarge        = errors.New("frame_too_large")
	errFrameTruncated       = errors.New("frame_truncated")
	errForeignLease         = errors.New("foreign_lease")
	errStaleEpoch           = errors.New("stale_epoch")
	errFutureEpoch          = errors.New("future_epoch")
	errTokenHashNotRotated  = errors.New("token_hash_not_rotated")
	errMissingFence         = errors.New("missing_fence")
	errPrivateState         = errors.New("private_state_refused")
	errPersistence          = errors.New("persistence_failed")
	errPersistenceUncertain = errors.New("persistence_uncertain")
	errConnectionLimit      = errors.New("connection_limit")
	errCapacity             = errors.New("capacity_refused")
	errListenerClosed       = errors.New("listener_closed")
)

const maximumRefusalReasonBytes = 1024

type refusalError struct {
	code   error
	reason string
}

func (refusal *refusalError) Error() string {
	return refusal.code.Error() + ": " + refusal.reason
}

func (refusal *refusalError) Unwrap() error {
	return refusal.code
}

func refusedBecause(code error, format string, arguments ...any) error {
	return &refusalError{code: code, reason: fmt.Sprintf(format, arguments...)}
}

func refusalReason(err error) string {
	var refusal *refusalError
	if errors.As(err, &refusal) {
		return refusal.reason
	}
	return ""
}

type execRefusal struct {
	Protocol  string `json:"protocol"`
	CommandID string `json:"commandId,omitempty"`
	Code      string `json:"code"`
	Reason    string `json:"reason"`
}

type frameIdentity struct {
	Protocol  string `json:"protocol"`
	CommandID string `json:"commandId"`
}

func boundedReason(reason string) string {
	if len(reason) <= maximumRefusalReasonBytes {
		return reason
	}
	cut := maximumRefusalReasonBytes
	for cut > 0 && !utf8.RuneStart(reason[cut]) {
		cut--
	}
	return reason[:cut]
}

func refusalFrame(frame []byte, err error) ([]byte, bool) {
	var identity frameIdentity
	_ = json.Unmarshal(frame, &identity)
	if identity.Protocol == "visor.fence.v1" {
		return nil, false
	}
	commandID := identity.CommandID
	if len(commandID) > maximumRefBytes || !utf8.ValidString(commandID) {
		commandID = ""
	}
	reason := refusalReason(err)
	if reason == "" {
		reason = err.Error()
	}
	payload, marshalErr := json.Marshal(execRefusal{Protocol: "visor.refusal.v1", CommandID: commandID, Code: failureCode(err), Reason: boundedReason(reason)})
	if marshalErr != nil {
		return nil, false
	}
	return payload, true
}

func (server *Server) refuse(connection deadlineConnection, frame []byte, err error, config configuration) error {
	payload, answered := refusalFrame(frame, err)
	if !answered {
		return err
	}
	if deadlineErr := connection.SetDeadline(time.Now().Add(connectionDeadline)); deadlineErr != nil {
		return err
	}
	releaseResponse := server.resources.ownBytes(len(payload))
	writeErr := writeFrame(connection, payload, config.maxFrameBytes)
	releaseResponse()
	if writeErr != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s:refused:%s\n", agentNames.Log, failureCode(err))
	return nil
}

type configuration struct {
	statePath     string
	maxFrameBytes uint32
	streaming     bool
	attachedRoot  string
}

type fenceMetadata struct {
	Protocol  string `json:"protocol"`
	LeaseID   string `json:"leaseId"`
	Epoch     uint64 `json:"epoch"`
	TokenHash string `json:"tokenHash"`
}

type execCommand struct {
	Protocol       string `json:"protocol"`
	CommandID      string `json:"commandId"`
	Action         string `json:"action"`
	LeaseID        string `json:"leaseId"`
	Epoch          uint64 `json:"epoch"`
	HostTimeUnixMs *int64 `json:"hostTimeUnixMs,omitempty"`
}

type execResponse struct {
	Protocol         string `json:"protocol"`
	CommandID        string `json:"commandId"`
	LeaseID          string `json:"leaseId"`
	Epoch            uint64 `json:"epoch"`
	Disposition      string `json:"disposition"`
	ExecServerDigest string `json:"execServerDigest,omitempty"`
}

type decodedFrame struct {
	fence     *fenceMetadata
	command   *execCommand
	run       *execRun
	process   *ProcessRequest
	egress    *execEgressRequest
	script    *execScriptRequest
	workspace *execWorkspaceRequest
	port      *execPortRequest
}

type fenceStore interface {
	load() (*fenceMetadata, error)
	save(fenceMetadata) error
}

type resourceAccount struct {
	connections     atomic.Int64
	streams         atomic.Int64
	peakStreams     atomic.Int64
	ownedBytes      atomic.Int64
	peakConnections atomic.Int64
	peakOwnedBytes  atomic.Int64
}

type Server struct {
	mu          sync.RWMutex
	current     *fenceMetadata
	store       fenceStore
	resources   *resourceAccount
	terminal    bool
	carryWork   bool
	runtime     execRuntimeState
	egress      execEgressState
	egressMu    sync.Mutex
	egressByID  map[string]*execEgressState
	ports       execPortState
	scripts     execScriptState
	workspaces  execWorkspaceState
	extension   *Extension
	image       *guestImageConfig
	agentDigest func() string
	flush       func() error
	setClock    func(time.Time) error
	now         func() time.Time
}

type deadlineConnection interface {
	io.Reader
	io.Writer
	io.Closer
	SetDeadline(time.Time) error
}

type connectionListener interface {
	Accept() (deadlineConnection, error)
	Close() error
}

func newExecServer(store fenceStore, resources *resourceAccount) (*Server, error) {
	initial, err := store.load()
	if err != nil {
		return nil, err
	}
	server := &Server{store: store, resources: resources}
	if initial != nil {
		owned := *initial
		server.current = &owned
	}
	return server, nil
}

func (account *resourceAccount) acquireConnection() bool {
	for {
		current := account.connections.Load()
		if current >= maximumConcurrentClients {
			return false
		}
		if account.connections.CompareAndSwap(current, current+1) {
			account.raisePeak(&account.peakConnections, current+1)
			return true
		}
	}
}

func (account *resourceAccount) releaseConnection() {
	account.connections.Add(-1)
}

func (account *resourceAccount) becomeStream() (func(), bool) {
	for {
		current := account.streams.Load()
		if current >= maximumConcurrentStreams {
			return nil, false
		}
		if account.streams.CompareAndSwap(current, current+1) {
			account.raisePeak(&account.peakStreams, current+1)
			account.connections.Add(-1)
			return func() {
				account.connections.Add(1)
				account.streams.Add(-1)
			}, true
		}
	}
}

func (account *resourceAccount) ownBytes(size int) func() {
	current := account.ownedBytes.Add(int64(size))
	account.raisePeak(&account.peakOwnedBytes, current)
	return func() {
		account.ownedBytes.Add(-int64(size))
	}
}

func (account *resourceAccount) raisePeak(target *atomic.Int64, candidate int64) {
	for {
		current := target.Load()
		if candidate <= current || target.CompareAndSwap(current, candidate) {
			return
		}
	}
}

func (server *Server) processDecodedFrame(decoded decodedFrame, maxFrameBytes uint32) ([]byte, error) {
	if decoded.workspace != nil {
		if maxFrameBytes < 65_536 {
			return nil, errFrameTooLarge
		}
		response, err := server.processWorkspace(*decoded.workspace, maxFrameBytes)
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(response)
		if err != nil {
			return nil, errInvalidFrame
		}
		if uint64(len(payload)) > uint64(maxFrameBytes) {
			return nil, errFrameTooLarge
		}
		return payload, nil
	}
	if decoded.port != nil {
		if maxFrameBytes < execEgressFrameBytes {
			return nil, errFrameTooLarge
		}
		response, err := server.processPort(*decoded.port)
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(response)
		if err != nil {
			return nil, errInvalidFrame
		}
		if uint64(len(payload)) > uint64(maxFrameBytes) {
			return nil, errFrameTooLarge
		}
		return payload, nil
	}
	if decoded.egress != nil {
		if maxFrameBytes < execEgressFrameBytes {
			return nil, errFrameTooLarge
		}
		response, err := server.processEgress(*decoded.egress)
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(response)
		if err != nil {
			return nil, errInvalidFrame
		}
		if uint64(len(payload)) > uint64(maxFrameBytes) {
			return nil, errFrameTooLarge
		}
		return payload, nil
	}
	if decoded.script != nil {
		if maxFrameBytes < 65_536 {
			return nil, errFrameTooLarge
		}
		response, err := server.processScript(*decoded.script, server.egress.processEnvironment(decoded.script.LeaseID, decoded.script.Epoch))
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(response)
		if err != nil {
			return nil, errInvalidFrame
		}
		if uint64(len(payload)) > uint64(maxFrameBytes) {
			return nil, errFrameTooLarge
		}
		return payload, nil
	}
	if decoded.process != nil {
		if maxFrameBytes < 65_536 {
			return nil, errFrameTooLarge
		}
		response, err := server.processRuntime(*decoded.process)
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(response)
		if err != nil {
			return nil, errInvalidFrame
		}
		if uint64(len(payload)) > uint64(maxFrameBytes) {
			return nil, errFrameTooLarge
		}
		return payload, nil
	}
	if decoded.fence != nil {
		if err := server.installFence(*decoded.fence); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if decoded.run != nil {
		response, err := server.executeRunCommand(context.Background(), *decoded.run, maxFrameBytes)
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(response)
		if err != nil {
			return nil, errInvalidFrame
		}
		if len(payload) == 0 || uint64(len(payload)) > uint64(maxFrameBytes) {
			return nil, errFrameTooLarge
		}
		return payload, nil
	}
	if decoded.command == nil {
		return nil, errInvalidFrame
	}
	action, extended := server.extension.action(decoded.command.Action)
	if extended && !action.Fenced {
		if action.Run != nil {
			action.Run(server)
		}
		payload, err := json.Marshal(execResponse{
			Protocol:    "visor.response.v1",
			CommandID:   decoded.command.CommandID,
			LeaseID:     decoded.command.LeaseID,
			Epoch:       decoded.command.Epoch,
			Disposition: "accepted",
		})
		if err != nil {
			return nil, errInvalidFrame
		}
		return payload, nil
	}
	response, err := server.authorize(*decoded.command)
	if err != nil {
		return nil, err
	}
	if extended && action.Run != nil {
		action.Run(server)
	}
	if decoded.command.HostTimeUnixMs != nil {
		server.synchronizeClock(*decoded.command.HostTimeUnixMs)
	}
	if decoded.command.Action == "quiesce" {
		server.runtime.verifyInstalled()
		if server.flush != nil {
			if err := server.flush(); err != nil {
				return nil, errPersistence
			}
		}
	}
	payload, err := json.Marshal(response)
	if err != nil {
		return nil, errInvalidFrame
	}
	if len(payload) == 0 || uint64(len(payload)) > uint64(maxFrameBytes) {
		return nil, errFrameTooLarge
	}
	return payload, nil
}

func (server *Server) installFence(next fenceMetadata) error {
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.terminal {
		return errPersistence
	}
	if server.current != nil {
		if next.LeaseID != server.current.LeaseID {
			return errForeignLease
		}
		if next.Epoch <= server.current.Epoch {
			return errStaleEpoch
		}
		if next.TokenHash == server.current.TokenHash {
			return errTokenHashNotRotated
		}
	}
	candidate := next
	previous := server.current
	if err := server.store.save(candidate); err != nil {
		if errors.Is(err, errPersistenceUncertain) {
			server.terminal = true
			server.runtime.mu.Lock()
			server.runtime.stop()
			server.runtime.mu.Unlock()
		}
		return err
	}
	server.current = &candidate
	if server.carryWork && previous != nil {
		server.adoptWork(previous.Epoch, candidate.Epoch)
		return nil
	}
	server.egress.close()
	server.ports.close()
	server.egressMu.Lock()
	for id, state := range server.egressByID {
		state.close()
		delete(server.egressByID, id)
	}
	server.egressMu.Unlock()
	server.scripts.stop()
	server.runtime.mu.Lock()
	carried := server.runtime.handedOverTo(previous, candidate)
	server.runtime.stopAllBut(carried)
	stopped := time.After(2 * time.Second)
	for id, joined := range server.runtime.joined {
		select {
		case <-joined.done:
			delete(server.runtime.joined, id)
		case <-stopped:
			server.terminal = true
			server.runtime.mu.Unlock()
			return errPersistence
		}
	}
	if server.runtime.process != nil && server.runtime.process != carried {
		select {
		case <-server.runtime.process.done:
			server.runtime.process = nil
		case <-stopped:
			server.terminal = true
			server.runtime.mu.Unlock()
			return errPersistence
		}
	}
	server.runtime.mu.Unlock()
	server.workspaces.closeDeferred()
	return nil
}

func (server *Server) adoptWork(from uint64, to uint64) {
	server.egress.keepWhileAway()
	server.ports.close()
	server.egressMu.Lock()
	for _, state := range server.egressByID {
		state.keepWhileAway()
	}
	server.egressMu.Unlock()
	server.scripts.adopt(from, to)
	server.runtime.mu.Lock()
	server.runtime.adopt(from, to)
	server.runtime.mu.Unlock()
}

func (server *Server) authorize(command execCommand) (execResponse, error) {
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.terminal {
		return execResponse{}, errPersistence
	}
	if server.current == nil {
		return execResponse{}, errMissingFence
	}
	if command.LeaseID != server.current.LeaseID {
		return execResponse{}, errForeignLease
	}
	if command.Epoch < server.current.Epoch {
		return execResponse{}, errStaleEpoch
	}
	if command.Epoch > server.current.Epoch {
		return execResponse{}, errFutureEpoch
	}
	response := execResponse{
		Protocol:    "visor.response.v1",
		CommandID:   command.CommandID,
		LeaseID:     server.current.LeaseID,
		Epoch:       server.current.Epoch,
		Disposition: "accepted",
	}
	if server.agentDigest != nil && (command.Action == "admit" || command.Action == "wake") {
		response.ExecServerDigest = server.agentDigest()
	}
	return response, nil
}

func (server *Server) snapshot() *fenceMetadata {
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.current == nil {
		return nil
	}
	copy := *server.current
	return &copy
}

func decodeBoundaryFrame(frame []byte, extension *Extension) (decodedFrame, error) {
	fields, err := decodeStrictObject(frame)
	if err != nil {
		return decodedFrame{}, err
	}
	protocol, err := decodeString(fields["protocol"])
	if err != nil {
		return decodedFrame{}, errInvalidFrame
	}
	switch protocol {
	case "visor.workspace.v1":
		request, err := decodeWorkspace(fields)
		if err != nil {
			return decodedFrame{}, err
		}
		return decodedFrame{workspace: &request}, nil
	case "visor.process.v1":
		if action, err := decodeString(fields["action"]); err == nil && isEgressAction(action) {
			request, err := decodeEgressRequest(fields, action)
			if err != nil {
				return decodedFrame{}, err
			}
			return decodedFrame{egress: &request}, nil
		}
		if action, err := decodeString(fields["action"]); err == nil && isScriptAction(action) {
			request, err := decodeScriptRequest(fields, action)
			if err != nil {
				return decodedFrame{}, err
			}
			return decodedFrame{script: &request}, nil
		}
		request, err := decodeProcess(fields, extension.spawnHook())
		if err != nil {
			return decodedFrame{}, err
		}
		return decodedFrame{process: &request}, nil
	case execPortProtocol:
		request, err := decodePortRequest(fields)
		if err != nil {
			return decodedFrame{}, err
		}
		return decodedFrame{port: &request}, nil
	case "visor.fence.v1":
		metadata, err := decodeFence(fields)
		if err != nil {
			return decodedFrame{}, err
		}
		return decodedFrame{fence: &metadata}, nil
	case "visor.command.v1":
		command, err := decodeCommand(fields, extension)
		if err != nil {
			return decodedFrame{}, err
		}
		return decodedFrame{command: &command}, nil
	case "visor.exec.v1":
		request, err := decodeRun(fields)
		if err != nil {
			return decodedFrame{}, err
		}
		return decodedFrame{run: &request}, nil
	default:
		return decodedFrame{}, errInvalidFrame
	}
}

func decodeStrictObject(frame []byte) (map[string]json.RawMessage, error) {
	if len(frame) == 0 || !utf8.Valid(frame) {
		return nil, errInvalidFrame
	}
	decoder := json.NewDecoder(bytes.NewReader(frame))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errInvalidFrame
	}
	fields := make(map[string]json.RawMessage, 5)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, errInvalidFrame
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, errInvalidFrame
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, errInvalidFrame
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, errInvalidFrame
		}
		fields[key] = raw
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') {
		return nil, errInvalidFrame
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errInvalidFrame
	}
	return fields, nil
}

func decodeFence(fields map[string]json.RawMessage) (fenceMetadata, error) {
	if !exactKeys(fields, "protocol", "leaseId", "epoch", "tokenHash") {
		return fenceMetadata{}, errInvalidFrame
	}
	protocol, err := decodeString(fields["protocol"])
	if err != nil || protocol != "visor.fence.v1" {
		return fenceMetadata{}, errInvalidFrame
	}
	leaseID, err := decodeReference(fields["leaseId"])
	if err != nil {
		return fenceMetadata{}, err
	}
	epoch, err := decodeEpoch(fields["epoch"])
	if err != nil {
		return fenceMetadata{}, err
	}
	tokenHash, err := decodeString(fields["tokenHash"])
	if err != nil || !validTokenHash(tokenHash) {
		return fenceMetadata{}, errInvalidFrame
	}
	return fenceMetadata{Protocol: protocol, LeaseID: leaseID, Epoch: epoch, TokenHash: tokenHash}, nil
}

func decodeCommand(fields map[string]json.RawMessage, extension *Extension) (execCommand, error) {
	_, timed := fields["hostTimeUnixMs"]
	if timed {
		if !exactKeys(fields, "protocol", "commandId", "action", "leaseId", "epoch", "hostTimeUnixMs") {
			return execCommand{}, errInvalidFrame
		}
	} else if !exactKeys(fields, "protocol", "commandId", "action", "leaseId", "epoch") {
		return execCommand{}, errInvalidFrame
	}
	protocol, err := decodeString(fields["protocol"])
	if err != nil || protocol != "visor.command.v1" {
		return execCommand{}, errInvalidFrame
	}
	commandID, err := decodeReference(fields["commandId"])
	if err != nil {
		return execCommand{}, err
	}
	action, err := decodeString(fields["action"])
	if err != nil || !validAction(action, extension) {
		return execCommand{}, errInvalidFrame
	}
	leaseID, err := decodeReference(fields["leaseId"])
	if err != nil {
		return execCommand{}, err
	}
	epoch, err := decodeEpoch(fields["epoch"])
	if err != nil {
		return execCommand{}, err
	}
	command := execCommand{Protocol: protocol, CommandID: commandID, Action: action, LeaseID: leaseID, Epoch: epoch}
	if timed {
		if action != "admit" && action != "wake" {
			return execCommand{}, errInvalidFrame
		}
		hostTime, err := decodeEpoch(fields["hostTimeUnixMs"])
		if err != nil {
			return execCommand{}, err
		}
		value := int64(hostTime)
		command.HostTimeUnixMs = &value
	}
	return command, nil
}

const maximumGuestClockSkew = time.Second

func (server *Server) synchronizeClock(hostTimeUnixMs int64) {
	if server.setClock == nil {
		return
	}
	now := time.Now
	if server.now != nil {
		now = server.now
	}
	host := time.UnixMilli(hostTimeUnixMs)
	skew := now().Sub(host)
	if skew <= maximumGuestClockSkew && skew >= -maximumGuestClockSkew {
		return
	}
	if err := server.setClock(host); err != nil {
		fmt.Fprintf(os.Stderr, "%s:clock:%s\n", agentNames.Log, failureCode(err))
	}
}

func exactKeys(fields map[string]json.RawMessage, expected ...string) bool {
	if len(fields) != len(expected) {
		return false
	}
	for _, key := range expected {
		if _, present := fields[key]; !present {
			return false
		}
	}
	return true
}

func decodeString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", errInvalidFrame
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var value string
	if err := decoder.Decode(&value); err != nil {
		return "", errInvalidFrame
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", errInvalidFrame
	}
	return value, nil
}

func decodeReference(raw json.RawMessage) (string, error) {
	value, err := decodeString(raw)
	if err != nil || len(value) == 0 || len(value) > maximumRefBytes || value != strings.TrimSpace(value) {
		return "", errInvalidFrame
	}
	return value, nil
}

func decodeEpoch(raw json.RawMessage) (uint64, error) {
	if len(raw) == 0 {
		return 0, errInvalidFrame
	}
	for _, character := range raw {
		if character < '0' || character > '9' {
			return 0, errInvalidFrame
		}
	}
	epoch, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || epoch == 0 || epoch > maximumSafeEpoch {
		return 0, errInvalidFrame
	}
	return epoch, nil
}

func validTokenHash(value string) bool {
	if len(value) != 71 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	for _, character := range value[7:] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func coreAction(value string) bool {
	switch value {
	case "admit", "wake", "quiesce", "sample", "release":
		return true
	default:
		return false
	}
}

func validAction(value string, extension *Extension) bool {
	if coreAction(value) {
		return true
	}
	_, extended := extension.action(value)
	return extended
}

func readFrame(reader io.Reader, maximum uint32, resources *resourceAccount) ([]byte, func(), error) {
	var header [4]byte
	read, err := io.ReadFull(reader, header[:])
	if errors.Is(err, io.EOF) && read == 0 {
		return nil, nil, io.EOF
	}
	if err != nil {
		return nil, nil, errFrameTruncated
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 {
		return nil, nil, errInvalidFrame
	}
	if length > maximum {
		return nil, nil, errFrameTooLarge
	}
	frame := make([]byte, int(length))
	release := resources.ownBytes(len(frame))
	if _, err := io.ReadFull(reader, frame); err != nil {
		release()
		return nil, nil, errFrameTruncated
	}
	return frame, release, nil
}

func writeFrame(writer io.Writer, payload []byte, maximum uint32) error {
	if len(payload) == 0 {
		return errInvalidFrame
	}
	if uint64(len(payload)) > uint64(maximum) {
		return errFrameTooLarge
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if err := writeAll(writer, header[:]); err != nil {
		return errFrameTruncated
	}
	if err := writeAll(writer, payload); err != nil {
		return errFrameTruncated
	}
	return nil
}

func writeAll(writer io.Writer, source []byte) error {
	for len(source) > 0 {
		written, err := writer.Write(source)
		if err != nil {
			return err
		}
		if written <= 0 || written > len(source) {
			return io.ErrShortWrite
		}
		source = source[written:]
	}
	return nil
}

var capacityRefusals = make(chan struct{}, maximumConcurrentClients+maximumConcurrentStreams)

const unreadRefusalDeadline = 50 * time.Millisecond

func answerUnreadAtCapacity(connection deadlineConnection) {
	defer connection.Close()
	payload, answered := refusalFrame(nil, errCapacity)
	if !answered || connection.SetDeadline(time.Now().Add(unreadRefusalDeadline)) != nil {
		return
	}
	_ = writeFrame(connection, payload, uint32(len(payload)))
}

type replayedConnection struct {
	deadlineConnection
	reader io.Reader
}

func (connection replayedConnection) Read(buffer []byte) (int, error) {
	return connection.reader.Read(buffer)
}

func (server *Server) opensStream(frame []byte) bool {
	decoded, err := decodeBoundaryFrame(frame, server.extension)
	return err == nil && decoded.process != nil && decoded.process.Action == "attach"
}

func (server *Server) refuseAtCapacity(connection deadlineConnection, config configuration, leave func()) {
	select {
	case capacityRefusals <- struct{}{}:
	default:
		answerUnreadAtCapacity(connection)
		leave()
		return
	}
	go func() {
		defer leave()
		refusing := true
		defer func() {
			if refusing {
				<-capacityRefusals
			}
		}()
		if connection.SetDeadline(time.Now().Add(time.Second)) != nil {
			_ = connection.Close()
			return
		}
		frame, release, err := readFrame(connection, config.maxFrameBytes, server.resources)
		if err == nil {
			release()
			if config.streaming && server.opensStream(frame) {
				<-capacityRefusals
				refusing = false
				server.resources.connections.Add(1)
				defer server.resources.releaseConnection()
				var header [4]byte
				binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
				replayed := replayedConnection{deadlineConnection: connection, reader: io.MultiReader(bytes.NewReader(append(header[:], frame...)), connection)}
				_ = server.serveAcquiredConnection(replayed, config)
				return
			}
		}
		defer connection.Close()
		payload, answered := refusalFrame(frame, errCapacity)
		if !answered || writeFrame(connection, payload, uint32(len(payload))) != nil {
			return
		}
		if halfCloser, ok := connection.(interface{ CloseWrite() error }); ok && halfCloser.CloseWrite() == nil {
			_, _ = io.Copy(io.Discard, connection)
		}
	}()
}

func (server *Server) serveAcquiredConnection(connection deadlineConnection, config configuration) error {
	defer connection.Close()
	for frameIndex := 0; config.streaming || frameIndex < maximumFramesPerConnection; frameIndex++ {
		deadline := connectionDeadline
		if frameIndex == 0 {
			deadline = firstFrameDeadline
		}
		if err := connection.SetDeadline(time.Now().Add(deadline)); err != nil {
			return errInvalidFrame
		}
		frame, releaseFrame, err := readFrame(connection, config.maxFrameBytes, server.resources)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		decoded, decodeErr := decodeBoundaryFrame(frame, server.extension)
		releaseFrame()
		if decodeErr != nil {
			if err := server.refuse(connection, frame, decodeErr, config); err != nil {
				return err
			}
			continue
		}
		if decoded.process != nil && decoded.process.Action == "attach" {
			if !config.streaming {
				_ = server.refuse(connection, frame, errProcessRefused, config)
				return errProcessRefused
			}
			leaveStream, admitted := server.resources.becomeStream()
			if !admitted {
				_ = server.refuse(connection, frame, errCapacity, config)
				return errCapacity
			}
			defer leaveStream()
			process, generation, attached, err := server.attachProcess(*decoded.process, connection)
			if err != nil {
				_ = server.refuse(connection, frame, err, config)
				return err
			}
			if err := writeFrame(connection, attached, config.maxFrameBytes); err != nil {
				process.stream.lost(generation)
				return err
			}
			return server.streamProcess(connection, process, generation, config.maxFrameBytes)
		}
		response, processErr := server.processDecodedFrame(decoded, config.maxFrameBytes)
		if processErr != nil {
			if err := server.refuse(connection, frame, processErr, config); err != nil {
				return err
			}
			continue
		}
		if response != nil {
			if err := connection.SetDeadline(time.Now().Add(connectionDeadline)); err != nil {
				return errInvalidFrame
			}
			releaseResponse := server.resources.ownBytes(len(response))
			writeErr := writeFrame(connection, response, config.maxFrameBytes)
			releaseResponse()
			if writeErr != nil {
				return writeErr
			}
		}
	}
	return errConnectionLimit
}

type inlineServing interface {
	serveInline(serve func(deadlineConnection) bool)
}

func serveExecServer(ctx context.Context, listener connectionListener, server *Server, config configuration) error {
	var clients sync.WaitGroup
	var active sync.Map
	var admitting sync.Mutex
	stopped := false
	closed := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			active.Range(func(connection any, _ any) bool {
				_ = connection.(deadlineConnection).Close()
				return true
			})
		case <-closed:
		}
	}()
	defer close(closed)
	defer func() {
		_ = listener.Close()
		admitting.Lock()
		stopped = true
		admitting.Unlock()
		clients.Wait()
	}()
	admit := func(connection deadlineConnection) (func(), bool) {
		admitting.Lock()
		defer admitting.Unlock()
		if stopped || ctx.Err() != nil {
			return nil, false
		}
		active.Store(connection, struct{}{})
		clients.Add(1)
		if !server.resources.acquireConnection() {
			server.refuseAtCapacity(connection, config, func() {
				active.Delete(connection)
				clients.Done()
			})
			return nil, true
		}
		return func() {
			defer clients.Done()
			defer active.Delete(connection)
			defer server.resources.releaseConnection()
			if err := server.serveAcquiredConnection(connection, config); err != nil {
				fmt.Fprintf(os.Stderr, "%s:connection:%s\n", agentNames.Log, failureCode(err))
			}
		}, true
	}
	if inline, ok := listener.(inlineServing); ok {
		inline.serveInline(func(connection deadlineConnection) bool {
			serve, admitted := admit(connection)
			if serve != nil {
				serve()
			}
			return admitted
		})
	}
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, errListenerClosed) {
				return nil
			}
			return errListenerClosed
		}
		serve, admitted := admit(connection)
		if !admitted {
			_ = connection.Close()
			return nil
		}
		if serve != nil {
			go serve()
		}
	}
}

func failureCode(err error) string {
	switch {
	case errors.Is(err, syscall.ENOSPC):
		return "disk_full"
	case errors.Is(err, errInvalidConfiguration):
		return "invalid_configuration"
	case errors.Is(err, errInvalidFrame):
		return "invalid_frame"
	case errors.Is(err, errFrameTooLarge):
		return "frame_too_large"
	case errors.Is(err, errFrameTruncated):
		return "frame_truncated"
	case errors.Is(err, errForeignLease):
		return "foreign_lease"
	case errors.Is(err, errStaleEpoch):
		return "stale_epoch"
	case errors.Is(err, errFutureEpoch):
		return "future_epoch"
	case errors.Is(err, errTokenHashNotRotated):
		return "token_hash_not_rotated"
	case errors.Is(err, errMissingFence):
		return "missing_fence"
	case errors.Is(err, errPrivateState):
		return "private_state_refused"
	case errors.Is(err, errPersistence):
		return "persistence_failed"
	case errors.Is(err, errPersistenceUncertain):
		return "persistence_failed"
	case errors.Is(err, errConnectionLimit):
		return "connection_limit"
	case errors.Is(err, errCapacity):
		return "capacity_refused"
	case errors.Is(err, errRunRefused):
		return "exec_refused"
	case errors.Is(err, errEgressRefused):
		return "egress_refused"
	case errors.Is(err, errScriptRefused):
		return "script_refused"
	case errors.Is(err, errProcessRefused):
		return "process_refused"
	case errors.Is(err, errStartUnanswered):
		return "start_unanswered"
	case errors.Is(err, errWorkspaceRefused):
		return "workspace_refused"
	}
	for _, registered := range failureCodes {
		if errors.Is(err, registered.Err) {
			return registered.Code
		}
	}
	return "operation_failed"
}
