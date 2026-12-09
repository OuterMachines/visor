package visor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

const (
	guestCommandLineMax = 4_096
	pollOutput          = 0x0004
	guestDialHostCID    = 2
	guestCredentialPort = 10243
	guestRekeyReadFor   = 2 * time.Second
	guestBootDialFor    = 2 * time.Minute
	guestBootReadFor    = 10 * time.Second
)

type vsockTransport struct {
	cid   uint32
	port  uint32
	rekey func(DialCredential)
}

type vsockStream struct {
	file     *os.File
	blocking bool
}

type vsockAddress struct {
	cid  uint32
	port uint32
}

func (address vsockAddress) Network() string { return "vsock" }

func (address vsockAddress) String() string {
	return strconv.FormatUint(uint64(address.cid), 10) + ":" + strconv.FormatUint(uint64(address.port), 10)
}

func guestDialPort() (uint32, bool) {
	file, err := os.Open(guestDialSource())
	if err != nil {
		return 0, false
	}
	defer file.Close()
	buffer := make([]byte, guestCommandLineMax)
	count, _ := file.Read(buffer)
	for _, field := range bytes.Fields(buffer[:count]) {
		value, found := bytes.CutPrefix(field, []byte(agentNames.DialArgument))
		if !found {
			continue
		}
		port, err := strconv.ParseUint(string(value), 10, 32)
		if err != nil || port == 0 {
			return 0, false
		}
		return uint32(port), true
	}
	return 0, false
}

func dialVSOCK(ctx context.Context, cid uint32, port uint32) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	descriptor, err := openVSOCKSocket()
	if err != nil {
		return nil, &Unreachable{Reason: "This VM could not make a socket to its host: " + err.Error() + "."}
	}
	if errno := connectVSOCKAndWait(descriptor, cid, port); errno != 0 {
		_ = syscall.Close(descriptor)
		return nil, &Unreachable{Reason: "This VM's host did not take its connection on port " + strconv.FormatUint(uint64(port), 10) + ": " + errno.Error() + "."}
	}
	if err := syscall.SetNonblock(descriptor, vsockDialPollable); err != nil {
		_ = syscall.Close(descriptor)
		return nil, &Unreachable{Reason: "This VM could not use its connection to its host: " + err.Error() + "."}
	}
	file := os.NewFile(uintptr(descriptor), "agent-vsock-dial")
	if file == nil {
		_ = syscall.Close(descriptor)
		return nil, &Unreachable{Reason: "This VM could not use its connection to its host."}
	}
	return &vsockStream{file: file, blocking: !vsockDialPollable}, nil
}

func connectVSOCKAndWait(descriptor int, cid uint32, port uint32) syscall.Errno {
	errno := connectVSOCK(descriptor, cid, port)
	if errno == 0 {
		return 0
	}
	if errno != syscall.EINPROGRESS && errno != syscall.EINTR && errno != syscall.EALREADY {
		return errno
	}
	for {
		descriptors := []pollDescriptor{{fd: int32(descriptor), events: pollOutput}}
		pollErr := pollVSOCK(descriptors)
		if pollErr == syscall.EINTR || pollErr == syscall.EAGAIN {
			continue
		}
		if pollErr != 0 {
			return pollErr
		}
		if descriptors[0].revents&(pollOutput|pollError|pollHangup|pollInvalid) != 0 {
			break
		}
	}
	pending, err := syscall.GetsockoptInt(descriptor, syscall.SOL_SOCKET, syscall.SO_ERROR)
	if err != nil {
		return syscall.EBADF
	}
	return syscall.Errno(pending)
}

func (stream *vsockStream) Read(destination []byte) (int, error) {
	count, err := stream.file.Read(destination)
	return count, stream.timedOut(err)
}

func (stream *vsockStream) Write(source []byte) (int, error) {
	count, err := stream.file.Write(source)
	return count, stream.timedOut(err)
}

func (stream *vsockStream) timedOut(err error) error {
	if stream.blocking && errors.Is(err, syscall.EAGAIN) {
		return os.ErrDeadlineExceeded
	}
	return err
}

func (stream *vsockStream) Close() error {
	_ = stream.shutdown(syscall.SHUT_RDWR)
	return stream.file.Close()
}

func (stream *vsockStream) CloseWrite() error {
	return stream.shutdown(syscall.SHUT_WR)
}

func (stream *vsockStream) shutdown(how int) error {
	raw, err := stream.file.SyscallConn()
	if err != nil {
		return err
	}
	var shutdownErr error
	if err := raw.Control(func(fd uintptr) { shutdownErr = syscall.Shutdown(int(fd), how) }); err != nil {
		return err
	}
	return shutdownErr
}

func (stream *vsockStream) LocalAddr() net.Addr { return vsockAddress{} }

func (stream *vsockStream) RemoteAddr() net.Addr { return vsockAddress{cid: guestDialHostCID} }

func (stream *vsockStream) SetDeadline(deadline time.Time) error {
	if stream.blocking {
		return stream.timeouts(deadline, syscall.SO_RCVTIMEO, syscall.SO_SNDTIMEO)
	}
	return stream.file.SetDeadline(deadline)
}

func (stream *vsockStream) SetReadDeadline(deadline time.Time) error {
	if stream.blocking {
		return stream.timeouts(deadline, syscall.SO_RCVTIMEO)
	}
	return stream.file.SetReadDeadline(deadline)
}

func (stream *vsockStream) SetWriteDeadline(deadline time.Time) error {
	if stream.blocking {
		return stream.timeouts(deadline, syscall.SO_SNDTIMEO)
	}
	return stream.file.SetWriteDeadline(deadline)
}

func (stream *vsockStream) timeouts(deadline time.Time, options ...int) error {
	var timeout syscall.Timeval
	if !deadline.IsZero() {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			remaining = time.Microsecond
		}
		timeout = syscall.NsecToTimeval(remaining.Nanoseconds())
	}
	raw, err := stream.file.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		for _, option := range options {
			if setErr == nil {
				setErr = syscall.SetsockoptTimeval(int(fd), syscall.SOL_SOCKET, option, &timeout)
			}
		}
	}); err != nil {
		return err
	}
	return setErr
}

func (transport vsockTransport) Control(ctx context.Context) (net.Conn, error) {
	if transport.rekey != nil {
		if credential, handed := offeredCredential(ctx, transport.cid, guestRekeyReadFor); handed {
			transport.rekey(credential)
		}
	}
	return dialVSOCK(ctx, transport.cid, transport.port)
}

func offeredCredential(ctx context.Context, cid uint32, readFor time.Duration) (DialCredential, bool) {
	connection, err := dialVSOCK(ctx, cid, guestCredentialPort)
	if err != nil {
		return DialCredential{}, false
	}
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(readFor))
	credential, err := readDialCredential(connection)
	return credential, err == nil
}

func (server *Server) forgetFence() {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.current = nil
}

func (transport vsockTransport) Stream(ctx context.Context, preamble map[string]string) (net.Conn, error) {
	connection, err := dialVSOCK(ctx, transport.cid, transport.port)
	if err != nil {
		return nil, err
	}
	if err := writeJoinFrame(connection, preamble); err != nil {
		_ = connection.Close()
		return nil, err
	}
	return connection, nil
}

func receiveBootCredential(ctx context.Context, cid uint32) (DialCredential, error) {
	deadline := time.Now().Add(guestBootDialFor)
	for {
		if credential, handed := offeredCredential(ctx, cid, guestBootReadFor); handed {
			return credential, nil
		}
		if ctx.Err() != nil {
			return DialCredential{}, ctx.Err()
		}
		if time.Now().After(deadline) {
			return DialCredential{}, &Unreachable{Reason: "This VM's host handed it no credential within " + guestBootDialFor.String() + ", so it cannot speak for itself."}
		}
		select {
		case <-ctx.Done():
			return DialCredential{}, ctx.Err()
		case <-time.After(dialRetryEvery):
		}
	}
}

func runVsockDial(config configuration, port uint32, extension *Extension) error {
	server, err := newExecServer(heldFenceStore{}, &resourceAccount{})
	if err != nil {
		return err
	}
	server.extension = extension
	server.image = loadGuestImageConfig()
	configureGuest(server)
	if err := growRootFilesystem(); err != nil {
		fmt.Fprintf(os.Stderr, "%s:grow-root-filesystem:%v\n", agentNames.Log, err)
	}
	if err := linkGuestExecutable(); err != nil {
		fmt.Fprintf(os.Stderr, "%s:guest-executable-link:%v\n", agentNames.Log, err)
	}
	server.runtime.root = config.statePath + ".runtime"
	server.runtime.attached = config.attachedRoot
	server.egress.trust = execEgressTrust(config.statePath)
	server.carryWork = true
	var hooks LinkHooks
	if extension != nil && extension.Guest != nil {
		hooks = extension.Guest(server)
	}
	name := extension.name()
	defer server.egress.close()
	defer server.ports.close()
	defer server.workspaces.closeDeferred()
	defer server.runtime.shutdown()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	credential, err := receiveBootCredential(ctx, guestDialHostCID)
	if err != nil {
		return err
	}
	link := &Link{
		name:          name,
		hooks:         hooks,
		refillsSpares: true,
		listener:      newJoinStreamListener(),
		server:        server,
		streams:       map[*joinedStream]struct{}{},
		identity:      Identity{InstanceID: credential.InstanceID, Credential: credential.Credential},
	}
	link.transport = vsockTransport{cid: guestDialHostCID, port: port, rekey: func(next DialCredential) {
		if next.InstanceID == link.identity.InstanceID {
			return
		}
		fmt.Fprintf(os.Stderr, "%s vsock: this VM was started again from saved memory, so it speaks as %s from now on.\n", name, next.InstanceID)
		server.forgetFence()
		link.epoch = 0
		link.identity = Identity{InstanceID: next.InstanceID, Credential: next.Credential}
	}}
	retry := Retry{For: joinReconnectDefault, First: dialRetryEvery, Most: dialRetryEvery}
	connection, err := link.reconnect(ctx, retry)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s vsock: connected to the %s as %s\n", name, agentNames.Host, credential.InstanceID)
	served := make(chan error, 1)
	go func() {
		served <- serveExecServer(ctx, link.listener, server, config)
	}()
	ended := link.run(ctx, connection, retry)
	_ = link.listener.Close()
	link.beginControl()
	stop()
	<-served
	var released *Released
	if errors.As(ended, &released) {
		fmt.Fprintln(os.Stderr, name+" vsock: stopped by the "+agentNames.Host+": "+released.Reason+"; its work ended and this VM powers off.")
		endGuest()
		return nil
	}
	if ended != nil {
		fmt.Fprintln(os.Stderr, name+" vsock: "+ended.Error()+"; its work ended and this VM powers off.")
	}
	endGuest()
	return ended
}
