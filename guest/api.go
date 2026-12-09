package visor

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"syscall"
)

const (
	ConnectionDeadline           = connectionDeadline
	ProcessStopDelay             = processStopDelay
	MaxProcessArguments          = maximumProcessArguments
	MaxProcessEnvironmentEntries = maximumProcessEnvironmentEntries
	MaxRuntimeArtifactBytes      = maximumRuntimeArtifactBytes
	DialTimeout                  = joinDialTimeout
	ReconnectDefault             = joinReconnectDefault
	RetryEvery                   = dialRetryEvery
	FolderReopenCapability       = folderReopenCapability
	FolderTakeOverCapability     = folderTakeOverCapability
)

var (
	ErrInvalidConfiguration = errInvalidConfiguration
	ErrInvalidFrame         = errInvalidFrame
	ErrFrameTooLarge        = errFrameTooLarge
	ErrFrameTruncated       = errFrameTruncated
	ErrPrivateState         = errPrivateState
	ErrListenerClosed       = errListenerClosed
	ErrProcessRefused       = errProcessRefused
	ErrStartUnanswered      = errStartUnanswered
	ErrJoinRefused          = errJoinRefused
)

type Options struct {
	RuntimeRoot         string
	EgressStatePath     string
	WorkspaceRoot       string
	ReadOnlySystemTrust bool
	CarryWork           bool
	Platform            bool
	Extension           *Extension
}

func New(options Options) (*Server, error) {
	if options.Extension != nil {
		useNames(options.Extension)
	}
	server, err := newExecServer(heldFenceStore{}, &resourceAccount{})
	if err != nil {
		return nil, err
	}
	server.extension = options.Extension
	if options.Platform {
		configurePlatform(server)
	}
	server.runtime.root = options.RuntimeRoot
	server.carryWork = options.CarryWork
	if options.EgressStatePath != "" {
		server.egress.trust = execEgressTrust(options.EgressStatePath)
	}
	if options.WorkspaceRoot != "" {
		server.workspaces.root = options.WorkspaceRoot
		server.workspaces.publicRoot = options.WorkspaceRoot
	}
	if options.ReadOnlySystemTrust {
		server.egress.trust.readOnlySystem = true
	}
	return server, nil
}

func (server *Server) Shutdown() {
	server.runtime.shutdown()
	server.workspaces.closeDeferred()
	server.ports.close()
	server.egress.close()
}

func (server *Server) RuntimeRoot() string {
	return server.runtime.root
}

func (server *Server) WorkspaceRoot() string {
	return server.workspaces.root
}

func (server *Server) SetAgentDigest(digest func() string) {
	server.agentDigest = digest
}

func (server *Server) VerifyInstalledRuntimes() {
	server.runtime.verifyInstalled()
}

func (server *Server) RunningProcess(leaseID string, epoch uint64, processID string) *Process {
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.terminal || server.current == nil || leaseID != server.current.LeaseID || epoch != server.current.Epoch {
		return nil
	}
	server.runtime.mu.Lock()
	defer server.runtime.mu.Unlock()
	return server.runtime.running(leaseID, epoch, processID)
}

type RunningProcess struct {
	PID    int
	Direct bool
	Data   any
}

func (server *Server) Running() []RunningProcess {
	server.runtime.mu.Lock()
	defer server.runtime.mu.Unlock()
	listed := []*Process{}
	if server.runtime.process != nil {
		listed = append(listed, server.runtime.process)
	}
	for _, joined := range server.runtime.joined {
		listed = append(listed, joined)
	}
	running := []RunningProcess{}
	for _, process := range listed {
		select {
		case <-process.done:
		default:
			running = append(running, RunningProcess{PID: process.pid, Direct: process.group.Direct(), Data: process.data})
		}
	}
	return running
}

func (process *Process) PID() int {
	return process.pid
}

func (process *Process) Done() <-chan struct{} {
	return process.done
}

func (process *Process) Data() any {
	return process.data
}

type LinkConfig struct {
	Name          string
	Identity      Identity
	RefillsSpares bool
	Hooks         LinkHooks
}

func NewLink(server *Server, transport Transport, config LinkConfig) *Link {
	return &Link{
		transport:     transport,
		name:          config.Name,
		hooks:         config.Hooks,
		refillsSpares: config.RefillsSpares,
		listener:      newJoinStreamListener(),
		server:        server,
		streams:       map[*joinedStream]struct{}{},
		identity:      config.Identity,
	}
}

func (link *Link) Connect(ctx context.Context) (net.Conn, error) {
	return link.connect(ctx)
}

func (link *Link) Reconnect(ctx context.Context, retry Retry) (net.Conn, error) {
	return link.reconnect(ctx, retry)
}

func (link *Link) Run(ctx context.Context, connection net.Conn, retry Retry) error {
	return link.run(ctx, connection, retry)
}

func (link *Link) Serve(ctx context.Context, statePath string, maxFrameBytes uint32) error {
	return serveExecServer(ctx, link.listener, link.server, configuration{statePath: statePath, maxFrameBytes: maxFrameBytes, streaming: true})
}

func (link *Link) End() {
	_ = link.listener.Close()
	link.beginControl()
}

func (link *Link) Identity() Identity {
	return link.identity
}

func (link *Link) DialRelay(ctx context.Context, relayID string) (net.Conn, error) {
	return link.dialRelay(ctx, relayID)
}

func WriteLinkFrame(connection net.Conn, value any) error {
	return writeJoinFrame(connection, value)
}

func LinkField(fields map[string]json.RawMessage, name string) string {
	return joinField(fields, name)
}

func DescribeDialFailure(err error) string {
	return describeDialFailure(err)
}

func ReadDialCredential(input io.Reader) (DialCredential, error) {
	return readDialCredential(input)
}

func DecodeReference(raw json.RawMessage) (string, error) {
	return decodeReference(raw)
}

func Refused(code error, format string, arguments ...any) error {
	return refusedBecause(code, format, arguments...)
}

func FailureCode(err error) string {
	return failureCode(err)
}

func SignalName(signal syscall.Signal) string {
	return signalName(signal)
}

func ValidAbsolutePath(value string) bool {
	return validAbsolutePath(value)
}

func ValidDigest(value string) bool {
	return validExecServerDigest(value)
}

func FileDigest(path string) (string, error) {
	return fileDigest(path)
}

func RuntimeArtifactName(name string) bool {
	return runtimeArtifactName(name)
}

func HeldRuntimes(runtimeRoot string) []string {
	return heldRuntimes(runtimeRoot)
}

func PrivateStateDirectory(statePath string) error {
	return privateStateDirectory(statePath)
}

func StreamWorkspaceRoot(statePath string, asRoot bool) string {
	return streamWorkspaceRoot(statePath, asRoot)
}

func Platform() string {
	return joinPlatform()
}

func Architecture() string {
	return joinArchitecture()
}
