package visor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"time"
)

const (
	maximumScriptBytes     = 131_072
	maximumScriptTimeoutMs = uint64(7_200_000)
	maximumScriptGraceMs   = uint64(30_000)
	execScriptKernelThread = uint64(0x00200000)
	scriptOutputLinger     = 2 * time.Second
)

var errScriptRefused = errors.New("script_refused")

type execScriptRequest struct {
	Protocol  string
	CommandID string
	LeaseID   string
	Epoch     uint64
	Action    string
	ProcessID string
	Script    []byte
	TimeoutMs uint64
	GraceMs   uint64
}

type execScriptResponse struct {
	Protocol   string  `json:"protocol"`
	CommandID  string  `json:"commandId"`
	LeaseID    string  `json:"leaseId"`
	Epoch      uint64  `json:"epoch"`
	Action     string  `json:"action"`
	ProcessID  *string `json:"processId"`
	State      string  `json:"state"`
	Stdout     string  `json:"stdout"`
	Stderr     string  `json:"stderr"`
	ExitCode   *int    `json:"exitCode"`
	TimedOut   bool    `json:"timedOut"`
	Terminated int     `json:"terminated"`
	Killed     int     `json:"killed"`
}

type execScriptProcess struct {
	process *Process
	discard context.CancelFunc
}

type execScriptProcessEntry struct {
	pid       int
	startTime uint64
	flags     uint64
	zombie    bool
}

type execScriptSystem struct {
	processes func() ([]execScriptProcessEntry, error)
	startTime func(pid int) (uint64, error)
	signal    func(pid int, signal syscall.Signal) error
	sync      func()
	self      func() int
	shell     string
	directory string
}

type execScriptState struct {
	mu      sync.Mutex
	current *execScriptProcess
	shown   sync.Mutex
	visible *execScriptProcess
	since   *uint64
	system  execScriptSystem
}

func isScriptAction(action string) bool {
	return action == "script_spawn" || action == "script_stop" || action == "script_quiesce"
}

func decodeScriptRequest(fields map[string]json.RawMessage, action string) (execScriptRequest, error) {
	keys := []string{"protocol", "commandId", "leaseId", "epoch", "action"}
	switch action {
	case "script_spawn":
		keys = append(keys, "processId", "script", "timeoutMs")
	case "script_stop":
		keys = append(keys, "processId")
	case "script_quiesce":
		keys = append(keys, "graceMs")
	default:
		return execScriptRequest{}, errInvalidFrame
	}
	if !exactKeys(fields, keys...) {
		return execScriptRequest{}, errInvalidFrame
	}
	request := execScriptRequest{Protocol: "visor.process.v1", Action: action}
	var err error
	if request.CommandID, err = decodeReference(fields["commandId"]); err != nil {
		return execScriptRequest{}, err
	}
	if request.LeaseID, err = decodeReference(fields["leaseId"]); err != nil {
		return execScriptRequest{}, err
	}
	if request.Epoch, err = decodeEpoch(fields["epoch"]); err != nil {
		return execScriptRequest{}, err
	}
	if action != "script_quiesce" {
		if request.ProcessID, err = decodeReference(fields["processId"]); err != nil {
			return execScriptRequest{}, err
		}
	}
	if action == "script_spawn" {
		encoded, err := decodeString(fields["script"])
		if err != nil {
			return execScriptRequest{}, errInvalidFrame
		}
		script, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(script) == 0 || len(script) > maximumScriptBytes || bytes.IndexByte(script, 0) >= 0 {
			return execScriptRequest{}, errInvalidFrame
		}
		request.Script = script
		timeoutMs, err := decodeEpoch(fields["timeoutMs"])
		if err != nil || timeoutMs > maximumScriptTimeoutMs {
			return execScriptRequest{}, errInvalidFrame
		}
		request.TimeoutMs = timeoutMs
	}
	if action == "script_quiesce" {
		graceMs, err := decodeEpoch(fields["graceMs"])
		if err != nil || graceMs > maximumScriptGraceMs {
			return execScriptRequest{}, errInvalidFrame
		}
		request.GraceMs = graceMs
	}
	return request, nil
}

func (server *Server) processScript(request execScriptRequest, environment []string) (execScriptResponse, error) {
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.terminal || server.current == nil || request.LeaseID != server.current.LeaseID || request.Epoch != server.current.Epoch {
		return execScriptResponse{}, errScriptRefused
	}
	state := &server.scripts
	state.mu.Lock()
	defer state.mu.Unlock()
	response := execScriptResponse{
		Protocol:  "visor.process-response.v1",
		CommandID: request.CommandID,
		LeaseID:   request.LeaseID,
		Epoch:     request.Epoch,
		Action:    request.Action,
		State:     "running",
	}
	if request.Action == "script_quiesce" {
		if state.current != nil {
			select {
			case <-state.current.process.done:
				state.discardLocked()
			default:
				return execScriptResponse{}, errScriptRefused
			}
		}
		terminated, killed, err := state.quiesceLocked(time.Duration(request.GraceMs) * time.Millisecond)
		if err != nil {
			return execScriptResponse{}, errScriptRefused
		}
		response.State = "quiesced"
		response.Terminated = terminated
		response.Killed = killed
		return response, nil
	}
	processID := request.ProcessID
	response.ProcessID = &processID
	if request.Action == "script_spawn" {
		if state.current != nil {
			select {
			case <-state.current.process.done:
				state.discardLocked()
			default:
				return execScriptResponse{}, errScriptRefused
			}
		}
		process, err := state.spawnLocked(request, server.image.scriptEnvironment(), environment)
		if err != nil {
			return execScriptResponse{}, err
		}
		state.current = process
		state.show(process)
		return response, nil
	}
	if state.current == nil {
		return execScriptResponse{}, errScriptRefused
	}
	process := state.current.process
	if process.id != request.ProcessID || process.leaseID != request.LeaseID || process.epoch != request.Epoch {
		return execScriptResponse{}, errScriptRefused
	}
	process.cancel()
	select {
	case <-process.done:
		response.State = "exited"
		exitCode := process.exitCode
		response.ExitCode = &exitCode
		response.TimedOut = process.timedOut
	default:
	}
	return response, nil
}

func (state *execScriptState) spawnLocked(request execScriptRequest, base []string, environment []string) (*execScriptProcess, error) {
	system := state.system.withDefaults()
	if err := os.MkdirAll(system.directory, 0o700); err != nil {
		return nil, errScriptRefused
	}
	file, err := os.CreateTemp(system.directory, "section-")
	if err != nil {
		return nil, errScriptRefused
	}
	name := file.Name()
	_, writeErr := file.Write(request.Script)
	chmodErr := file.Chmod(0o500)
	closeErr := file.Close()
	if writeErr != nil || chmodErr != nil || closeErr != nil {
		_ = os.Remove(name)
		return nil, errScriptRefused
	}
	outputs, err := newProcessOutputPipes()
	if err != nil {
		_ = os.Remove(name)
		return nil, errScriptRefused
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(request.TimeoutMs)*time.Millisecond)
	outputCtx, discard := context.WithCancel(context.Background())
	done := make(chan struct{})
	process := &Process{id: request.ProcessID, leaseID: request.LeaseID, epoch: request.Epoch, cancel: cancel, done: done}
	process.stream = newExecProcessStream(outputCtx, done)
	process.stdout, process.stderr = process.stream.stdout, process.stream.stderr
	process.stream.end = func() {
		cancel()
		discard()
		if process.stdin != nil {
			_ = process.stdin.Close()
		}
	}
	command := exec.CommandContext(ctx, system.shell, "--noprofile", "--norc", name)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGKILL) }
	command.Env = slices.Concat(base, environment)
	command.Dir = "/"
	command.Stdout, command.Stderr = outputs.stdoutWrite, outputs.stderrWrite
	stdin, err := command.StdinPipe()
	if err != nil {
		cancel()
		discard()
		close(done)
		outputs.close()
		_ = os.Remove(name)
		return nil, errScriptRefused
	}
	process.stdin = stdin
	if err := command.Start(); err != nil {
		cancel()
		discard()
		close(done)
		outputs.close()
		_ = stdin.Close()
		_ = os.Remove(name)
		return nil, errScriptRefused
	}
	_ = stdin.Close()
	process.pid = command.Process.Pid
	process.stream.holdUntilAttached()
	copied := outputs.copyInto(process.stdout, process.stderr)
	if state.since == nil {
		if started, err := system.startTime(command.Process.Pid); err == nil {
			state.since = &started
		}
	}
	go func() {
		err := command.Wait()
		copied.settle(scriptOutputLinger)
		copied.finish()
		process.exitCode = 0
		if err != nil {
			process.exitCode = -1
			var exited *exec.ExitError
			if errors.As(err, &exited) {
				process.exitCode = exited.ExitCode()
				if status, ok := exited.Sys().(syscall.WaitStatus); ok && status.Signaled() {
					process.exitSignal = signalName(status.Signal())
				}
			}
		}
		process.timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		_ = os.Remove(name)
		close(done)
		cancel()
	}()
	return &execScriptProcess{process: process, discard: discard}, nil
}

func (state *execScriptState) show(script *execScriptProcess) {
	state.shown.Lock()
	state.visible = script
	state.shown.Unlock()
}

func (state *execScriptState) attachable(processID string, leaseID string, epoch uint64) *Process {
	state.shown.Lock()
	defer state.shown.Unlock()
	if state.visible == nil {
		return nil
	}
	process := state.visible.process
	if process.id != processID || process.leaseID != leaseID || process.epoch != epoch {
		return nil
	}
	return process
}

func (state *execScriptState) discardLocked() {
	if state.current == nil {
		return
	}
	state.current.process.cancel()
	state.current.discard()
	state.current = nil
	state.show(nil)
}

func (state *execScriptState) adopt(from uint64, to uint64) {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.current != nil && state.current.process.epoch == from {
		state.current.process.epoch = to
	}
}

func (state *execScriptState) stop() {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.discardLocked()
}

func (state *execScriptState) quiesceLocked(grace time.Duration) (int, int, error) {
	system := state.system.withDefaults()
	if state.since == nil {
		system.sync()
		return 0, 0, nil
	}
	targets, err := state.startedSince(system, *state.since)
	if err != nil {
		return 0, 0, err
	}
	terminated := 0
	for _, pid := range targets {
		if system.signal(pid, syscall.SIGTERM) == nil {
			terminated++
		}
	}
	deadline := time.Now().Add(grace)
	remaining := targets
	for len(remaining) > 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		remaining, err = state.startedSince(system, *state.since)
		if err != nil {
			return 0, 0, err
		}
	}
	killed := 0
	for _, pid := range remaining {
		if system.signal(pid, syscall.SIGKILL) == nil {
			killed++
		}
	}
	system.sync()
	return terminated, killed, nil
}

func (state *execScriptState) startedSince(system execScriptSystem, since uint64) ([]int, error) {
	entries, err := system.processes()
	if err != nil {
		return nil, err
	}
	self := system.self()
	targets := []int{}
	for _, entry := range entries {
		if entry.pid <= 1 || entry.pid == self || entry.zombie || entry.flags&execScriptKernelThread != 0 || entry.startTime < since {
			continue
		}
		targets = append(targets, entry.pid)
	}
	slices.Sort(targets)
	return targets, nil
}

func (system execScriptSystem) withDefaults() execScriptSystem {
	if system.processes == nil {
		system.processes = scriptProcesses
	}
	if system.startTime == nil {
		system.startTime = scriptProcessStartTime
	}
	if system.signal == nil {
		system.signal = func(pid int, signal syscall.Signal) error { return syscall.Kill(pid, signal) }
	}
	if system.sync == nil {
		system.sync = func() { syscall.Sync() }
	}
	if system.self == nil {
		system.self = os.Getpid
	}
	if system.shell == "" {
		system.shell = scriptShellPath
	}
	if system.directory == "" {
		system.directory = agentNames.SetupFolder
	}
	return system
}
