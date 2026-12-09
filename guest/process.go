package visor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maximumProcessInstallChunkBytes = 784_896
const maximumRuntimeArtifactBytes = int64(536_870_912)
const maximumProcessAdmissionBytes = 65_536
const maximumProcessArguments = 4_096
const maximumProcessEnvironmentEntries = 4_096
const maximumVerifiedRuntimeArtifacts = 4
const processStopDelay = time.Second
const handedOverAdoptionBound = 30 * time.Second
const backgroundJobsCheck = time.Second

var errProcessRefused = errors.New("process_refused")
var errStartUnanswered = errors.New("start_unanswered")

type ProcessRequest struct {
	Protocol       string           `json:"protocol"`
	CommandID      string           `json:"commandId"`
	LeaseID        string           `json:"leaseId"`
	Epoch          uint64           `json:"epoch"`
	Action         string           `json:"action"`
	ProcessID      string           `json:"processId"`
	ArtifactDigest string           `json:"artifactDigest,omitempty"`
	Offset         int64            `json:"offset,omitempty"`
	Data           string           `json:"data,omitempty"`
	Final          bool             `json:"final,omitempty"`
	Admission      string           `json:"admission,omitempty"`
	TimeoutMs      uint64           `json:"timeoutMs,omitempty"`
	EgressID       string           `json:"egressId,omitempty"`
	StdoutOffset   int64            `json:"stdoutOffset,omitempty"`
	Resume         bool             `json:"resume,omitempty"`
	Opening        uint64           `json:"opening,omitempty"`
	StderrOffset   int64            `json:"stderrOffset,omitempty"`
	Executable     string           `json:"executable,omitempty"`
	Arguments      []string         `json:"arguments,omitempty"`
	Environment    []string         `json:"environment,omitempty"`
	Cwd            string           `json:"cwd,omitempty"`
	BackgroundJobs string           `json:"backgroundJobs,omitempty"`
	Columns        uint16           `json:"columns,omitempty"`
	Rows           uint16           `json:"rows,omitempty"`
	ImageDefaults  bool             `json:"imageDefaults,omitempty"`
	Tty            *ProcessTerminal `json:"-"`
	Extension      any              `json:"-"`
	launches       bool
	credential     *syscall.Credential
}

type execProcessResponse struct {
	Protocol       string  `json:"protocol"`
	CommandID      string  `json:"commandId"`
	LeaseID        string  `json:"leaseId"`
	Epoch          uint64  `json:"epoch"`
	ProcessID      string  `json:"processId"`
	State          string  `json:"state"`
	Offset         int64   `json:"offset"`
	Stdout         string  `json:"stdout"`
	Stderr         string  `json:"stderr"`
	StdoutOffset   int64   `json:"stdoutOffset"`
	StderrOffset   int64   `json:"stderrOffset"`
	ExitCode       *int    `json:"exitCode"`
	ExitSignal     string  `json:"exitSignal,omitempty"`
	PID            *int    `json:"pid"`
	ArtifactDigest *string `json:"artifactDigest"`
	HoldMs         *int64  `json:"holdMs,omitempty"`
	RssBytes       *int64  `json:"rssBytes,omitempty"`
	CPUTimeMs      *int64  `json:"cpuTimeMs,omitempty"`
	Jobs           bool    `json:"jobs,omitempty"`
}

type Process struct {
	id             string
	leaseID        string
	epoch          uint64
	stdin          io.WriteCloser
	stdout         *execProcessOutput
	stderr         *execProcessOutput
	stream         *execProcessStream
	cancel         context.CancelFunc
	done           chan struct{}
	exitCode       int
	exitSignal     string
	timedOut       bool
	pid            int
	artifactDigest string
	attached       bool
	handedOver     bool
	awaitsAdoption bool
	stopped        bool
	keepsJobs      bool
	leftJobs       bool
	stopRound      uint64
	group          ProcessGroup
	terminal       *os.File
	data           any
}

type execRuntimeState struct {
	mu        sync.Mutex
	root      string
	attached  string
	process   *Process
	shared    bool
	joined    map[string]*Process
	uploads   map[string]*execRuntimeUpload
	verified  map[string]workspaceFileStamp
	jobsMu    sync.Mutex
	jobs      map[string]ProcessGroup
	stopRound uint64
}

type execRuntimeUpload struct {
	file   *os.File
	digest string
	offset int64
}

func decodeProcess(fields map[string]json.RawMessage, hook SpawnHook) (ProcessRequest, error) {
	protocol, err := decodeString(fields["protocol"])
	if err != nil || protocol != "visor.process.v1" {
		return ProcessRequest{}, errInvalidFrame
	}
	action, err := decodeString(fields["action"])
	if err != nil {
		return ProcessRequest{}, errInvalidFrame
	}
	keys := []string{"protocol", "commandId", "leaseId", "epoch", "action", "processId"}
	launches := false
	var tty *ProcessTerminal
	switch action {
	case "install":
		keys = append(keys, "artifactDigest", "offset", "data", "final")
	case "spawn":
		imageDefaults := false
		if value, present := fields["imageDefaults"]; present {
			if !bytes.Equal(bytes.TrimSpace(value), []byte("true")) {
				return ProcessRequest{}, errInvalidFrame
			}
			imageDefaults = true
			keys = append(keys, "imageDefaults")
		}
		keys = append(keys, "admission", "timeoutMs", "arguments", "environment")
		if _, present := fields["cwd"]; present || !imageDefaults {
			keys = append(keys, "cwd")
		}
		if hook != nil {
			claimed, launched, err := hook.Claim(fields)
			if err != nil {
				return ProcessRequest{}, err
			}
			keys = append(keys, claimed...)
			launches = launched
		}
		if imageDefaults {
			if _, present := fields["executable"]; launches || !present {
				return ProcessRequest{}, errInvalidFrame
			}
		}
		if !launches {
			if _, present := fields["executable"]; present {
				keys = append(keys, "executable")
			} else {
				keys = append(keys, "artifactDigest")
			}
		}
		if value, present := fields["egressId"]; present {
			if _, err := decodeReference(value); err != nil {
				return ProcessRequest{}, err
			}
			keys = append(keys, "egressId")
		}
		if value, present := fields["backgroundJobs"]; present {
			if kept, err := decodeString(value); err != nil || kept != "kept" {
				return ProcessRequest{}, errInvalidFrame
			}
			keys = append(keys, "backgroundJobs")
		}
		if value, present := fields["tty"]; present {
			if launches {
				return ProcessRequest{}, errInvalidFrame
			}
			terminal, err := decodeProcessTerminal(value)
			if err != nil {
				return ProcessRequest{}, err
			}
			tty = &terminal
			keys = append(keys, "tty")
		}
	case "attach":
		if _, present := fields["stdoutOffset"]; !present {
			return ProcessRequest{}, errInvalidFrame
		}
		keys = append(keys, "stdoutOffset", "stderrOffset")
		if value, present := fields["resume"]; present {
			if !bytes.Equal(bytes.TrimSpace(value), []byte("true")) {
				return ProcessRequest{}, errInvalidFrame
			}
			keys = append(keys, "resume")
		}
		if _, present := fields["opening"]; present {
			keys = append(keys, "opening")
		}
	case "stop":
		keys = append(keys, "stdoutOffset", "stderrOffset")
	case "resize":
		for _, side := range []string{"columns", "rows"} {
			if _, err := decodeTerminalSide(fields[side]); err != nil {
				return ProcessRequest{}, err
			}
		}
		keys = append(keys, "columns", "rows")
	case "inspect", "sample", "hand_over":
	default:
		return ProcessRequest{}, errInvalidFrame
	}
	if !exactKeys(fields, keys...) {
		return ProcessRequest{}, errInvalidFrame
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		return ProcessRequest{}, errInvalidFrame
	}
	request := ProcessRequest{launches: launches}
	if json.Unmarshal(payload, &request) != nil {
		return ProcessRequest{}, errInvalidFrame
	}
	request.Tty = tty
	for _, key := range []string{"commandId", "leaseId", "processId"} {
		if _, err := decodeReference(fields[key]); err != nil {
			return ProcessRequest{}, err
		}
	}
	if _, err := decodeEpoch(fields["epoch"]); err != nil {
		return ProcessRequest{}, err
	}
	if action == "install" || (action == "spawn" && request.Executable == "" && !request.launches) {
		if len(request.ArtifactDigest) != 71 || !strings.HasPrefix(request.ArtifactDigest, "sha256:") {
			return ProcessRequest{}, errInvalidFrame
		}
		decoded, err := hex.DecodeString(request.ArtifactDigest[7:])
		if err != nil || hex.EncodeToString(decoded) != request.ArtifactDigest[7:] {
			return ProcessRequest{}, errInvalidFrame
		}
	}
	if action == "install" {
		data, err := base64.StdEncoding.Strict().DecodeString(request.Data)
		if err != nil || len(data) > maximumProcessInstallChunkBytes {
			return ProcessRequest{}, errInvalidFrame
		}
	}
	if request.StdoutOffset < 0 || request.StderrOffset < 0 {
		return ProcessRequest{}, errInvalidFrame
	}
	if action == "install" && (request.Offset < 0 || request.Offset > maximumRuntimeArtifactBytes) {
		return ProcessRequest{}, errInvalidFrame
	}
	if action == "spawn" {
		admission, err := base64.StdEncoding.Strict().DecodeString(request.Admission)
		if err != nil || len(admission) == 0 || len(admission) > maximumProcessAdmissionBytes || request.TimeoutMs == 0 {
			return ProcessRequest{}, errInvalidFrame
		}
		if !validProcessLaunch(fields, request) {
			return ProcessRequest{}, errInvalidFrame
		}
		if hook != nil && !hook.Decode(payload, &request) {
			return ProcessRequest{}, errInvalidFrame
		}
	}
	return request, nil
}

func validProcessLaunch(fields map[string]json.RawMessage, request ProcessRequest) bool {
	if request.ImageDefaults {
		if _, present := fields["cwd"]; !validImageExecutable(request.Executable) || (present && !validAbsolutePath(request.Cwd)) {
			return false
		}
	} else {
		if _, present := fields["executable"]; present && !validAbsolutePath(request.Executable) {
			return false
		}
		if !validAbsolutePath(request.Cwd) {
			return false
		}
	}
	if len(request.Arguments) > maximumProcessArguments || len(request.Environment) > maximumProcessEnvironmentEntries {
		return false
	}
	if bytes.Equal(bytes.TrimSpace(fields["arguments"]), []byte("null")) || bytes.Equal(bytes.TrimSpace(fields["environment"]), []byte("null")) {
		return false
	}
	for _, argument := range request.Arguments {
		if strings.IndexByte(argument, 0) >= 0 {
			return false
		}
	}
	for _, entry := range request.Environment {
		name, _, found := strings.Cut(entry, "=")
		if !found || name == "" || strings.IndexByte(entry, 0) >= 0 {
			return false
		}
	}
	return true
}

func validAbsolutePath(value string) bool {
	return filepath.IsAbs(value) && strings.IndexByte(value, 0) < 0
}

func validImageExecutable(value string) bool {
	return value != "" && strings.IndexByte(value, 0) < 0
}

func execProcessDeadline(timeoutMs uint64) (context.Context, context.CancelFunc) {
	if timeoutMs > uint64(math.MaxInt64/int64(time.Millisecond)) {
		return context.WithCancel(context.Background())
	}
	return context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
}

func (state *execRuntimeState) stop() {
	state.stopAllBut(nil)
}

func (state *execRuntimeState) stopAllBut(kept *Process) {
	if state.process != nil && state.process != kept {
		state.process.cancel()
		_ = state.process.stdin.Close()
	}
	for _, joined := range state.joined {
		joined.cancel()
		_ = joined.stdin.Close()
	}
	for processID := range state.uploads {
		state.discardUpload(processID)
	}
	state.jobsMu.Lock()
	for _, group := range state.jobs {
		_ = group.Signal(syscall.SIGKILL)
		group.Release()
	}
	state.jobs = nil
	state.stopRound++
	state.jobsMu.Unlock()
}

func (state *execRuntimeState) keepJobs(processID string, group ProcessGroup, stopRound uint64) bool {
	state.jobsMu.Lock()
	defer state.jobsMu.Unlock()
	if state.stopRound != stopRound {
		_ = group.Signal(syscall.SIGKILL)
		group.Release()
		return false
	}
	if group.Signal(0) != nil {
		group.Release()
		return false
	}
	if state.jobs == nil {
		state.jobs = map[string]ProcessGroup{}
	}
	state.jobs[processID] = group
	go state.forgetJobsWhenGone(processID, group)
	return true
}

func (state *execRuntimeState) forgetJobsWhenGone(processID string, group ProcessGroup) {
	for {
		time.Sleep(backgroundJobsCheck)
		state.jobsMu.Lock()
		kept := state.jobs[processID] == group
		if kept && group.Signal(0) != nil {
			delete(state.jobs, processID)
			group.Release()
			kept = false
		}
		state.jobsMu.Unlock()
		if !kept {
			return
		}
	}
}

func (state *execRuntimeState) keptJobs(processID string) bool {
	state.jobsMu.Lock()
	defer state.jobsMu.Unlock()
	_, kept := state.jobs[processID]
	return kept
}

func (state *execRuntimeState) endJobs(processID string) {
	state.jobsMu.Lock()
	defer state.jobsMu.Unlock()
	if group, kept := state.jobs[processID]; kept {
		_ = group.Signal(syscall.SIGKILL)
		group.Release()
		delete(state.jobs, processID)
	}
}

func (state *execRuntimeState) joinedUnstopped() bool {
	for _, joined := range state.joined {
		if !joined.stopped {
			return true
		}
	}
	return false
}

func (state *execRuntimeState) adopt(from uint64, to uint64) {
	if process := state.process; process != nil && process.epoch == from {
		process.epoch = to
		if process.handedOver {
			process.handedOver = false
			process.awaitsAdoption = true
			go state.stopUnadopted(process, to)
		}
	}
	for _, joined := range state.joined {
		if joined.epoch == from {
			joined.epoch = to
		}
	}
	for processID := range state.uploads {
		state.discardUpload(processID)
	}
}

func (state *execRuntimeState) guardsWorkspaces(epoch uint64) bool {
	process := state.process
	if process == nil || process.epoch != epoch || state.shared {
		return false
	}
	select {
	case <-process.done:
		return false
	default:
		return true
	}
}

func (state *execRuntimeState) handedOverTo(previous *fenceMetadata, next fenceMetadata) *Process {
	process := state.process
	if previous == nil || process == nil || !process.handedOver || process.leaseID != next.LeaseID || process.epoch != previous.Epoch || next.Epoch <= previous.Epoch || state.joinedUnstopped() {
		return nil
	}
	select {
	case <-process.done:
		return nil
	default:
	}
	process.epoch = next.Epoch
	process.handedOver = false
	process.awaitsAdoption = true
	go state.stopUnadopted(process, next.Epoch)
	return process
}

func (state *execRuntimeState) stopUnadopted(process *Process, epoch uint64) {
	select {
	case <-process.done:
		return
	case <-time.After(handedOverAdoptionBound):
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if process.awaitsAdoption && !process.attached && process.epoch == epoch {
		process.cancel()
		_ = process.stdin.Close()
	}
}

func (state *execRuntimeState) shutdown() {
	state.mu.Lock()
	state.stop()
	running := []*Process{}
	if state.process != nil {
		running = append(running, state.process)
	}
	for _, joined := range state.joined {
		running = append(running, joined)
	}
	state.mu.Unlock()
	deadline := time.After(processStopDelay + 4*time.Second)
	for _, process := range running {
		select {
		case <-process.done:
		case <-deadline:
			_ = process.group.Signal(syscall.SIGKILL)
		}
	}
}

func (state *execRuntimeState) discardUpload(processID string) {
	upload := state.uploads[processID]
	if upload == nil {
		return
	}
	name := upload.file.Name()
	_ = upload.file.Close()
	_ = os.Remove(name)
	delete(state.uploads, processID)
}

func (server *Server) processRuntime(request ProcessRequest) (execProcessResponse, error) {
	hook := server.extension.spawnHook()
	if request.Action == "spawn" && hook != nil {
		if err := hook.Await(server, &request); err != nil {
			return execProcessResponse{}, err
		}
	}
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.terminal || server.current == nil || request.LeaseID != server.current.LeaseID || request.Epoch != server.current.Epoch {
		return execProcessResponse{}, errProcessRefused
	}
	state := &server.runtime
	state.mu.Lock()
	defer state.mu.Unlock()
	response := execProcessResponse{Protocol: strings.Replace(request.Protocol, "visor.process.", "visor.process-response.", 1), CommandID: request.CommandID, LeaseID: request.LeaseID, Epoch: request.Epoch, ProcessID: request.ProcessID, State: "ready"}
	if request.Action == "install" {
		offset, err := state.install(request)
		response.Offset = offset
		return response, err
	}
	if request.Action == "spawn" {
		if state.process != nil {
			select {
			case <-state.process.done:
				state.process = nil
				state.shared = false
			default:
				if state.process.epoch != request.Epoch {
					return response, errProcessRefused
				}
			}
		}
		joins := state.process != nil && state.process.id != request.ProcessID
		if (state.process != nil && !joins) || state.joined[request.ProcessID] != nil {
			return response, errProcessRefused
		}
		environment := server.egress.processEnvironment(request.LeaseID, request.Epoch)
		if request.EgressID != "" {
			environment = nil
			server.egressMu.Lock()
			if scoped := server.egressByID[request.EgressID]; scoped != nil {
				environment = scoped.processEnvironment(request.LeaseID, request.Epoch)
			}
			server.egressMu.Unlock()
		}
		var process *Process
		var err error
		if request.launches {
			process, err = state.launch(request, environment, hook)
		} else {
			if request.ImageDefaults {
				launched, launchErr := server.image.launch(request)
				if launchErr != nil {
					return response, launchErr
				}
				request.Executable, request.Environment, request.Cwd, request.credential = launched.executable, launched.environment, launched.cwd, launched.credential
			}
			process, err = state.spawn(request, environment, hook)
		}
		if err != nil {
			return response, err
		}
		if joins {
			if state.joined == nil {
				state.joined = map[string]*Process{}
			}
			state.joined[request.ProcessID] = process
			state.shared = true
		} else {
			state.process = process
			state.shared = false
		}
	}
	process := state.process
	if process == nil || process.id != request.ProcessID {
		process = state.joined[request.ProcessID]
	}
	if process == nil && request.Action == "inspect" {
		if state.keptJobs(request.ProcessID) {
			exitCode := -1
			response.State, response.ExitCode, response.Jobs = "exited", &exitCode, true
			return response, nil
		}
	}
	if process == nil && request.Action == "stop" {
		state.endJobs(request.ProcessID)
		state.discardUpload(request.ProcessID)
		exitCode := -1
		response.State, response.ExitCode = "exited", &exitCode
		response.StdoutOffset, response.StderrOffset = request.StdoutOffset, request.StderrOffset
		return response, nil
	}
	if process == nil || process.leaseID != request.LeaseID || process.epoch != request.Epoch {
		return response, errProcessRefused
	}
	if process.handedOver && request.Action != "inspect" && request.Action != "stop" {
		return response, errProcessRefused
	}
	if request.Action == "inspect" {
		process.awaitsAdoption = false
	}
	switch request.Action {
	case "attach":
		return response, errProcessRefused
	case "hand_over":
		select {
		case <-process.done:
			return response, errProcessRefused
		default:
		}
		if process != state.process || process.artifactDigest == "" || process.attached || state.joinedUnstopped() {
			return response, errProcessRefused
		}
		process.handedOver = true
	case "sample":
		select {
		case <-process.done:
			return response, errProcessRefused
		default:
		}
		if !process.group.Direct() {
			return response, errProcessRefused
		}
		rss, cpu, err := sampleProcess(process.pid)
		if err != nil {
			return response, errProcessRefused
		}
		response.RssBytes, response.CPUTimeMs = &rss, &cpu
	case "resize":
		if err := process.resizeTerminal(request.Columns, request.Rows); err != nil {
			return response, err
		}
	case "stop":
		process.cancel()
		_ = process.stdin.Close()
		select {
		case <-process.done:
		case <-time.After(5 * time.Second):
			return response, errProcessRefused
		}
		state.endJobs(request.ProcessID)
		process.stopped = true
		stopped, processID := process, request.ProcessID
		forget := func() {
			if state.joined[processID] == stopped {
				delete(state.joined, processID)
			}
			if state.process == stopped {
				state.process = nil
				state.shared = false
			}
		}
		if !process.attached || process.stream == nil || !process.stream.forgetWhenEnded(func() {
			state.mu.Lock()
			forget()
			state.mu.Unlock()
		}) {
			forget()
		}
	}
	response.State = "running"
	response.PID = &process.pid
	if process.artifactDigest != "" {
		response.ArtifactDigest = &process.artifactDigest
	}
	if process.attached || request.Action == "stop" {
		response.StdoutOffset, response.StderrOffset = request.StdoutOffset, request.StderrOffset
	} else {
		response.StdoutOffset = process.stdout.acknowledged()
		response.StderrOffset = process.stderr.acknowledged()
	}
	select {
	case <-process.done:
		response.State = "exited"
		exitCode := process.exitCode
		response.ExitCode = &exitCode
		response.ExitSignal = process.exitSignal
		response.Jobs = state.keptJobs(process.id)
	default:
	}
	return response, nil
}

func (state *execRuntimeState) install(request ProcessRequest) (offset int64, err error) {
	if state.root == "" || (state.process != nil && state.process.id == request.ProcessID) || state.joined[request.ProcessID] != nil {
		return 0, errProcessRefused
	}
	defer func() {
		if err != nil {
			state.discardUpload(request.ProcessID)
		}
	}()
	if err := os.MkdirAll(state.root, 0700); err != nil {
		return 0, errProcessRefused
	}
	upload := state.uploads[request.ProcessID]
	if upload == nil {
		if request.Offset != 0 {
			return 0, errProcessRefused
		}
		file, err := os.CreateTemp(state.root, ".upload-")
		if err != nil {
			return 0, errProcessRefused
		}
		upload = &execRuntimeUpload{file: file, digest: request.ArtifactDigest}
		if state.uploads == nil {
			state.uploads = map[string]*execRuntimeUpload{}
		}
		state.uploads[request.ProcessID] = upload
	}
	if request.ArtifactDigest != upload.digest || request.Offset != upload.offset {
		return 0, errProcessRefused
	}
	data, _ := base64.StdEncoding.Strict().DecodeString(request.Data)
	if upload.offset+int64(len(data)) > maximumRuntimeArtifactBytes {
		return 0, errProcessRefused
	}
	if _, err := upload.file.Write(data); err != nil {
		return 0, errProcessRefused
	}
	upload.offset += int64(len(data))
	if !request.Final {
		return upload.offset, nil
	}
	if _, err := upload.file.Seek(0, io.SeekStart); err != nil {
		return 0, errProcessRefused
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, upload.file); err != nil {
		return 0, errProcessRefused
	}
	if "sha256:"+hex.EncodeToString(hash.Sum(nil)) != request.ArtifactDigest {
		return 0, errProcessRefused
	}
	name := upload.file.Name()
	if err := upload.file.Chmod(0500); err != nil {
		return 0, errProcessRefused
	}
	if err := upload.file.Sync(); err != nil {
		return 0, errProcessRefused
	}
	if err := upload.file.Close(); err != nil {
		return 0, errProcessRefused
	}
	installed := filepath.Join(state.root, request.ArtifactDigest[7:])
	if err := os.Rename(name, installed); err != nil {
		return 0, errProcessRefused
	}
	if stamp, ok := runtimeArtifactStamp(installed); ok {
		state.rememberVerified(request.ArtifactDigest, stamp)
	}
	delete(state.uploads, request.ProcessID)
	return upload.offset, nil
}

func runtimeArtifactName(name string) bool {
	if len(name) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(name)
	return err == nil && hex.EncodeToString(decoded) == name
}

func runtimeArtifactStamp(path string) (workspaceFileStamp, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return workspaceFileStamp{}, false
	}
	stamp, err := workspaceStampOf(info)
	return stamp, err == nil
}

func hashRuntimeArtifact(path string) (string, workspaceFileStamp, bool) {
	file, err := os.Open(path)
	if err != nil {
		return "", workspaceFileStamp{}, false
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return "", workspaceFileStamp{}, false
	}
	opened, err := workspaceStampOf(before)
	if err != nil {
		return "", workspaceFileStamp{}, false
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, maximumRuntimeArtifactBytes+1)); err != nil {
		return "", workspaceFileStamp{}, false
	}
	after, err := file.Stat()
	if err != nil {
		return "", workspaceFileStamp{}, false
	}
	if hashed, err := workspaceStampOf(after); err != nil || hashed != opened {
		return "", workspaceFileStamp{}, false
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), opened, true
}

func (state *execRuntimeState) rememberVerified(digest string, stamp workspaceFileStamp) {
	if state.verified == nil {
		state.verified = map[string]workspaceFileStamp{}
	}
	state.verified[digest] = stamp
}

func (state *execRuntimeState) knownVerified(path string, digest string) bool {
	stamp, ok := runtimeArtifactStamp(path)
	known, present := state.verified[digest]
	return ok && present && known == stamp
}

func (state *execRuntimeState) verifiedArtifact(path string, digest string) bool {
	if state.knownVerified(path, digest) {
		return true
	}
	computed, stamp, ok := hashRuntimeArtifact(path)
	if !ok || computed != digest {
		return false
	}
	state.rememberVerified(digest, stamp)
	return true
}

func (state *execRuntimeState) attachedArtifact(digest string) (string, bool) {
	if state.attached == "" || !validExecServerDigest(digest) {
		return "", false
	}
	path := filepath.Join(state.attached, "runtime", digest[7:])
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	return path, true
}

func (state *execRuntimeState) verifyInstalled() {
	state.mu.Lock()
	root := state.root
	state.mu.Unlock()
	if root == "" {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	type candidate struct {
		name     string
		modified time.Time
	}
	candidates := []candidate{}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !runtimeArtifactName(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		candidates = append(candidates, candidate{name: entry.Name(), modified: info.ModTime()})
	}
	slices.SortFunc(candidates, func(left, right candidate) int {
		return right.modified.Compare(left.modified)
	})
	for _, found := range candidates[:min(len(candidates), maximumVerifiedRuntimeArtifacts)] {
		digest := "sha256:" + found.name
		path := filepath.Join(root, found.name)
		state.mu.Lock()
		known := state.knownVerified(path, digest)
		state.mu.Unlock()
		if known {
			continue
		}
		computed, stamp, ok := hashRuntimeArtifact(path)
		if !ok || computed != digest {
			continue
		}
		state.mu.Lock()
		state.rememberVerified(digest, stamp)
		state.mu.Unlock()
	}
}

func (state *execRuntimeState) spawn(request ProcessRequest, egressEnvironment []string, hook SpawnHook) (*Process, error) {
	executable := request.Executable
	if executable == "" {
		if state.root == "" {
			return nil, errProcessRefused
		}
		executable = filepath.Join(state.root, request.ArtifactDigest[7:])
		if attached, ok := state.attachedArtifact(request.ArtifactDigest); ok {
			executable = attached
		} else if !state.verifiedArtifact(executable, request.ArtifactDigest) {
			return nil, errProcessRefused
		}
	}
	controlRead, controlWrite, err := os.Pipe()
	if err != nil {
		return nil, errProcessRefused
	}
	defer controlRead.Close()
	prepared := Prepared{Environment: slices.Concat(request.Environment, egressEnvironment)}
	if hook != nil {
		prepared, err = hook.Prepare(&request, egressEnvironment)
		if err != nil {
			_ = controlWrite.Close()
			return nil, errProcessRefused
		}
	}
	defer closeFiles(prepared.ExtraFiles)
	inherited := append([]*os.File{controlRead}, prepared.ExtraFiles...)
	ctx, cancel := execProcessDeadline(request.TimeoutMs)
	done := make(chan struct{})
	process := &Process{id: request.ProcessID, leaseID: request.LeaseID, epoch: request.Epoch, cancel: cancel, done: done}
	process.stream = newExecProcessStream(ctx, done)
	process.stdout, process.stderr = process.stream.stdout, process.stream.stderr
	process.stream.end = func() {
		cancel()
		if process.stdin != nil {
			_ = process.stdin.Close()
		}
	}
	var outputs *processOutputPipes
	if request.Tty != nil {
		outputs, err = openProcessTerminal(*request.Tty)
	} else {
		outputs, err = newProcessOutputPipes()
	}
	if err != nil {
		cancel()
		close(done)
		_ = controlWrite.Close()
		prepared.abort()
		return nil, errProcessRefused
	}
	command := exec.CommandContext(ctx, executable, request.Arguments...)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGTERM) }
	command.Env = prepared.Environment
	command.Dir = request.Cwd
	command.ExtraFiles = inherited
	command.Stdout, command.Stderr = outputs.stdoutWrite, outputs.stderrWrite
	command.WaitDelay = processStopDelay
	if request.Tty != nil {
		command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		command.Stdin, command.Stderr = outputs.stdoutWrite, outputs.stdoutWrite
		if request.Tty.Term != "" {
			command.Env = append(slices.Clone(command.Env), "TERM="+request.Tty.Term)
		}
		process.terminal = outputs.stdoutRead
		process.stdin = terminalInput{file: outputs.stdoutRead}
	} else {
		process.stdin, err = command.StdinPipe()
	}
	if err != nil {
		cancel()
		close(done)
		outputs.close()
		_ = controlWrite.Close()
		prepared.abort()
		return nil, errProcessRefused
	}
	if request.credential != nil {
		command.SysProcAttr.Credential = request.credential
	}
	widenProcessInput(process.stdin)
	if err := command.Start(); err != nil {
		cancel()
		close(done)
		outputs.close()
		_ = controlWrite.Close()
		_ = process.stdin.Close()
		prepared.abort()
		return nil, errProcessRefused
	}
	if request.ArtifactDigest == "" {
		process.stream.holdUntilAttached()
	}
	copied := outputs.copyInto(process.stdout, process.stderr)
	process.pid = command.Process.Pid
	process.artifactDigest = request.ArtifactDigest
	process.keepsJobs = request.BackgroundJobs == "kept"
	process.stopRound = state.stopRound
	process.group = DirectGroup(process.pid)
	process.data = prepared.Data
	if prepared.Started != nil {
		prepared.Started(process)
	}
	go func() {
		admission, _ := base64.StdEncoding.Strict().DecodeString(request.Admission)
		if _, err := controlWrite.Write(admission); err != nil && !errors.Is(err, syscall.EPIPE) {
			cancel()
		}
	}()
	go func() {
		err := command.Wait()
		if ctx.Err() == nil {
			copied.settle(processStopDelay)
		}
		if process.keepsJobs && ctx.Err() == nil {
			process.leftJobs = state.keepJobs(process.id, process.group, process.stopRound)
		} else {
			_ = process.group.Signal(syscall.SIGKILL)
		}
		copied.finish()
		process.exitCode = 0
		if err != nil && !(errors.Is(err, exec.ErrWaitDelay) && command.ProcessState != nil && command.ProcessState.Success()) {
			process.exitCode = -1
			var exited *exec.ExitError
			if errors.As(err, &exited) {
				process.exitCode = exited.ExitCode()
				if status, ok := exited.Sys().(syscall.WaitStatus); ok && status.Signaled() {
					process.exitSignal = signalName(status.Signal())
				}
			}
		}
		if prepared.Exited != nil {
			prepared.Exited(process.exitCode, process.exitSignal)
		}
		close(process.done)
		cancel()
		_ = controlWrite.Close()
	}()
	return process, nil
}

func (state *execRuntimeState) running(leaseID string, epoch uint64, processID string) *Process {
	process := state.process
	if process == nil || process.id != processID {
		process = state.joined[processID]
	}
	if process == nil || process.leaseID != leaseID || process.epoch != epoch {
		return nil
	}
	select {
	case <-process.done:
		return nil
	default:
		return process
	}
}

func (state *execRuntimeState) launch(request ProcessRequest, egressEnvironment []string, hook SpawnHook) (*Process, error) {
	launch, err := hook.Launch(func(processID string) *Process {
		return state.running(request.LeaseID, request.Epoch, processID)
	}, &request, egressEnvironment)
	if err != nil {
		return nil, err
	}
	ctx, cancel := execProcessDeadline(request.TimeoutMs)
	done := make(chan struct{})
	process := &Process{id: request.ProcessID, leaseID: request.LeaseID, epoch: request.Epoch, cancel: cancel, done: done, pid: launch.PID, group: launch.Group, keepsJobs: request.BackgroundJobs == "kept", stopRound: state.stopRound}
	process.stream = newExecProcessStream(ctx, done)
	process.stdout, process.stderr = process.stream.stdout, process.stream.stderr
	process.stdin = launch.Stdin
	process.stream.end = func() {
		cancel()
		_ = process.stdin.Close()
	}
	process.stream.holdUntilAttached()
	outputs := &processOutputPipes{stdoutRead: launch.StdoutRead, stdoutWrite: launch.StdoutWrite, stderrRead: launch.StderrRead, stderrWrite: launch.StderrWrite}
	widenProcessInput(process.stdin)
	go func() {
		admission, _ := base64.StdEncoding.Strict().DecodeString(request.Admission)
		if _, err := launch.Control.Write(admission); err != nil && !errors.Is(err, syscall.EPIPE) {
			cancel()
		}
	}()
	go func() {
		copied := outputs.copyInto(process.stdout, process.stderr)
		exitCode, exitSignal := launch.Wait(ctx)
		if ctx.Err() == nil {
			copied.settle(processStopDelay)
		}
		process.exitCode, process.exitSignal = exitCode, exitSignal
		if process.keepsJobs && ctx.Err() == nil && launch.KeepsJobs {
			process.leftJobs = state.keepJobs(process.id, launch.Group, process.stopRound)
		} else {
			_ = launch.Group.Signal(syscall.SIGKILL)
			launch.Group.Release()
		}
		copied.finish()
		close(process.done)
		cancel()
		_ = launch.Control.Close()
	}()
	return process, nil
}

var signalNames = map[syscall.Signal]string{
	syscall.SIGHUP:    "SIGHUP",
	syscall.SIGINT:    "SIGINT",
	syscall.SIGQUIT:   "SIGQUIT",
	syscall.SIGILL:    "SIGILL",
	syscall.SIGTRAP:   "SIGTRAP",
	syscall.SIGABRT:   "SIGABRT",
	syscall.SIGBUS:    "SIGBUS",
	syscall.SIGFPE:    "SIGFPE",
	syscall.SIGKILL:   "SIGKILL",
	syscall.SIGUSR1:   "SIGUSR1",
	syscall.SIGSEGV:   "SIGSEGV",
	syscall.SIGUSR2:   "SIGUSR2",
	syscall.SIGPIPE:   "SIGPIPE",
	syscall.SIGALRM:   "SIGALRM",
	syscall.SIGTERM:   "SIGTERM",
	syscall.SIGXCPU:   "SIGXCPU",
	syscall.SIGXFSZ:   "SIGXFSZ",
	syscall.SIGCHLD:   "SIGCHLD",
	syscall.SIGCONT:   "SIGCONT",
	syscall.SIGSTOP:   "SIGSTOP",
	syscall.SIGTSTP:   "SIGTSTP",
	syscall.SIGTTIN:   "SIGTTIN",
	syscall.SIGTTOU:   "SIGTTOU",
	syscall.SIGURG:    "SIGURG",
	syscall.SIGVTALRM: "SIGVTALRM",
	syscall.SIGPROF:   "SIGPROF",
	syscall.SIGWINCH:  "SIGWINCH",
	syscall.SIGIO:     "SIGIO",
	syscall.SIGSYS:    "SIGSYS",
}

func signalName(signal syscall.Signal) string {
	if name, known := signalNames[signal]; known {
		return name
	}
	return "SIG" + strconv.Itoa(int(signal))
}
