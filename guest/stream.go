package visor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	streamStdout             byte = 1
	streamStderr             byte = 2
	streamExit               byte = 3
	streamInputWritten       byte = 4
	streamPing               byte = 5
	streamPong               byte = 6
	streamInputRefused       byte = 7
	streamStdin              byte = 1
	streamCloseStdin         byte = 2
	streamAcknowledge        byte = 3
	streamEnd                byte = 4
	processStreamPingEvery        = 120 * time.Second
	processStreamPingWait         = 60 * time.Second
	processStreamPingsMissed      = 3
	processStreamHold             = 60 * time.Second
	processStreamChunk            = 1_048_576
	processInputWindow            = 262_144
	processInputWriteChunk        = 65_536
	processOutputBound            = 1_048_576
	processPipeReadBytes          = 65_536
	processPipeDrainBytes         = 1_048_576
	processOutputMarks            = 65_536
	processStreamPongsHeld        = 4
	processInputCreditReturn      = processInputWindow / 4
)

var (
	errStreamEnded        = refusedBecause(errProcessRefused, "the process's stream has ended or its process is unknown")
	errStreamUnread       = refusedBecause(errProcessRefused, "the exec server ended the process because no reader came within 60 seconds")
	errStreamOpeningStale = refusedBecause(errProcessRefused, "a newer opening of this stream was already taken, so this one was refused and the stream left as it is")
	errStreamAhead        = refusedBecause(errProcessRefused, "the stream was resumed past the bytes the exec server sent")
	errInputOverWindow    = refusedBecause(errProcessRefused, "the reader sent more input than the exec server's window holds")
	errStreamConnected    = refusedBecause(errProcessRefused, "the process already has a reader, and only a resume replaces it")
)

type execProcessExit struct {
	ExitCode   *int   `json:"exitCode"`
	ExitSignal string `json:"exitSignal,omitempty"`
	Jobs       bool   `json:"jobs,omitempty"`
	TimedOut   bool   `json:"timedOut,omitempty"`
}

type execProcessOutputMark struct {
	end   int64
	write uint64
}

type execProcessOutput struct {
	shared  *execProcessStream
	base    int64
	sent    int64
	sentMax int64
	pending []byte
	marks   []execProcessOutputMark
}

type execProcessStream struct {
	mu           sync.Mutex
	changed      *sync.Cond
	inputChanged *sync.Cond
	ctx          context.Context
	writes       uint64
	last         *execProcessOutput
	stdout       *execProcessOutput
	stderr       *execProcessOutput
	done         <-chan struct{}
	generation   uint64
	connection   deadlineConnection
	hold         *time.Timer
	ended        bool
	expired      bool
	opening      uint64
	end          func()
	forget       func()
	input        []byte
	received     int64
	written      int64
	reported     int64
	closeInput   bool
	inputClosed  bool
	inputRefused bool
	refusalSent  bool
	inputWriter  bool
	pingNonce    uint64
	pingSent     bool
	pingDue      bool
	pongNonce    uint64
	answered     uint64
	pongs        []uint64
}

func newExecProcessStream(ctx context.Context, done <-chan struct{}) *execProcessStream {
	stream := &execProcessStream{ctx: ctx, done: done}
	stream.changed = sync.NewCond(&stream.mu)
	stream.inputChanged = sync.NewCond(&stream.mu)
	stream.stdout = &execProcessOutput{shared: stream}
	stream.stderr = &execProcessOutput{shared: stream}
	go func() {
		<-ctx.Done()
		stream.wake()
	}()
	go func() {
		<-done
		stream.wake()
	}()
	return stream
}

func (stream *execProcessStream) wake() {
	stream.mu.Lock()
	stream.changed.Broadcast()
	stream.inputChanged.Broadcast()
	stream.mu.Unlock()
}

func (output *execProcessOutput) Write(data []byte) (int, error) {
	stream := output.shared
	stream.mu.Lock()
	defer stream.mu.Unlock()
	written := 0
	for len(data) > 0 {
		for len(output.pending) >= processOutputBound && stream.ctx.Err() == nil && !stream.ended {
			stream.changed.Wait()
		}
		if stream.ended {
			return written + len(data), nil
		}
		if err := stream.ctx.Err(); err != nil {
			return written, err
		}
		count := min(len(data), processOutputBound-len(output.pending))
		output.pending = append(output.pending, data[:count]...)
		end := output.base + int64(len(output.pending))
		if stream.last == output && len(output.marks) > 0 {
			output.marks[len(output.marks)-1].end = end
		} else {
			stream.writes++
			stream.last = output
			output.marks = append(output.marks, execProcessOutputMark{end: end, write: stream.writes})
			if len(output.marks) > processOutputMarks {
				output.coalesceMarks()
			}
		}
		stream.changed.Broadcast()
		written += count
		data = data[count:]
	}
	return written, nil
}

func (output *execProcessOutput) coalesceMarks() {
	older := len(output.marks) / 2 &^ 1
	kept := output.marks[:0]
	for index := 0; index < older; index += 2 {
		mark := output.marks[index]
		mark.end = output.marks[index+1].end
		kept = append(kept, mark)
	}
	kept = append(kept, output.marks[older:]...)
	clear(output.marks[len(kept):])
	output.marks = kept
}

func (output *execProcessOutput) end() int64 {
	return output.base + int64(len(output.pending))
}

func (output *execProcessOutput) drop(offset int64) {
	if offset <= output.base {
		return
	}
	output.pending = output.pending[offset-output.base:]
	output.base = offset
	output.sent = max(output.sent, offset)
	output.sentMax = max(output.sentMax, offset)
	kept := sort.Search(len(output.marks), func(index int) bool { return output.marks[index].end > offset })
	output.marks = output.marks[kept:]
	if len(output.pending) == 0 {
		output.pending = nil
	}
	output.shared.changed.Broadcast()
}

func (output *execProcessOutput) free() {
	output.base = output.end()
	output.pending = nil
	output.marks = nil
}

func (output *execProcessOutput) acknowledged() int64 {
	output.shared.mu.Lock()
	defer output.shared.mu.Unlock()
	return output.base
}

func (output *execProcessOutput) unsentWrite() (uint64, bool) {
	if output.sent >= output.end() {
		return 0, false
	}
	index := sort.Search(len(output.marks), func(index int) bool { return output.marks[index].end > output.sent })
	return output.marks[index].write, true
}

func (output *execProcessOutput) takeBefore(other uint64, bounded bool) []byte {
	limit := output.sent + processStreamChunk
	end := output.end()
	if bounded {
		index := sort.Search(len(output.marks), func(index int) bool { return output.marks[index].end > output.sent })
		end = output.sent
		for index < len(output.marks) && output.marks[index].write < other && end < limit {
			end = output.marks[index].end
			index++
		}
	}
	end = min(end, limit)
	chunk := output.pending[output.sent-output.base : end-output.base : end-output.base]
	output.sent = end
	output.sentMax = max(output.sentMax, end)
	return chunk
}

func (stream *execProcessStream) exited() bool {
	select {
	case <-stream.done:
		return true
	default:
		return false
	}
}

type streamItem struct {
	kind    byte
	payload []byte
}

func (stream *execProcessStream) next(generation uint64, exitSent bool) (streamItem, bool) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	for {
		if stream.generation != generation || stream.ended {
			return streamItem{}, false
		}
		if len(stream.pongs) > 0 {
			var payload [8]byte
			binary.BigEndian.PutUint64(payload[:], stream.pongs[0])
			stream.pongs = stream.pongs[1:]
			return streamItem{kind: streamPong, payload: payload[:]}, true
		}
		if stream.pingDue {
			stream.pingDue = false
			var payload [8]byte
			binary.BigEndian.PutUint64(payload[:], stream.pingNonce)
			return streamItem{kind: streamPing, payload: payload[:]}, true
		}
		if stream.inputRefused && !stream.refusalSent && !exitSent {
			stream.refusalSent = true
			var payload [8]byte
			binary.BigEndian.PutUint64(payload[:], uint64(stream.written))
			return streamItem{kind: streamInputRefused, payload: payload[:]}, true
		}
		if stream.written-stream.reported >= processInputCreditReturn || (stream.written > stream.reported && stream.written == stream.received) {
			stream.reported = stream.written
			var payload [8]byte
			binary.BigEndian.PutUint64(payload[:], uint64(stream.written))
			return streamItem{kind: streamInputWritten, payload: payload[:]}, true
		}
		outWrite, outUnsent := stream.stdout.unsentWrite()
		errWrite, errUnsent := stream.stderr.unsentWrite()
		if outUnsent && (!errUnsent || outWrite < errWrite) {
			return streamItem{kind: streamStdout, payload: stream.stdout.takeBefore(errWrite, errUnsent)}, true
		}
		if errUnsent {
			return streamItem{kind: streamStderr, payload: stream.stderr.takeBefore(outWrite, outUnsent)}, true
		}
		if !exitSent && stream.exited() {
			return streamItem{kind: streamExit}, true
		}
		stream.changed.Wait()
	}
}

func (stream *execProcessStream) open(connection deadlineConnection, stdoutOffset int64, stderrOffset int64, resume bool, opening uint64) (uint64, int64, error) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.ended && stream.expired {
		return 0, 0, errStreamUnread
	}
	if stream.ended {
		return 0, 0, errStreamEnded
	}
	if opening != 0 && opening <= stream.opening {
		return 0, 0, errStreamOpeningStale
	}
	if !resume && stream.connection != nil {
		return 0, 0, errStreamConnected
	}
	for _, resumed := range []struct {
		output *execProcessOutput
		offset int64
	}{{stream.stdout, stdoutOffset}, {stream.stderr, stderrOffset}} {
		if resumed.offset > resumed.output.sentMax {
			stream.finishLocked()
			return 0, 0, errStreamAhead
		}
	}
	if stream.connection != nil {
		_ = stream.connection.Close()
	}
	if stream.hold != nil {
		stream.hold.Stop()
		stream.hold = nil
	}
	stream.generation++
	if opening != 0 {
		stream.opening = opening
	}
	stream.connection = connection
	stream.stdout.sent = max(stdoutOffset, stream.stdout.base)
	stream.stderr.sent = max(stderrOffset, stream.stderr.base)
	stream.reported = 0
	if stream.written > 0 {
		stream.reported = -1
	}
	stream.pingSent = false
	stream.pingDue = false
	stream.pongs = nil
	stream.refusalSent = false
	stream.changed.Broadcast()
	return stream.generation, stream.received, nil
}

func (stream *execProcessStream) resumedAt() (int64, int64) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return stream.stdout.sent, stream.stderr.sent
}

func (stream *execProcessStream) lost(generation uint64) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.generation != generation || stream.ended {
		return
	}
	stream.connection = nil
	stream.hold = time.AfterFunc(processStreamHold, func() { stream.expire(generation) })
	stream.changed.Broadcast()
}

func (stream *execProcessStream) expire(generation uint64) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.generation != generation || stream.connection != nil || stream.ended {
		return
	}
	if left := linkHost.holdLeft(processStreamHold); left > 0 {
		stream.hold = time.AfterFunc(left, func() { stream.expire(generation) })
		return
	}
	stream.expired = true
	stream.finishLocked()
}

func (stream *execProcessStream) finish(generation uint64) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.generation == generation && !stream.ended {
		stream.finishLocked()
	}
}

func (stream *execProcessStream) finishLocked() {
	stream.ended = true
	if stream.hold != nil {
		stream.hold.Stop()
		stream.hold = nil
	}
	stream.connection = nil
	stream.stdout.free()
	stream.stderr.free()
	stream.input = nil
	stream.closeInput = true
	stream.changed.Broadcast()
	stream.inputChanged.Broadcast()
	stream.end()
	if stream.forget != nil {
		go stream.forget()
	}
}

func (stream *execProcessStream) forgetWhenEnded(forget func()) bool {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.ended {
		return false
	}
	stream.forget = forget
	return true
}

func (stream *execProcessStream) acknowledge(generation uint64, stdoutOffset int64, stderrOffset int64) error {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.generation != generation || stream.ended {
		return errStreamReplaced
	}
	if stdoutOffset > stream.stdout.sent || stderrOffset > stream.stderr.sent {
		return errStreamAhead
	}
	stream.stdout.drop(stdoutOffset)
	stream.stderr.drop(stderrOffset)
	return nil
}

func (stream *execProcessStream) receiveInput(generation uint64, payload []byte) error {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.generation != generation || stream.ended {
		return errStreamReplaced
	}
	if stream.inputRefused {
		return nil
	}
	if stream.closeInput {
		return errInvalidFrame
	}
	if stream.inputClosed {
		return nil
	}
	if stream.received+int64(len(payload))-stream.written > processInputWindow {
		return errInputOverWindow
	}
	stream.input = append(stream.input, payload...)
	stream.received += int64(len(payload))
	stream.inputChanged.Broadcast()
	return nil
}

func (stream *execProcessStream) requestInputClose(generation uint64) error {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.generation != generation || stream.ended {
		return errStreamReplaced
	}
	stream.closeInput = true
	stream.inputChanged.Broadcast()
	return nil
}

func (stream *execProcessStream) answerPing(generation uint64, nonce uint64) error {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.generation != generation || stream.ended {
		return errStreamReplaced
	}
	if len(stream.pongs) >= processStreamPongsHeld {
		stream.pongs = stream.pongs[1:]
	}
	stream.pongs = append(stream.pongs, nonce)
	stream.changed.Broadcast()
	return nil
}

func (stream *execProcessStream) pong(generation uint64, nonce uint64) error {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.generation != generation || stream.ended {
		return errStreamReplaced
	}
	if stream.pingSent && nonce == stream.pingNonce {
		stream.answered = nonce
	}
	return nil
}

func (stream *execProcessStream) ping(generation uint64) (uint64, bool) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.generation != generation || stream.ended {
		return 0, false
	}
	stream.pingNonce++
	stream.pingSent = true
	stream.pingDue = true
	stream.changed.Broadcast()
	return stream.pingNonce, true
}

func (stream *execProcessStream) pinged(generation uint64, nonce uint64) bool {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return stream.generation != generation || stream.ended || stream.answered == nonce
}

func (stream *execProcessStream) keepalive(generation uint64, connection deadlineConnection, stopped <-chan struct{}) {
	missed := 0
	for {
		select {
		case <-stopped:
			return
		case <-time.After(processStreamPingEvery):
		}
		nonce, current := stream.ping(generation)
		if !current {
			return
		}
		select {
		case <-stopped:
			return
		case <-time.After(processStreamPingWait):
		}
		if stream.pinged(generation, nonce) {
			missed = 0
			continue
		}
		missed++
		if missed >= processStreamPingsMissed {
			_ = connection.Close()
			return
		}
	}
}

func (stream *execProcessStream) writeInput(stdin io.WriteCloser) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.inputWriter {
		return
	}
	stream.inputWriter = true
	go stream.pumpInput(stdin)
}

func (stream *execProcessStream) pumpInput(stdin io.WriteCloser) {
	stream.mu.Lock()
	for {
		for len(stream.input) == 0 && !stream.closeInput {
			stream.inputChanged.Wait()
		}
		if len(stream.input) == 0 {
			stream.inputClosed = true
			stream.mu.Unlock()
			_ = stdin.Close()
			return
		}
		chunk := stream.input[:min(len(stream.input), processInputWriteChunk)]
		stream.mu.Unlock()
		if writeAll(stdin, chunk) != nil {
			stream.mu.Lock()
			stream.inputRefused = stream.ctx.Err() == nil && !stream.exited()
			stream.inputClosed = true
			stream.input = nil
			stream.changed.Broadcast()
			stream.mu.Unlock()
			_ = stdin.Close()
			return
		}
		stream.mu.Lock()
		if stream.ended || len(stream.input) < len(chunk) {
			stream.inputClosed = true
			stream.mu.Unlock()
			_ = stdin.Close()
			return
		}
		stream.input = stream.input[len(chunk):]
		if len(stream.input) == 0 {
			stream.input = nil
		}
		stream.written += int64(len(chunk))
		stream.changed.Broadcast()
	}
}

func (stream *execProcessStream) exitRecord(process *Process) ([]byte, error) {
	exit := execProcessExit{ExitSignal: process.exitSignal, Jobs: process.leftJobs, TimedOut: process.timedOut}
	if process.exitSignal == "" {
		exitCode := process.exitCode
		exit.ExitCode = &exitCode
	}
	return json.Marshal(exit)
}

func (server *Server) attachProcess(request ProcessRequest, connection deadlineConnection) (*Process, uint64, []byte, error) {
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.terminal || server.current == nil || request.LeaseID != server.current.LeaseID || request.Epoch != server.current.Epoch {
		return nil, 0, nil, errProcessRefused
	}
	process := server.scripts.attachable(request.ProcessID, request.LeaseID, request.Epoch)
	state := &server.runtime
	state.mu.Lock()
	defer state.mu.Unlock()
	if process == nil {
		process = state.process
	}
	if process == nil || process.id != request.ProcessID {
		process = state.joined[request.ProcessID]
	}
	if process == nil || process.handedOver || process.leaseID != request.LeaseID || process.epoch != request.Epoch {
		return nil, 0, nil, errStreamEnded
	}
	generation, received, err := process.stream.open(connection, request.StdoutOffset, request.StderrOffset, request.Resume, request.Opening)
	if err != nil {
		return nil, 0, nil, err
	}
	process.attached = true
	holdMs := processStreamHold.Milliseconds()
	response := execProcessResponse{
		Protocol:  strings.Replace(request.Protocol, "visor.process.", "visor.process-response.", 1),
		CommandID: request.CommandID,
		LeaseID:   request.LeaseID,
		Epoch:     request.Epoch,
		ProcessID: request.ProcessID,
		State:     "running",
		Offset:    received,
		PID:       &process.pid,
		HoldMs:    &holdMs,
	}
	response.StdoutOffset, response.StderrOffset = process.stream.resumedAt()
	if process.stream.exited() {
		response.State = "draining"
	}
	if process.artifactDigest != "" {
		response.ArtifactDigest = &process.artifactDigest
	}
	payload, err := json.Marshal(response)
	if err != nil {
		return nil, 0, nil, errInvalidFrame
	}
	return process, generation, payload, nil
}

func (server *Server) streamProcess(connection deadlineConnection, process *Process, generation uint64, maximum uint32) error {
	stream := process.stream
	if err := connection.SetDeadline(time.Time{}); err != nil {
		stream.lost(generation)
		return errInvalidFrame
	}
	stopped := make(chan struct{})
	defer close(stopped)
	go stream.keepalive(generation, connection, stopped)
	received := make(chan error, 1)
	go func() {
		received <- receiveProcessInput(connection, stream, process.stdin, generation, maximum)
	}()
	sent := make(chan error, 1)
	go func() {
		sent <- server.sendProcessOutput(connection, process, generation)
	}()
	var err error
	select {
	case err = <-received:
	case err = <-sent:
	}
	if errors.Is(err, errStreamFinished) {
		stream.finish(generation)
		_ = connection.Close()
		return nil
	}
	stream.lost(generation)
	_ = connection.Close()
	if errors.Is(err, io.EOF) || errors.Is(err, errStreamReplaced) {
		return nil
	}
	if err != nil && !errors.Is(err, errFrameTruncated) {
		stream.finish(generation)
	}
	return err
}

var (
	errStreamFinished = errors.New("stream_finished")
	errStreamReplaced = errors.New("stream_replaced")
)

func (server *Server) sendProcessOutput(connection deadlineConnection, process *Process, generation uint64) error {
	exitSent := false
	for {
		item, current := process.stream.next(generation, exitSent)
		if !current {
			return errStreamReplaced
		}
		if item.kind == streamExit {
			payload, err := process.stream.exitRecord(process)
			if err != nil {
				return errInvalidFrame
			}
			item.payload = payload
			exitSent = true
		}
		var header [5]byte
		header[0] = item.kind
		binary.BigEndian.PutUint32(header[1:], uint32(len(item.payload)))
		frame := net.Buffers{header[:], item.payload}
		if _, err := frame.WriteTo(connection); err != nil {
			return io.EOF
		}
	}
}

func receiveProcessInput(connection io.Reader, stream *execProcessStream, stdin io.WriteCloser, generation uint64, maximum uint32) error {
	for {
		var header [5]byte
		if _, err := io.ReadFull(connection, header[:]); err != nil {
			return io.EOF
		}
		length := binary.BigEndian.Uint32(header[1:])
		if length > maximum {
			return errFrameTooLarge
		}
		payload := make([]byte, int(length))
		if _, err := io.ReadFull(connection, payload); err != nil {
			return errFrameTruncated
		}
		switch header[0] {
		case streamStdin:
			if err := stream.receiveInput(generation, payload); err != nil {
				return err
			}
			stream.writeInput(stdin)
		case streamCloseStdin:
			if length != 0 {
				return errInvalidFrame
			}
			if err := stream.requestInputClose(generation); err != nil {
				return err
			}
			stream.writeInput(stdin)
		case streamAcknowledge:
			if length != 16 {
				return errInvalidFrame
			}
			stdoutOffset := int64(binary.BigEndian.Uint64(payload[:8]))
			stderrOffset := int64(binary.BigEndian.Uint64(payload[8:]))
			if stdoutOffset < 0 || stderrOffset < 0 {
				return errInvalidFrame
			}
			if err := stream.acknowledge(generation, stdoutOffset, stderrOffset); err != nil {
				return err
			}
		case streamPing, streamPong:
			if length != 8 {
				return errInvalidFrame
			}
			nonce := binary.BigEndian.Uint64(payload)
			answer := stream.pong
			if header[0] == streamPing {
				answer = stream.answerPing
			}
			if err := answer(generation, nonce); err != nil {
				return err
			}
		case streamEnd:
			if length != 0 {
				return errInvalidFrame
			}
			return errStreamFinished
		default:
			return errInvalidFrame
		}
	}
}

type processOutputPipes struct {
	stdoutRead  *os.File
	stdoutWrite *os.File
	stderrRead  *os.File
	stderrWrite *os.File
}

func newProcessOutputPipes() (*processOutputPipes, error) {
	stdoutRead, stdoutWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stderrRead, stderrWrite, err := os.Pipe()
	if err != nil {
		_ = stdoutRead.Close()
		_ = stdoutWrite.Close()
		return nil, err
	}
	return &processOutputPipes{stdoutRead: stdoutRead, stdoutWrite: stdoutWrite, stderrRead: stderrRead, stderrWrite: stderrWrite}, nil
}

func (pipes *processOutputPipes) close() {
	for _, file := range []*os.File{pipes.stdoutRead, pipes.stdoutWrite, pipes.stderrRead, pipes.stderrWrite} {
		_ = file.Close()
	}
}

type processOutputCopies struct {
	pipes    *processOutputPipes
	copied   chan struct{}
	draining atomic.Bool
}

func (pipes *processOutputPipes) copyInto(stdout io.Writer, stderr io.Writer) *processOutputCopies {
	_ = pipes.stdoutWrite.Close()
	_ = pipes.stderrWrite.Close()
	copies := &processOutputCopies{pipes: pipes, copied: make(chan struct{})}
	var running sync.WaitGroup
	for _, pair := range []struct {
		from *os.File
		to   io.Writer
	}{{pipes.stdoutRead, stdout}, {pipes.stderrRead, stderr}} {
		running.Go(func() {
			copies.copyPipe(pair.from, pair.to)
		})
	}
	go func() {
		running.Wait()
		close(copies.copied)
	}()
	return copies
}

var processPipeBuffers = sync.Pool{New: func() any {
	buffer := make([]byte, processPipeReadBytes)
	return &buffer
}}

func (copies *processOutputCopies) copyPipe(from *os.File, to io.Writer) {
	held := processPipeBuffers.Get().(*[]byte)
	defer processPipeBuffers.Put(held)
	buffer := *held
	for {
		count, err := from.Read(buffer)
		if count > 0 {
			if _, writeErr := to.Write(buffer[:count]); writeErr != nil {
				return
			}
		}
		if err == nil {
			continue
		}
		if errors.Is(err, os.ErrDeadlineExceeded) && copies.draining.Load() {
			drainPipe(from, to, buffer)
		}
		return
	}
}

func drainPipe(from *os.File, to io.Writer, buffer []byte) {
	if from.SetReadDeadline(time.Time{}) != nil {
		return
	}
	raw, err := from.SyscallConn()
	if err != nil {
		return
	}
	for drained := 0; drained < processPipeDrainBytes; {
		count := 0
		var readErr error
		if err := raw.Read(func(descriptor uintptr) bool {
			count, readErr = syscall.Read(int(descriptor), buffer)
			return true
		}); err != nil || readErr != nil || count <= 0 {
			return
		}
		if _, err := to.Write(buffer[:count]); err != nil {
			return
		}
		drained += count
	}
}

func (copies *processOutputCopies) settle(grace time.Duration) {
	select {
	case <-copies.copied:
	case <-time.After(grace):
	}
}

func (copies *processOutputCopies) finish() {
	select {
	case <-copies.copied:
	default:
		copies.draining.Store(true)
		for _, file := range []*os.File{copies.pipes.stdoutRead, copies.pipes.stderrRead} {
			if file.SetReadDeadline(time.Now()) != nil {
				_ = file.Close()
			}
		}
		<-copies.copied
	}
	_ = copies.pipes.stdoutRead.Close()
	_ = copies.pipes.stderrRead.Close()
}

func (stream *execProcessStream) holdUntilAttached() {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	generation := stream.generation
	stream.hold = time.AfterFunc(processStreamHold, func() { stream.expire(generation) })
}
