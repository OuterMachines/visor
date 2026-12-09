package visor

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	execPortProtocol         = "visor.port.v1"
	execPortResponseProtocol = "visor.port-response.v1"
	execPortMaximumStreams   = 256
	execPortDialTimeout      = 5 * time.Second
)

var errPortRefused = errors.New("port_refused")

type execPortRequest struct {
	commandID string
	leaseID   string
	epoch     uint64
	action    string
	port      int
	streamID  uint64
	writes    []execEgressWrite
	paused    []uint64
	wait      time.Duration
}

type execPortResponse struct {
	Protocol  string                   `json:"protocol"`
	CommandID string                   `json:"commandId"`
	LeaseID   string                   `json:"leaseId"`
	Epoch     uint64                   `json:"epoch"`
	Action    string                   `json:"action"`
	StreamID  uint64                   `json:"streamId"`
	Refused   string                   `json:"refused"`
	Streams   []execEgressStreamReport `json:"streams"`
}

type execPortStream struct {
	*execEgressStream
	leaseID string
	epoch   uint64
}

type execPortState struct {
	mu      sync.Mutex
	streams map[uint64]*execPortStream
	nextID  uint64
	cursor  uint64
	changed chan struct{}
}

func decodePortRequest(fields map[string]json.RawMessage) (execPortRequest, error) {
	action, err := decodeString(fields["action"])
	if err != nil {
		return execPortRequest{}, errInvalidFrame
	}
	keys := []string{"protocol", "commandId", "leaseId", "epoch", "action"}
	switch action {
	case "port_dial":
		keys = append(keys, "port")
	case "port_exchange":
		keys = append(keys, "streams", "paused", "waitMs")
	case "port_send":
		keys = append(keys, "streams")
	case "port_reset":
		keys = append(keys, "streamId")
	default:
		return execPortRequest{}, errInvalidFrame
	}
	if !exactKeys(fields, keys...) {
		return execPortRequest{}, errInvalidFrame
	}
	request := execPortRequest{action: action}
	if request.commandID, err = decodeReference(fields["commandId"]); err != nil {
		return execPortRequest{}, err
	}
	if request.leaseID, err = decodeReference(fields["leaseId"]); err != nil {
		return execPortRequest{}, err
	}
	if request.epoch, err = decodeEpoch(fields["epoch"]); err != nil {
		return execPortRequest{}, err
	}
	switch action {
	case "port_dial":
		port, ok := decodeNonNegativeInteger(fields["port"], 65_535)
		if !ok || port < 1 {
			return execPortRequest{}, errInvalidFrame
		}
		request.port = int(port)
	case "port_reset":
		identifier, ok := decodeNonNegativeInteger(fields["streamId"], maximumSafeStreamID)
		if !ok || identifier == 0 {
			return execPortRequest{}, errInvalidFrame
		}
		request.streamID = uint64(identifier)
	case "port_exchange", "port_send":
		if action == "port_exchange" {
			wait, ok := decodeNonNegativeInteger(fields["waitMs"], execEgressMaximumWaitMilliseconds)
			if !ok {
				return execPortRequest{}, errInvalidFrame
			}
			request.wait = time.Duration(wait) * time.Millisecond
			paused, ok := decodeStrictArray(fields["paused"])
			if !ok || len(paused) > execPortMaximumStreams {
				return execPortRequest{}, errInvalidFrame
			}
			for _, raw := range paused {
				identifier, ok := decodeNonNegativeInteger(raw, maximumSafeStreamID)
				if !ok || identifier == 0 {
					return execPortRequest{}, errInvalidFrame
				}
				request.paused = append(request.paused, uint64(identifier))
			}
		}
		writes, err := decodePortWrites(fields["streams"])
		if err != nil {
			return execPortRequest{}, err
		}
		request.writes = writes
	}
	return request, nil
}

func decodePortWrites(raw json.RawMessage) ([]execEgressWrite, error) {
	items, ok := decodeStrictArray(raw)
	if !ok || len(items) > execPortMaximumStreams {
		return nil, errInvalidFrame
	}
	seen := make(map[uint64]struct{}, len(items))
	total := 0
	writes := make([]execEgressWrite, 0, len(items))
	for _, item := range items {
		object, err := decodeStrictObject(item)
		if err != nil || !exactKeys(object, "streamId", "data", "close") {
			return nil, errInvalidFrame
		}
		identifier, ok := decodeNonNegativeInteger(object["streamId"], maximumSafeStreamID)
		if !ok || identifier == 0 {
			return nil, errInvalidFrame
		}
		if _, duplicate := seen[uint64(identifier)]; duplicate {
			return nil, errInvalidFrame
		}
		seen[uint64(identifier)] = struct{}{}
		encoded, err := decodeString(object["data"])
		if err != nil {
			return nil, errInvalidFrame
		}
		data, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil {
			return nil, errInvalidFrame
		}
		total += len(data)
		if total > execEgressMaximumFrameDataBytes {
			return nil, errInvalidFrame
		}
		closeStream := string(object["close"]) == "true"
		if !closeStream && string(object["close"]) != "false" {
			return nil, errInvalidFrame
		}
		writes = append(writes, execEgressWrite{streamID: uint64(identifier), data: data, close: closeStream})
	}
	return writes, nil
}

func (server *Server) processPort(request execPortRequest) (execPortResponse, error) {
	server.mu.RLock()
	current := server.current
	terminal := server.terminal
	server.mu.RUnlock()
	if terminal || current == nil || request.leaseID != current.LeaseID || request.epoch != current.Epoch {
		return execPortResponse{}, errPortRefused
	}
	state := &server.ports
	response := execPortResponse{
		Protocol:  execPortResponseProtocol,
		CommandID: request.commandID,
		LeaseID:   request.leaseID,
		Epoch:     request.epoch,
		Action:    request.action,
		Streams:   []execEgressStreamReport{},
	}
	switch request.action {
	case "port_dial":
		identifier, refused := state.dial(request)
		response.StreamID = identifier
		response.Refused = refused
	case "port_reset":
		state.reset(request.streamID)
	case "port_send":
		response.Streams = state.send(request)
	case "port_exchange":
		response.Streams = state.exchange(request)
	}
	return response, nil
}

func portDialRefusal(err error) string {
	var operation *net.OpError
	if errors.As(err, &operation) && operation.Timeout() {
		return "timed_out"
	}
	return "nothing_listens"
}

func (state *execPortState) dial(request execPortRequest) (uint64, string) {
	state.mu.Lock()
	if state.streams == nil {
		state.streams = make(map[uint64]*execPortStream)
		state.changed = make(chan struct{}, 1)
	}
	full := len(state.streams) >= execPortMaximumStreams
	state.mu.Unlock()
	if full {
		return 0, "too_many_connections"
	}
	port := strconv.Itoa(request.port)
	connection, err := net.DialTimeout("tcp4", "127.0.0.1:"+port, execPortDialTimeout)
	if err != nil {
		connection, err = net.DialTimeout("tcp6", "[::1]:"+port, execPortDialTimeout)
	}
	if err != nil {
		return 0, portDialRefusal(err)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.streams) >= execPortMaximumStreams {
		_ = connection.Close()
		return 0, "too_many_connections"
	}
	state.nextID++
	stream := &execPortStream{
		execEgressStream: &execEgressStream{id: state.nextID, connection: connection, notify: state.changed, announced: true},
		leaseID:          request.leaseID,
		epoch:            request.epoch,
	}
	stream.changed = sync.NewCond(&stream.mu)
	state.streams[stream.id] = stream
	go stream.read()
	go stream.write()
	return stream.id, ""
}

func (stream *execPortStream) write() {
	for {
		stream.mu.Lock()
		for stream.inbound.Len() == 0 && !stream.hostClosed && !stream.writeDone {
			stream.changed.Wait()
		}
		if stream.writeDone {
			stream.mu.Unlock()
			return
		}
		if stream.inbound.Len() == 0 && stream.hostClosed {
			stream.writeDone = true
			stream.changed.Broadcast()
			stream.mu.Unlock()
			if half, ok := stream.connection.(interface{ CloseWrite() error }); ok {
				_ = half.CloseWrite()
			} else {
				_ = stream.connection.Close()
			}
			signalExecEgress(stream.notify)
			return
		}
		pending := bytes.Clone(stream.inbound.Bytes())
		stream.mu.Unlock()
		written, err := stream.connection.Write(pending)
		stream.mu.Lock()
		stream.inbound.Next(written)
		if err != nil {
			stream.writeDone = true
			stream.writeFailed = true
			stream.readDone = true
			stream.inbound.Reset()
		}
		stream.changed.Broadcast()
		stream.mu.Unlock()
		signalExecEgress(stream.notify)
		if err != nil {
			_ = stream.connection.Close()
			return
		}
	}
}

func (state *execPortState) owned(request execPortRequest, identifier uint64) *execPortStream {
	stream := state.streams[identifier]
	if stream == nil || stream.leaseID != request.leaseID || stream.epoch != request.epoch {
		return nil
	}
	return stream
}

func (state *execPortState) reset(identifier uint64) {
	state.mu.Lock()
	defer state.mu.Unlock()
	if stream := state.streams[identifier]; stream != nil {
		state.drop(identifier, stream)
	}
}

func (state *execPortState) drop(identifier uint64, stream *execPortStream) {
	stream.mu.Lock()
	stream.readDone = true
	stream.writeDone = true
	stream.changed.Broadcast()
	stream.mu.Unlock()
	_ = stream.connection.Close()
	delete(state.streams, identifier)
}

func (state *execPortState) send(request execPortRequest) []execEgressStreamReport {
	state.mu.Lock()
	defer state.mu.Unlock()
	reports := make([]execEgressStreamReport, 0, len(request.writes))
	for _, write := range request.writes {
		stream := state.owned(request, write.streamID)
		if stream == nil {
			reports = append(reports, execEgressStreamReport{StreamID: write.streamID, Closed: true, Reset: true})
			continue
		}
		accepted, _ := stream.accept(write, 0)
		reports = append(reports, execEgressStreamReport{StreamID: write.streamID, Accepted: accepted})
	}
	return reports
}

func (state *execPortState) exchange(request execPortRequest) []execEgressStreamReport {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.streams == nil {
		state.streams = make(map[uint64]*execPortStream)
		state.changed = make(chan struct{}, 1)
	}
	accepted := make([]int, len(request.writes))
	paused := make(map[uint64]struct{}, len(request.paused))
	for _, identifier := range request.paused {
		paused[identifier] = struct{}{}
	}
	deadline := time.Now().Add(request.wait)
	for {
		reports, progressed := state.collect(request, accepted, paused)
		remaining := time.Until(deadline)
		if progressed || remaining <= 0 {
			return reports
		}
		changed := state.changed
		state.mu.Unlock()
		timer := time.NewTimer(remaining)
		select {
		case <-changed:
		case <-timer.C:
		}
		timer.Stop()
		state.mu.Lock()
	}
}

func (state *execPortState) collect(request execPortRequest, accepted []int, paused map[uint64]struct{}) ([]execEgressStreamReport, bool) {
	progressed := false
	reports := map[uint64]*execEgressStreamReport{}
	for index, write := range request.writes {
		stream := state.owned(request, write.streamID)
		if stream == nil {
			reports[write.streamID] = &execEgressStreamReport{StreamID: write.streamID, Closed: true, Reset: true}
			progressed = true
			continue
		}
		taken, moved := stream.accept(write, accepted[index])
		accepted[index] = taken
		progressed = progressed || moved
		reports[write.streamID] = &execEgressStreamReport{StreamID: write.streamID, Accepted: taken}
	}
	identifiers := make([]uint64, 0, len(state.streams))
	for identifier, stream := range state.streams {
		if stream.leaseID == request.leaseID && stream.epoch == request.epoch {
			identifiers = append(identifiers, identifier)
		}
	}
	slices.Sort(identifiers)
	start, _ := slices.BinarySearch(identifiers, state.cursor+1)
	remaining := execEgressMaximumFrameDataBytes
	served := false
	for _, identifier := range slices.Concat(identifiers[start:], identifiers[:start]) {
		stream := state.streams[identifier]
		_, held := paused[identifier]
		stream.mu.Lock()
		report := reports[identifier]
		include := report != nil
		if report == nil {
			report = &execEgressStreamReport{StreamID: identifier}
		}
		if !held && stream.outbound.Len() > 0 && remaining > 0 {
			take := min(stream.outbound.Len(), remaining)
			report.Data = base64.StdEncoding.EncodeToString(stream.outbound.Next(take))
			remaining -= take
			include = true
			progressed = true
			if !served {
				state.cursor = identifier
				served = true
			}
			stream.changed.Broadcast()
		}
		if !held && stream.readDone && stream.outbound.Len() == 0 && !stream.reported {
			stream.reported = true
			report.Closed = true
			include = true
			progressed = true
		} else if stream.reported {
			report.Closed = true
		}
		if stream.writeFailed || (stream.readFailed && stream.reported) {
			report.Reset = true
			include = true
			progressed = true
			stream.writeDone = true
			stream.changed.Broadcast()
		}
		finished := stream.reported && stream.writeDone
		stream.mu.Unlock()
		if include {
			reports[identifier] = report
		}
		if finished {
			_ = stream.connection.Close()
			delete(state.streams, identifier)
		}
	}
	ordered := make([]execEgressStreamReport, 0, len(reports))
	for _, report := range reports {
		ordered = append(ordered, *report)
	}
	sort.Slice(ordered, func(left, right int) bool { return ordered[left].StreamID < ordered[right].StreamID })
	return ordered, progressed
}

func (state *execPortState) close() {
	state.mu.Lock()
	defer state.mu.Unlock()
	for identifier, stream := range state.streams {
		state.drop(identifier, stream)
	}
}
