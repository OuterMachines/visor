package visor

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	execEgressMaximumStreams          = 64
	execEgressFrameBytes              = 1_048_576
	execEgressFrameOverheadBytes      = 131_072
	execEgressMaximumFrameDataBytes   = (execEgressFrameBytes - execEgressFrameOverheadBytes) / 4 * 3
	execEgressMaximumBufferedBytes    = execEgressMaximumFrameDataBytes
	execEgressMaximumWaitMilliseconds = 1_000
	execEgressMaximumAuthorityBytes   = 16_384
	execEgressMaximumRouteGrants      = 64
	execEgressMaximumEnvironment      = 16 + 6*execEgressMaximumRouteGrants
	execEgressMaximumEnvironmentBytes = 131_072
	execEgressMaximumEnvironmentValue = 4096
	execEgressMaximumSystemBundle     = 8_388_608
	execEgressReadChunkBytes          = 65_536
	execEgressHeldWhileAway           = 5 * time.Minute
)

var errEgressRefused = errors.New("egress_refused")

var execEgressEnvironmentNames = map[string]struct{}{
	"https_proxy":         {},
	"HTTPS_PROXY":         {},
	"http_proxy":          {},
	"HTTP_PROXY":          {},
	"no_proxy":            {},
	"NO_PROXY":            {},
	"NODE_USE_ENV_PROXY":  {},
	"GIT_TERMINAL_PROMPT": {},
	"GH_TOKEN":            {},
	"GH_ENTERPRISE_TOKEN": {},
	"GH_HOST":             {},
	"GIT_CONFIG_COUNT":    {},
}

var execEgressGitConfigEntryName = regexp.MustCompile(`^GIT_CONFIG_(?:KEY|VALUE)_[0-9]{1,3}$`)

type execEgressTrustPaths struct {
	authority      string
	bundle         string
	anchor         string
	systemBundle   string
	systemOriginal string
	readOnlySystem bool
}

func execEgressTrust(statePath string) execEgressTrustPaths {
	root := statePath + ".egress"
	return execEgressTrustPaths{
		authority:      filepath.Join(root, "cell-egress-ca.pem"),
		bundle:         filepath.Join(root, "ca-bundle.pem"),
		anchor:         agentNames.EgressAnchor,
		systemBundle:   execEgressSystemBundlePath,
		systemOriginal: filepath.Join(root, "system-ca-bundle.orig.pem"),
		readOnlySystem: execEgressSystemBundleReadOnly,
	}
}

type execEgressEnvironmentEntry struct {
	name  string
	value string
}

type execEgressWrite struct {
	streamID uint64
	data     []byte
	close    bool
}

type execEgressRequest struct {
	protocol    string
	commandID   string
	leaseID     string
	epoch       uint64
	egressID    string
	action      string
	port        int
	authority   []byte
	environment []execEgressEnvironmentEntry
	services    []execEgressService
	writes      []execEgressWrite
	wait        time.Duration
}

type execEgressStreamReport struct {
	StreamID uint64 `json:"streamId"`
	Opened   bool   `json:"opened"`
	Accepted int    `json:"accepted"`
	Data     string `json:"data"`
	Closed   bool   `json:"closed"`
	Reset    bool   `json:"reset"`
}

type execEgressResponse struct {
	Protocol  string                   `json:"protocol"`
	CommandID string                   `json:"commandId"`
	LeaseID   string                   `json:"leaseId"`
	Epoch     uint64                   `json:"epoch"`
	Action    string                   `json:"action"`
	State     string                   `json:"state"`
	Port      int                      `json:"port"`
	Streams   []execEgressStreamReport `json:"streams"`
}

type execEgressStream struct {
	id          uint64
	connection  net.Conn
	notify      chan struct{}
	mu          sync.Mutex
	changed     *sync.Cond
	outbound    bytes.Buffer
	inbound     bytes.Buffer
	readDone    bool
	hostClosed  bool
	writeDone   bool
	writeFailed bool
	readFailed  bool
	announced   bool
	reported    bool
}

type execEgressState struct {
	mu          sync.Mutex
	trust       execEgressTrustPaths
	listener    net.Listener
	leaseID     string
	epoch       uint64
	port        int
	environment []string
	streams     map[uint64]*execEgressStream
	nextID      uint64
	cursor      uint64
	changed     chan struct{}
	accepting   sync.WaitGroup

	serviceListeners []net.Listener
}

func isEgressAction(action string) bool {
	return action == "egress_open" || action == "egress_exchange" || action == "egress_send" || action == "egress_close"
}

func execEgressEnvironmentNameAllowed(name string) bool {
	if _, present := execEgressEnvironmentNames[name]; present {
		return true
	}
	return execEgressGitConfigEntryName.MatchString(name)
}

func decodeEgressRequest(fields map[string]json.RawMessage, action string) (execEgressRequest, error) {
	keys := []string{"protocol", "commandId", "leaseId", "epoch", "action"}
	if _, present := fields["egressId"]; present {
		keys = append(keys, "egressId")
	}
	switch action {
	case "egress_open":
		keys = append(keys, "port", "certificateAuthority", "environment")
		if _, present := fields["services"]; present {
			keys = append(keys, "services")
		}
	case "egress_exchange":
		keys = append(keys, "streams", "waitMs")
	case "egress_send":
		keys = append(keys, "streams")
	case "egress_close":
	default:
		return execEgressRequest{}, errInvalidFrame
	}
	if !exactKeys(fields, keys...) {
		return execEgressRequest{}, errInvalidFrame
	}
	request := execEgressRequest{action: action}
	var err error
	if value, present := fields["egressId"]; present {
		if request.egressID, err = decodeReference(value); err != nil {
			return execEgressRequest{}, err
		}
	}
	if request.protocol, err = decodeString(fields["protocol"]); err != nil || request.protocol != "visor.process.v1" {
		return execEgressRequest{}, errInvalidFrame
	}
	if request.commandID, err = decodeReference(fields["commandId"]); err != nil {
		return execEgressRequest{}, err
	}
	if request.leaseID, err = decodeReference(fields["leaseId"]); err != nil {
		return execEgressRequest{}, err
	}
	if request.epoch, err = decodeEpoch(fields["epoch"]); err != nil {
		return execEgressRequest{}, err
	}
	switch action {
	case "egress_open":
		port, ok := decodeNonNegativeInteger(fields["port"], 65_535)
		if !ok || port < 1024 {
			return execEgressRequest{}, errInvalidFrame
		}
		request.port = int(port)
		encoded, err := decodeString(fields["certificateAuthority"])
		if err != nil {
			return execEgressRequest{}, errInvalidFrame
		}
		authority, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(authority) == 0 || len(authority) > execEgressMaximumAuthorityBytes || !singleCertificatePEM(authority) {
			return execEgressRequest{}, errInvalidFrame
		}
		request.authority = authority
		entries, ok := decodeStrictArray(fields["environment"])
		if !ok || len(entries) > execEgressMaximumEnvironment {
			return execEgressRequest{}, errInvalidFrame
		}
		seen := make(map[string]struct{}, len(entries))
		environmentBytes := 0
		gitConfigEntries := 0
		for _, raw := range entries {
			object, err := decodeStrictObject(raw)
			if err != nil || !exactKeys(object, "name", "value") {
				return execEgressRequest{}, errInvalidFrame
			}
			name, err := decodeString(object["name"])
			if err != nil || !execEgressEnvironmentNameAllowed(name) {
				return execEgressRequest{}, errInvalidFrame
			}
			if _, duplicate := seen[name]; duplicate {
				return execEgressRequest{}, errInvalidFrame
			}
			seen[name] = struct{}{}
			if execEgressGitConfigEntryName.MatchString(name) {
				gitConfigEntries++
				if gitConfigEntries > 6*execEgressMaximumRouteGrants {
					return execEgressRequest{}, errInvalidFrame
				}
			}
			value, err := decodeString(object["value"])
			if err != nil || len(value) > execEgressMaximumEnvironmentValue || bytes.IndexByte([]byte(value), 0) >= 0 {
				return execEgressRequest{}, errInvalidFrame
			}
			environmentBytes += len(name) + len(value)
			if environmentBytes > execEgressMaximumEnvironmentBytes {
				return execEgressRequest{}, errInvalidFrame
			}
			request.environment = append(request.environment, execEgressEnvironmentEntry{name: name, value: value})
		}
		if raw, present := fields["services"]; present {
			if request.services, err = decodeEgressServices(raw); err != nil {
				return execEgressRequest{}, err
			}
		}
	case "egress_exchange", "egress_send":
		if action == "egress_exchange" {
			wait, ok := decodeNonNegativeInteger(fields["waitMs"], execEgressMaximumWaitMilliseconds)
			if !ok {
				return execEgressRequest{}, errInvalidFrame
			}
			request.wait = time.Duration(wait) * time.Millisecond
		}
		items, ok := decodeStrictArray(fields["streams"])
		if !ok || len(items) > execEgressMaximumStreams {
			return execEgressRequest{}, errInvalidFrame
		}
		seen := make(map[uint64]struct{}, len(items))
		total := 0
		for _, raw := range items {
			object, err := decodeStrictObject(raw)
			if err != nil || !exactKeys(object, "streamId", "data", "close") {
				return execEgressRequest{}, errInvalidFrame
			}
			identifier, ok := decodeNonNegativeInteger(object["streamId"], maximumSafeStreamID)
			if !ok || identifier == 0 {
				return execEgressRequest{}, errInvalidFrame
			}
			if _, duplicate := seen[uint64(identifier)]; duplicate {
				return execEgressRequest{}, errInvalidFrame
			}
			seen[uint64(identifier)] = struct{}{}
			encoded, err := decodeString(object["data"])
			if err != nil {
				return execEgressRequest{}, errInvalidFrame
			}
			data, err := base64.StdEncoding.Strict().DecodeString(encoded)
			if err != nil {
				return execEgressRequest{}, errInvalidFrame
			}
			total += len(data)
			if total > execEgressMaximumFrameDataBytes {
				return execEgressRequest{}, errInvalidFrame
			}
			var closeStream bool
			if json.Unmarshal(object["close"], &closeStream) != nil || (string(object["close"]) != "true" && string(object["close"]) != "false") {
				return execEgressRequest{}, errInvalidFrame
			}
			request.writes = append(request.writes, execEgressWrite{streamID: uint64(identifier), data: data, close: closeStream})
		}
	}
	return request, nil
}

const maximumSafeStreamID = int64(9_007_199_254_740_991)

func singleCertificatePEM(encoded []byte) bool {
	block, rest := pem.Decode(encoded)
	return block != nil && block.Type == "CERTIFICATE" && len(block.Headers) == 0 && len(bytes.TrimSpace(rest)) == 0
}

func (server *Server) processEgress(request execEgressRequest) (execEgressResponse, error) {
	if request.action == "egress_exchange" || request.action == "egress_send" {
		return server.relayEgress(request)
	}
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.terminal || server.current == nil || request.leaseID != server.current.LeaseID || request.epoch != server.current.Epoch {
		return execEgressResponse{}, errEgressRefused
	}
	state := &server.egress
	if request.egressID != "" {
		server.egressMu.Lock()
		defer server.egressMu.Unlock()
		state = server.egressByID[request.egressID]
		if state == nil {
			if request.action == "egress_close" {
				return execEgressResponse{Protocol: "visor.process-response.v1", CommandID: request.commandID, LeaseID: request.leaseID, Epoch: request.epoch, Action: request.action, State: "closed", Streams: []execEgressStreamReport{}}, nil
			}
			if request.action != "egress_open" || len(server.egressByID) >= maximumConcurrentClients {
				return execEgressResponse{}, errEgressRefused
			}
			root := filepath.Join(filepath.Dir(server.egress.trust.authority), fmt.Sprintf("%x", sha256.Sum256([]byte(request.egressID))))
			trust := execEgressTrust(root)
			trust.systemBundle = server.egress.trust.systemBundle
			trust.readOnlySystem = true
			state = &execEgressState{trust: trust}
			if server.egressByID == nil {
				server.egressByID = make(map[string]*execEgressState)
			}
			server.egressByID[request.egressID] = state
		}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	response := execEgressResponse{
		Protocol:  "visor.process-response.v1",
		CommandID: request.commandID,
		LeaseID:   request.leaseID,
		Epoch:     request.epoch,
		Action:    request.action,
		State:     "closed",
		Streams:   []execEgressStreamReport{},
	}
	switch request.action {
	case "egress_open":
		if err := state.open(request); err != nil {
			if request.egressID != "" {
				state.closeLocked()
				if cleanupErr := os.RemoveAll(filepath.Dir(state.trust.authority)); cleanupErr != nil {
					return execEgressResponse{}, cleanupErr
				}
				delete(server.egressByID, request.egressID)
			}
			return execEgressResponse{}, err
		}
	case "egress_close":
		state.closeLocked()
		if request.egressID != "" {
			if err := os.RemoveAll(filepath.Dir(state.trust.authority)); err != nil {
				return response, err
			}
			delete(server.egressByID, request.egressID)
		}
	}
	if state.listener != nil {
		response.State = "listening"
		response.Port = state.port
	}
	return response, nil
}

func (server *Server) listeningEgress(request execEgressRequest) (*execEgressState, error) {
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.terminal || server.current == nil || request.leaseID != server.current.LeaseID || request.epoch != server.current.Epoch {
		return nil, errEgressRefused
	}
	if request.egressID == "" {
		return &server.egress, nil
	}
	server.egressMu.Lock()
	defer server.egressMu.Unlock()
	state := server.egressByID[request.egressID]
	if state == nil {
		return nil, errEgressRefused
	}
	return state, nil
}

func (server *Server) relayEgress(request execEgressRequest) (execEgressResponse, error) {
	state, err := server.listeningEgress(request)
	if err != nil {
		return execEgressResponse{}, err
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.listener == nil || state.leaseID != request.leaseID || state.epoch != request.epoch {
		return execEgressResponse{}, errEgressRefused
	}
	response := execEgressResponse{
		Protocol:  "visor.process-response.v1",
		CommandID: request.commandID,
		LeaseID:   request.leaseID,
		Epoch:     request.epoch,
		Action:    request.action,
		State:     "listening",
		Port:      state.port,
	}
	if request.action == "egress_send" {
		response.Streams = state.send(request.writes)
	} else {
		response.Streams = state.exchange(request.writes, request.wait)
	}
	return response, nil
}

func (state *execEgressState) open(request execEgressRequest) error {
	if err := state.trust.install(request.authority); err != nil {
		return errEgressRefused
	}
	if state.listener != nil && state.port == request.port && state.leaseID == request.leaseID && state.epoch < request.epoch {
		state.epoch = request.epoch
	}
	if state.listener != nil && (state.port != request.port || state.leaseID != request.leaseID || state.epoch != request.epoch) {
		state.closeLocked()
	}
	if state.listener != nil {
		for identifier, stream := range state.streams {
			if stream.announced {
				state.dropStream(identifier, stream)
			}
		}
	}
	if state.listener == nil {
		listener, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(request.port))
		if err != nil {
			return errEgressRefused
		}
		state.listener = listener
		state.port = request.port
		state.leaseID = request.leaseID
		state.epoch = request.epoch
		state.streams = make(map[uint64]*execEgressStream)
		state.changed = make(chan struct{}, 1)
		state.accepting.Add(1)
		go state.accept(listener)
	}
	environment := make([]string, 0, len(request.environment)+5)
	for _, entry := range request.environment {
		environment = append(environment, entry.name+"="+entry.value)
	}
	environment = append(environment,
		"SSL_CERT_FILE="+state.trust.bundle,
		"CURL_CA_BUNDLE="+state.trust.bundle,
		"REQUESTS_CA_BUNDLE="+state.trust.bundle,
		"GIT_SSL_CAINFO="+state.trust.bundle,
		"NODE_EXTRA_CA_CERTS="+state.trust.authority,
	)
	environment = append(environment, state.openServices(request.services, execEgressProxyAuthorization(request.environment))...)
	sort.Strings(environment)
	state.environment = environment
	return nil
}

func (state *execEgressState) accept(listener net.Listener) {
	defer state.accepting.Done()
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		state.mu.Lock()
		if state.listener != listener || len(state.streams) >= execEgressMaximumStreams {
			state.mu.Unlock()
			_ = connection.Close()
			continue
		}
		state.nextID++
		stream := &execEgressStream{id: state.nextID, connection: connection, notify: state.changed}
		stream.changed = sync.NewCond(&stream.mu)
		state.streams[stream.id] = stream
		state.mu.Unlock()
		signalExecEgress(stream.notify)
		go stream.read()
		go stream.write()
	}
}

func (stream *execEgressStream) read() {
	buffer := make([]byte, execEgressReadChunkBytes)
	for {
		stream.mu.Lock()
		for stream.outbound.Len() >= execEgressMaximumBufferedBytes && !stream.readDone {
			stream.changed.Wait()
		}
		done := stream.readDone
		stream.mu.Unlock()
		if done {
			return
		}
		count, err := stream.connection.Read(buffer)
		stream.mu.Lock()
		if count > 0 {
			stream.outbound.Write(buffer[:count])
		}
		if err != nil {
			stream.readDone = true
			stream.readFailed = !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed)
		}
		stream.changed.Broadcast()
		stream.mu.Unlock()
		signalExecEgress(stream.notify)
		if err != nil {
			return
		}
	}
}

func (stream *execEgressStream) write() {
	for {
		stream.mu.Lock()
		for stream.inbound.Len() == 0 && !stream.hostClosed && !stream.writeDone {
			stream.changed.Wait()
		}
		if stream.writeDone || (stream.inbound.Len() == 0 && stream.hostClosed) {
			stream.writeDone = true
			stream.changed.Broadcast()
			stream.mu.Unlock()
			_ = stream.connection.Close()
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

func signalExecEgress(changed chan struct{}) {
	select {
	case changed <- struct{}{}:
	default:
	}
}

func (state *execEgressState) exchange(writes []execEgressWrite, wait time.Duration) []execEgressStreamReport {
	accepted := make([]int, len(writes))
	deadline := time.Now().Add(wait)
	for {
		reports, progressed := state.collect(writes, accepted)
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

func (state *execEgressState) collect(writes []execEgressWrite, accepted []int) ([]execEgressStreamReport, bool) {
	progressed := false
	reports := map[uint64]*execEgressStreamReport{}
	for index, write := range writes {
		stream := state.streams[write.streamID]
		if stream == nil {
			reports[write.streamID] = &execEgressStreamReport{StreamID: write.streamID, Closed: true, Reset: true}
			progressed = true
			continue
		}
		taken, moved := stream.accept(write, accepted[index])
		accepted[index] = taken
		progressed = progressed || moved
		reports[write.streamID] = &execEgressStreamReport{StreamID: write.streamID, Accepted: accepted[index]}
	}
	identifiers := make([]uint64, 0, len(state.streams))
	for identifier := range state.streams {
		identifiers = append(identifiers, identifier)
	}
	slices.Sort(identifiers)
	start, _ := slices.BinarySearch(identifiers, state.cursor+1)
	remaining := execEgressMaximumFrameDataBytes
	served := false
	for _, identifier := range slices.Concat(identifiers[start:], identifiers[:start]) {
		stream := state.streams[identifier]
		stream.mu.Lock()
		report := reports[identifier]
		include := report != nil || !stream.announced
		if report == nil {
			report = &execEgressStreamReport{StreamID: identifier}
		}
		if !stream.announced {
			report.Opened = true
			stream.announced = true
			progressed = true
		}
		if stream.outbound.Len() > 0 && remaining > 0 {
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
		if stream.readDone && stream.outbound.Len() == 0 && !stream.reported {
			stream.reported = true
			report.Closed = true
			include = true
			progressed = true
		} else if stream.reported {
			report.Closed = true
		}
		if stream.writeFailed {
			report.Reset = true
			include = true
			progressed = true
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

func (stream *execEgressStream) accept(write execEgressWrite, from int) (int, bool) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	accepted, progressed := from, false
	if !stream.writeDone && !stream.hostClosed {
		taken := min(len(write.data)-accepted, execEgressMaximumBufferedBytes-stream.inbound.Len())
		if taken > 0 {
			stream.inbound.Write(write.data[accepted : accepted+taken])
			accepted += taken
			progressed = true
		}
		if write.close && accepted == len(write.data) {
			stream.hostClosed = true
			progressed = true
		}
		stream.changed.Broadcast()
	} else if write.close && !stream.hostClosed {
		stream.hostClosed = true
		progressed = true
	}
	return accepted, progressed
}

func (state *execEgressState) send(writes []execEgressWrite) []execEgressStreamReport {
	reports := make([]execEgressStreamReport, 0, len(writes))
	for _, write := range writes {
		stream := state.streams[write.streamID]
		if stream == nil {
			reports = append(reports, execEgressStreamReport{StreamID: write.streamID, Closed: true, Reset: true})
			continue
		}
		accepted, _ := stream.accept(write, 0)
		reports = append(reports, execEgressStreamReport{StreamID: write.streamID, Accepted: accepted})
	}
	return reports
}

func (state *execEgressState) closeLocked() {
	listener := state.listener
	state.listener = nil
	state.environment = nil
	state.closeServices()
	if listener != nil {
		_ = listener.Close()
	}
	for identifier, stream := range state.streams {
		state.dropStream(identifier, stream)
	}
	state.port = 0
}

func (state *execEgressState) dropStream(identifier uint64, stream *execEgressStream) {
	stream.mu.Lock()
	stream.readDone = true
	stream.writeDone = true
	stream.changed.Broadcast()
	stream.mu.Unlock()
	_ = stream.connection.Close()
	delete(state.streams, identifier)
}

func (state *execEgressState) keepWhileAway() {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.listener == nil {
		return
	}
	for identifier, stream := range state.streams {
		if stream.announced {
			state.dropStream(identifier, stream)
		}
	}
	listener := state.listener
	epoch := state.epoch
	time.AfterFunc(execEgressHeldWhileAway, func() {
		state.mu.Lock()
		defer state.mu.Unlock()
		if state.listener == listener && state.epoch == epoch {
			state.closeLocked()
		}
	})
}

func (state *execEgressState) close() {
	state.mu.Lock()
	state.closeLocked()
	state.mu.Unlock()
	state.accepting.Wait()
}

func (state *execEgressState) processEnvironment(leaseID string, epoch uint64) []string {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.listener == nil || state.leaseID != leaseID || state.epoch != epoch {
		return nil
	}
	return append([]string(nil), state.environment...)
}

func (trust execEgressTrustPaths) install(authority []byte) error {
	if trust.authority == "" || trust.bundle == "" {
		return errEgressRefused
	}
	if err := os.MkdirAll(filepath.Dir(trust.authority), 0o755); err != nil {
		return err
	}
	if err := writeFileAtomically(trust.authority, authority, 0o644); err != nil {
		return err
	}
	var system []byte
	if trust.systemBundle != "" {
		original, err := readBoundedFile(trust.systemOriginal)
		if errors.Is(err, os.ErrNotExist) {
			original, err = readBoundedFile(trust.systemBundle)
			if err == nil {
				if err := writeFileAtomically(trust.systemOriginal, original, 0o644); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else if err != nil {
			return err
		}
		system = original
	}
	combined := bytes.Join([][]byte{bytes.TrimRight(system, "\n"), bytes.TrimRight(authority, "\n")}, []byte("\n"))
	combined = append(bytes.TrimLeft(combined, "\n"), '\n')
	if err := writeFileAtomically(trust.bundle, combined, 0o644); err != nil {
		return err
	}
	if trust.readOnlySystem {
		return nil
	}
	if trust.anchor != "" {
		if err := os.MkdirAll(filepath.Dir(trust.anchor), 0o755); err != nil {
			return err
		}
		if err := writeFileAtomically(trust.anchor, authority, 0o644); err != nil {
			return err
		}
	}
	if trust.systemBundle != "" {
		if err := os.MkdirAll(filepath.Dir(trust.systemBundle), 0o755); err != nil {
			return err
		}
		if err := writeFileAtomically(trust.systemBundle, combined, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func readBoundedFile(path string) ([]byte, error) {
	status, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !status.Mode().IsRegular() || status.Size() > execEgressMaximumSystemBundle {
		return nil, errEgressRefused
	}
	return os.ReadFile(path)
}

func writeFileAtomically(path string, contents []byte, mode os.FileMode) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := temporary.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(name)
		}
	}()
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	committed = true
	return nil
}

func decodeNonNegativeInteger(raw json.RawMessage, maximum int64) (int64, bool) {
	if len(raw) == 0 || len(raw) > 19 {
		return 0, false
	}
	for _, character := range raw {
		if character < '0' || character > '9' {
			return 0, false
		}
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, false
	}
	var value int64
	if json.Unmarshal(raw, &value) != nil || value < 0 || value > maximum {
		return 0, false
	}
	return value, true
}

func decodeStrictArray(raw json.RawMessage) ([]json.RawMessage, bool) {
	if len(raw) == 0 || raw[0] != '[' {
		return nil, false
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return nil, false
	}
	return items, true
}
