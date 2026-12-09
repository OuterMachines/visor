package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const maximumFrame = 1048576
const operationDeadline = 70 * time.Second
const workerGrace = 2 * time.Second
const replyDeadline = 5 * time.Second
const workSlots = 16
const lifecycleSlots = 16

var brokerSocketDirectoryName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
var workerCommandName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

type locator struct {
	SocketPath string `json:"socketPath"`
	GatewayUid uint32 `json:"gatewayUid"`
}
type kernelConfiguration struct {
	NamespacePrefix string `json:"namespacePrefix"`
}
type configuration struct {
	Locator locator             `json:"locator"`
	Kernel  kernelConfiguration `json:"kernel"`
}
type gatewayRequest struct {
	PeerUid uint32          `json:"peerUid"`
	PeerPid int32           `json:"peerPid"`
	Request json.RawMessage `json:"request"`
}
type requestHeader struct {
	protocol        string
	requestId       string
	deadlineEpochMs int64
	lifecycle       bool
	releasedKey     string
	endedBuild      string
	listPlaces      bool
	dialKey         string
	dial            json.RawMessage
	networkCard     string
}
type refusal struct {
	Status  string `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type refusalReply struct {
	Protocol  string  `json:"protocol"`
	RequestId string  `json:"requestId"`
	Result    refusal `json:"result"`
}

func (reason refusal) Error() string {
	return reason.Code + ": " + reason.Message
}

func refuse(code string, message string) refusal {
	return refusal{Status: "refused", Code: code, Message: "The privileged broker refused the request because " + message + "."}
}

type worker struct {
	command    *exec.Cmd
	input      io.WriteCloser
	output     *bufio.Reader
	mutex      sync.Mutex
	writeMutex sync.Mutex
	readOnce   sync.Once
	pending    map[string]chan workerResponse
	failed     bool
	exited     chan error
}

func trustedFile(path string, executable bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("invalid_path")
	}
	actual, err := filepath.EvalSymlinks(path)
	if err != nil || actual != path {
		return errors.New("symlink_refused")
	}
	for current := path; current != "/"; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return errors.New("untrusted_owner")
		}
		if current == path && (!info.Mode().IsRegular() || executable && info.Mode().Perm()&0111 == 0) {
			return errors.New("invalid_file")
		}
	}
	return nil
}

func trustedDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("directory_path_refused")
	}
	actual, err := filepath.EvalSymlinks(path)
	if err != nil || actual != path {
		return errors.New("directory_symlink_refused")
	}
	for current := path; current != "/"; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return errors.New("directory_owner_refused")
		}
	}
	return nil
}

func prepareSocketDirectory(path string) error {
	if err := os.MkdirAll(path, 0755); err != nil {
		return err
	}
	if err := trustedDirectory(path); err != nil {
		return err
	}
	return os.Chmod(path, 0755)
}

func readFrame(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > maximumFrame {
		return nil, errors.New("frame_limit")
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(reader, payload); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return payload, nil
}
func writeFrame(writer io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > maximumFrame {
		return errors.New("frame_limit")
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if count, err := writer.Write(header[:]); err != nil {
		return err
	} else if count != len(header) {
		return io.ErrShortWrite
	}
	if count, err := writer.Write(payload); err != nil {
		return err
	} else if count != len(payload) {
		return io.ErrShortWrite
	}
	return nil
}
func peerCredentials(connection *net.UnixConn) (*syscall.Ucred, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return nil, err
	}
	var credential *syscall.Ucred
	var observed error
	err = raw.Control(func(fd uintptr) {
		credential, observed = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil {
		return nil, err
	}
	if observed != nil {
		return nil, observed
	}
	if credential == nil {
		return nil, errors.New("peer_unavailable")
	}
	return credential, nil
}
func (owner *worker) terminate() error {
	owner.fail(errors.New("worker_terminated"))
	owner.input.Close()
	if owner.command.Process == nil {
		return errors.New("worker_not_started")
	}
	owner.command.Process.Signal(syscall.SIGTERM)
	if owner.exited == nil {
		return errors.New("worker_wait_missing")
	}
	select {
	case err := <-owner.exited:
		return err
	case <-time.After(35 * time.Second):
		owner.command.Process.Kill()
	}
	select {
	case err := <-owner.exited:
		return err
	case <-time.After(5 * time.Second):
		return errors.New("worker_reap_deadline")
	}
}

type workerResponse struct {
	bytes []byte
	err   error
}

func (owner *worker) fail(cause error) {
	owner.mutex.Lock()
	defer owner.mutex.Unlock()
	if owner.failed {
		return
	}
	owner.failed = true
	for id, completed := range owner.pending {
		completed <- workerResponse{err: cause}
		delete(owner.pending, id)
	}
}

func (owner *worker) readResponses() {
	for {
		response, err := owner.output.ReadSlice('\n')
		if err != nil {
			owner.fail(err)
			return
		}
		if len(response) > maximumFrame {
			owner.fail(errors.New("response_limit"))
			return
		}
		var identity struct {
			RequestId string `json:"requestId"`
		}
		if json.Unmarshal(bytes.TrimSpace(response), &identity) != nil || identity.RequestId == "" {
			owner.fail(errors.New("response_identity"))
			return
		}
		owner.mutex.Lock()
		completed, exists := owner.pending[identity.RequestId]
		if owner.failed {
			owner.mutex.Unlock()
			return
		}
		if !exists {
			owner.mutex.Unlock()
			owner.fail(errors.New("response_identity"))
			return
		}
		delete(owner.pending, identity.RequestId)
		completed <- workerResponse{bytes: append([]byte(nil), response...)}
		owner.mutex.Unlock()
	}
}

func (owner *worker) exchange(payload []byte, requestId string, answerBy time.Time) ([]byte, error) {
	completed := make(chan workerResponse, 1)
	owner.mutex.Lock()
	if owner.failed {
		owner.mutex.Unlock()
		return nil, refuse("worker_failed", "its worker has stopped")
	}
	if owner.pending == nil {
		owner.pending = make(map[string]chan workerResponse)
	}
	if _, exists := owner.pending[requestId]; exists {
		owner.mutex.Unlock()
		return nil, refuse("request_id_pending", "its request id is already pending")
	}
	if len(owner.pending) >= workSlots+lifecycleSlots {
		owner.mutex.Unlock()
		return nil, refuse("worker_capacity", fmt.Sprintf("its worker already holds %d requests", workSlots+lifecycleSlots))
	}
	owner.pending[requestId] = completed
	owner.mutex.Unlock()
	owner.readOnce.Do(func() { go owner.readResponses() })
	go func() {
		owner.writeMutex.Lock()
		defer owner.writeMutex.Unlock()
		owner.mutex.Lock()
		failed := owner.failed
		owner.mutex.Unlock()
		if failed {
			return
		}
		packet := append(append([]byte(nil), payload...), '\n')
		if count, err := owner.input.Write(packet); err != nil {
			owner.fail(err)
		} else if count != len(packet) {
			owner.fail(io.ErrShortWrite)
		}
	}()
	select {
	case result := <-completed:
		if result.err != nil {
			return nil, refuse("worker_failed", "its worker stopped: "+result.err.Error())
		}
		return result.bytes, nil
	case <-time.After(time.Until(answerBy)):
		return nil, refuse("worker_deadline", "its worker did not answer by the request's deadline")
	}
}

func claimBrokerSocket(socketPath string, gatewayUid uint32) (*os.File, error) {
	lockPath := socketPath + ".lock"
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), lockPath)
	fail := func(err error) (*os.File, error) { lock.Close(); return nil, err }
	info, err := lock.Stat()
	if err != nil {
		return fail(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != 0 || stat.Nlink != 1 || info.Mode().Perm() != 0600 {
		return fail(errors.New("socket_lock_authority"))
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail(errors.New("broker_already_running"))
	}
	info, err = os.Lstat(socketPath)
	if os.IsNotExist(err) {
		return lock, nil
	}
	if err != nil {
		return fail(err)
	}
	stat, ok = info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSocket == 0 || stat.Uid != gatewayUid || info.Mode().Perm() != 0600 {
		return fail(errors.New("socket_owner_refused"))
	}
	connection, err := net.DialTimeout("unix", socketPath, time.Second)
	if err == nil {
		connection.Close()
		return fail(errors.New("socket_already_exists"))
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fail(errors.New("socket_liveness_unknown"))
	}
	current, err := os.Lstat(socketPath)
	if err != nil || !os.SameFile(info, current) {
		return fail(errors.New("socket_identity_changed"))
	}
	if err := os.Remove(socketPath); err != nil {
		return fail(err)
	}
	return lock, nil
}

func run() error {
	if os.Geteuid() != 0 || (len(os.Args) != 6 && len(os.Args) != 7) || os.Args[1] != "serve" || os.Args[2] != "--socket-directory" {
		return errors.New("usage: firecracker-broker serve --socket-directory /run/<name> <root-owned-config> <root-owned-worker> [<worker-command>]")
	}
	socketDirectory, configPath, workerPath := os.Args[3], os.Args[4], os.Args[5]
	workerArguments := []string{"--config", configPath}
	if len(os.Args) == 7 {
		if !workerCommandName.MatchString(os.Args[6]) {
			return errors.New("worker_command_refused")
		}
		workerArguments = append([]string{os.Args[6]}, workerArguments...)
	}
	if filepath.Dir(socketDirectory) != "/run" || !brokerSocketDirectoryName.MatchString(filepath.Base(socketDirectory)) {
		return errors.New("socket_directory_refused")
	}
	if err := trustedFile(configPath, false); err != nil {
		return err
	}
	if err := trustedFile(workerPath, true); err != nil {
		return err
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil || len(configBytes) > maximumFrame {
		return errors.New("config_unreadable")
	}
	var config configuration
	if err := json.Unmarshal(configBytes, &config); err != nil {
		return err
	}
	if config.Locator.GatewayUid == 0 {
		return errors.New("gateway_root_refused")
	}
	socketPath := config.Locator.SocketPath
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || filepath.Dir(socketPath) != socketDirectory || len(socketPath) > 100 {
		return errors.New("socket_path_refused")
	}
	directory := filepath.Dir(socketPath)
	if err := prepareSocketDirectory(directory); err != nil {
		return err
	}
	socketClaim, err := claimBrokerSocket(socketPath, config.Locator.GatewayUid)
	if err != nil {
		return err
	}
	defer socketClaim.Close()
	command := exec.Command(workerPath, workerArguments...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	command.Stderr = os.Stderr
	input, err := command.StdinPipe()
	if err != nil {
		return err
	}
	output, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	owner := worker{command: command, input: input, output: bufio.NewReaderSize(output, maximumFrame+1), exited: exited}
	defer owner.terminate()
	dials := newDialRegistry(config.Locator.GatewayUid)
	defer dials.closeAll()
	dialWorker, err := openDialWorkerSocket(directory)
	if err != nil {
		return err
	}
	defer dialWorker.Close()
	go dials.serveWorker(dialWorker, func() int { return command.Process.Pid })
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chown(socketPath, int(config.Locator.GatewayUid), 0); err != nil {
		return err
	}
	if err := os.Chmod(socketPath, 0600); err != nil {
		return err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	stopping := make(chan struct{})
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-signals:
			close(stopping)
			listener.Close()
		case <-done:
		}
	}()
	reading := make(chan struct{}, workSlots)
	work := make(chan struct{}, workSlots)
	lifecycle := make(chan struct{}, lifecycleSlots)
	for {
		connection, err := acceptBrokerConnection(listener, reading, stopping)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				select {
				case <-stopping:
					return nil
				default:
				}
			}
			return err
		}
		go func() {
			defer connection.Close()
			accepted := time.Now()
			connection.SetDeadline(accepted.Add(operationDeadline))
			peer, payload, header, err := readBrokerRequest(connection, config.Locator.GatewayUid)
			<-reading
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				logRefusal(err)
				return
			}
			if header.dialKey != "" {
				dial, err := readDialRequest(header.dial)
				if err == nil {
					payload, err = withoutDialSecrets(payload, dial.InstanceId)
				}
				if err != nil {
					logRefusal(err)
					refused, _ := json.Marshal(refusalReply{Protocol: header.protocol, RequestId: header.requestId, Result: refuse("dial_refused", "the VM's dial-in fields could not be read")})
					connection.SetWriteDeadline(time.Now().Add(replyDeadline))
					writeFrame(connection, refused)
					return
				}
				dials.expect(header.dialKey, dial)
			}
			slots := work
			if header.lifecycle {
				slots = lifecycle
			}
			select {
			case slots <- struct{}{}:
			case <-stopping:
				return
			}
			defer func() {
				if slots != nil {
					<-slots
				}
			}()
			bound, err := json.Marshal(gatewayRequest{PeerUid: peer.Uid, PeerPid: peer.Pid, Request: payload})
			if err == nil && len(bound) > maximumFrame {
				err = errors.New("bound_frame_limit")
			}
			if err != nil {
				logRefusal(err)
				return
			}
			wait := max(time.Until(time.UnixMilli(header.deadlineEpochMs))+workerGrace, workerGrace)
			response, err := owner.exchange(bound, header.requestId, time.Now().Add(min(wait, time.Until(accepted.Add(operationDeadline)))))
			connection.SetWriteDeadline(time.Now().Add(replyDeadline))
			var reason refusal
			if errors.As(err, &reason) {
				logRefusal(fmt.Errorf("request %s: %w", header.requestId, reason))
				response, err = json.Marshal(refusalReply{Protocol: header.protocol, RequestId: header.requestId, Result: reason})
				if reason.Code == "worker_failed" {
					listener.Close()
				}
			}
			if header.dialKey != "" && (err != nil || !responseAccepted(response)) {
				dials.forget(header.dialKey)
			} else if header.dialKey != "" {
				dials.confirm(header.dialKey)
			}
			if err == nil && header.releasedKey != "" && responseAccepted(response) {
				dials.forget(header.releasedKey)
			}
			if err == nil && header.networkCard != "" && responseAccepted(response) {
				if failure := handOverNetworkCard(response, header.networkCard, config.Kernel.NamespacePrefix, config.Locator.GatewayUid); failure != nil {
					logRefusal(fmt.Errorf("request %s: %w", header.requestId, failure))
					response, err = json.Marshal(refusalReply{Protocol: header.protocol, RequestId: header.requestId, Result: refuse("network_card_refused", "the network program did not take the VM's network device ("+failure.Error()+")")})
				}
			}
			if err == nil && header.listPlaces {
				dials.closeUnlisted(response, accepted)
			}
			if err == nil && header.endedBuild != "" {
				dials.forget(dialKey(setupDialPlace(header.endedBuild), 1))
			}
			if err == nil {
				writeFrame(connection, response)
			}
		}()
	}
}
func logRefusal(reason error) {
	fmt.Fprintln(os.Stderr, "firecracker-broker-refused:"+strconv.Quote(reason.Error()))
}

func readBrokerRequest(connection *net.UnixConn, gatewayUid uint32) (*syscall.Ucred, []byte, requestHeader, error) {
	var header requestHeader
	peer, err := peerCredentials(connection)
	if err != nil {
		return nil, nil, header, err
	}
	if peer.Uid != gatewayUid || peer.Pid <= 0 {
		return nil, nil, header, errors.New("peer_refused")
	}
	payload, err := readFrame(connection)
	if err != nil {
		return nil, nil, header, err
	}
	var fields map[string]json.RawMessage
	if !utf8.Valid(payload) || json.Unmarshal(payload, &fields) != nil {
		return nil, nil, header, errors.New("request_json")
	}
	if json.Unmarshal(fields["requestId"], &header.requestId) != nil || header.requestId == "" || len(header.requestId) > 64 {
		return nil, nil, header, errors.New("request_identity")
	}
	json.Unmarshal(fields["protocol"], &header.protocol)
	json.Unmarshal(fields["deadlineEpochMs"], &header.deadlineEpochMs)
	var operation struct {
		Operation  string          `json:"operation"`
		BuildId    string          `json:"buildId"`
		PlaceId    string          `json:"placeId"`
		Generation int64           `json:"generation"`
		SocketPath string          `json:"socketPath"`
		Dial       json.RawMessage `json:"dial"`
		Reference  struct {
			PlaceId    string `json:"placeId"`
			Generation int64  `json:"generation"`
		} `json:"reference"`
	}
	json.Unmarshal(fields["operation"], &operation)
	switch operation.Operation {
	case "lease_renew", "lease_transfer", "vm_delete", "snapshot_abort", "vm_console":
		header.lifecycle = true
	case "vm_list":
		header.listPlaces = true
	case "vm_create":
		header.dialKey = dialKey(operation.PlaceId, operation.Generation)
		header.dial = operation.Dial
	case "snapshot_begin":
		header.dialKey = dialKey(setupDialPlace(operation.BuildId), 1)
		header.dial = operation.Dial
	case "vm_network", "build_network":
		if operation.SocketPath == "" {
			return nil, nil, header, errors.New("network_card_socket_path")
		}
		header.networkCard = operation.SocketPath
	}
	switch operation.Operation {
	case "vm_delete":
		header.releasedKey = dialKey(operation.Reference.PlaceId, operation.Reference.Generation)
	case "snapshot_commit", "snapshot_abort":
		header.endedBuild = operation.BuildId
	}
	return peer, payload, header, nil
}

func acceptBrokerConnection(listener *net.UnixListener, slots chan struct{}, stopping <-chan struct{}) (*net.UnixConn, error) {
	select {
	case slots <- struct{}{}:
	case <-stopping:
		return nil, net.ErrClosed
	}
	connection, err := listener.AcceptUnix()
	if err != nil {
		<-slots
	}
	return connection, err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "firecracker-broker:"+strconv.Quote(err.Error()))
		os.Exit(1)
	}
}

const openPathOnly = 0x200000

func responseAccepted(response []byte) bool {
	var answer struct {
		Result struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	return json.Unmarshal(response, &answer) == nil && answer.Result.Status == "accepted"
}

type listedPlaces struct {
	Result struct {
		Status string `json:"status"`
		Value  struct {
			Places []struct {
				PlaceId    string `json:"placeId"`
				Generation int64  `json:"generation"`
			} `json:"places"`
		} `json:"value"`
	} `json:"result"`
}
