package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const dialStreamPort = 10242
const dialCredentialPort = 10243
const dialHeldMost = 64
const dialRetryEvery = 200 * time.Millisecond
const dialReceivedWait = 30 * time.Second
const dialWorkerSocketName = "dial.sock"
const dialWorkerLineBytes = 8192
const dialSocketPathBytes = 107
const setupDialPrefix = "setup-"

var dialTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

type dialRequest struct {
	InstanceId         string `json:"instanceId"`
	Credential         string `json:"credential"`
	HandoverSocketPath string `json:"handoverSocketPath"`
	NotifySocketPath   string `json:"notifySocketPath"`
}

type dialPlace struct {
	request      dialRequest
	key          string
	placeId      string
	instanceId   string
	handoverPath string
	notifyPath   string
	gatewayUid   uint32
	credential   []byte
	listeners    []*net.UnixListener
	paths        []string
	mutex        sync.Mutex
	held         []*net.UnixConn
	notify       *net.UnixConn
	handed       uint64
	retrying     bool
	closed       bool
	confirmed    time.Time
}

type dialRegistry struct {
	gatewayUid uint32
	mutex      sync.Mutex
	pending    map[string]dialRequest
	open       map[string]*dialPlace
}

type dialWorkerMessage struct {
	Id         string `json:"id"`
	Op         string `json:"op"`
	PlaceId    string `json:"placeId"`
	Generation int64  `json:"generation"`
	SocketPath string `json:"socketPath"`
	Uid        int    `json:"uid"`
	Gid        int    `json:"gid"`
}

type dialWorkerAnswer struct {
	Id    string `json:"id"`
	Ok    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func dialKey(placeId string, generation int64) string {
	return placeId + "/" + strconv.FormatInt(generation, 10)
}

func setupDialPlace(buildId string) string {
	return setupDialPrefix + buildId
}

func newDialRegistry(gatewayUid uint32) *dialRegistry {
	return &dialRegistry{gatewayUid: gatewayUid, pending: make(map[string]dialRequest), open: make(map[string]*dialPlace)}
}

func validGatewaySocketPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && len(path) < dialSocketPathBytes
}

func readDialRequest(raw json.RawMessage) (dialRequest, error) {
	var request dialRequest
	if json.Unmarshal(raw, &request) != nil {
		return request, errors.New("dial_json")
	}
	if !dialTokenPattern.MatchString(request.InstanceId) || !dialTokenPattern.MatchString(request.Credential) {
		return request, errors.New("dial_identity")
	}
	if !validGatewaySocketPath(request.HandoverSocketPath) || !validGatewaySocketPath(request.NotifySocketPath) {
		return request, errors.New("dial_socket_path")
	}
	return request, nil
}

func withoutDialSecrets(payload []byte, instanceId string) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return nil, err
	}
	var operation map[string]json.RawMessage
	if err := json.Unmarshal(fields["operation"], &operation); err != nil {
		return nil, err
	}
	kept, err := json.Marshal(map[string]string{"instanceId": instanceId})
	if err != nil {
		return nil, err
	}
	operation["dial"] = kept
	rewritten, err := json.Marshal(operation)
	if err != nil {
		return nil, err
	}
	fields["operation"] = rewritten
	return json.Marshal(fields)
}

func (registry *dialRegistry) expect(key string, request dialRequest) {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()
	registry.pending[key] = request
}

func (registry *dialRegistry) forget(key string) {
	registry.mutex.Lock()
	delete(registry.pending, key)
	held := registry.open[key]
	delete(registry.open, key)
	registry.mutex.Unlock()
	if held != nil {
		held.close()
	}
}

func (registry *dialRegistry) closeWhere(matches func(*dialPlace) bool) {
	registry.mutex.Lock()
	found := make([]*dialPlace, 0)
	for key, held := range registry.open {
		if matches(held) {
			found = append(found, held)
			delete(registry.open, key)
		}
	}
	registry.mutex.Unlock()
	for _, held := range found {
		held.close()
	}
}

func (registry *dialRegistry) confirm(key string) {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()
	if held := registry.open[key]; held != nil {
		held.confirmed = time.Now()
	}
}

func (registry *dialRegistry) closeUnlisted(response []byte, askedAt time.Time) {
	var answer listedPlaces
	if json.Unmarshal(response, &answer) != nil || answer.Result.Status != "accepted" {
		return
	}
	listed := make(map[string]bool, len(answer.Result.Value.Places))
	for _, place := range answer.Result.Value.Places {
		listed[dialKey(place.PlaceId, place.Generation)] = true
	}
	registry.closeWhere(func(held *dialPlace) bool {
		return !held.confirmed.IsZero() && held.confirmed.Before(askedAt) && !listed[held.key] && !strings.HasPrefix(held.placeId, setupDialPrefix)
	})
}

func (registry *dialRegistry) closeAll() {
	registry.closeWhere(func(*dialPlace) bool { return true })
}

func openDirectoryWithoutSymlinks(directory string) (int, error) {
	current, err := syscall.Open("/", openPathOnly|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(directory, "/"), "/") {
		if part == "" {
			continue
		}
		next, err := syscall.Openat(current, part, openPathOnly|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(current)
		if err != nil {
			return -1, err
		}
		current = next
	}
	return current, nil
}

func removeGuestSocket(path string) {
	directory, err := openDirectoryWithoutSymlinks(filepath.Dir(path))
	if err != nil {
		return
	}
	defer syscall.Close(directory)
	if kind, present := entryKind(directory, filepath.Base(path)); present && kind == syscall.S_IFSOCK {
		syscall.Unlinkat(directory, filepath.Base(path))
	}
}

const atSymlinkNoFollow = 0x100

func entryKind(directory int, name string) (uint32, bool) {
	entry, err := syscall.Openat(directory, name, openPathOnly|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return 0, false
	}
	defer syscall.Close(entry)
	var status syscall.Stat_t
	if syscall.Fstat(entry, &status) != nil {
		return 0, false
	}
	return status.Mode & syscall.S_IFMT, true
}

func listenForGuest(path string, uid int, gid int) (*net.UnixListener, error) {
	directory, err := openDirectoryWithoutSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer syscall.Close(directory)
	base := filepath.Base(path)
	if kind, present := entryKind(directory, base); present {
		if kind != syscall.S_IFSOCK {
			return nil, errors.New("dial_path_taken")
		}
		if err := syscall.Unlinkat(directory, base); err != nil {
			return nil, err
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("/proc/self/fd/%d/%s", directory, base), Net: "unix"})
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	if err := syscall.Fchownat(directory, base, uid, gid, atSymlinkNoFollow); err != nil {
		listener.Close()
		syscall.Unlinkat(directory, base)
		return nil, err
	}
	if err := syscall.Fchmodat(directory, base, 0600, 0); err != nil {
		listener.Close()
		syscall.Unlinkat(directory, base)
		return nil, err
	}
	return listener, nil
}

func (registry *dialRegistry) listen(message dialWorkerMessage) error {
	key := dialKey(message.PlaceId, message.Generation)
	socketPath := message.SocketPath
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || len(filepath.Base(socketPath)) > 64 {
		return errors.New("dial_guest_path")
	}
	if message.Uid <= 0 || message.Gid <= 0 {
		return errors.New("dial_guest_owner")
	}
	registry.mutex.Lock()
	request, expected := registry.pending[key]
	delete(registry.pending, key)
	previous, already := registry.open[key]
	delete(registry.open, key)
	registry.mutex.Unlock()
	if already {
		previous.close()
		if !expected {
			request = previous.request
			expected = true
		}
	}
	if !expected {
		return errors.New("dial_not_expected")
	}
	held := &dialPlace{
		request:      request,
		key:          key,
		placeId:      message.PlaceId,
		instanceId:   request.InstanceId,
		handoverPath: request.HandoverSocketPath,
		notifyPath:   request.NotifySocketPath,
		gatewayUid:   registry.gatewayUid,
		credential:   []byte("{\"instanceId\":\"" + request.InstanceId + "\",\"credential\":\"" + request.Credential + "\"}\n"),
	}
	streamPath := fmt.Sprintf("%s_%d", socketPath, dialStreamPort)
	credentialPath := fmt.Sprintf("%s_%d", socketPath, dialCredentialPort)
	streams, err := listenForGuest(streamPath, message.Uid, message.Gid)
	if err != nil {
		return err
	}
	credentials, err := listenForGuest(credentialPath, message.Uid, message.Gid)
	if err != nil {
		streams.Close()
		removeGuestSocket(streamPath)
		return err
	}
	held.listeners = []*net.UnixListener{streams, credentials}
	held.paths = []string{streamPath, credentialPath}
	registry.mutex.Lock()
	registry.open[key] = held
	registry.mutex.Unlock()
	go held.acceptCredential(credentials)
	go held.acceptStreams(streams)
	return nil
}

func (registry *dialRegistry) unlisten(message dialWorkerMessage) {
	registry.forget(dialKey(message.PlaceId, message.Generation))
}

func (held *dialPlace) close() {
	held.mutex.Lock()
	if held.closed {
		held.mutex.Unlock()
		return
	}
	held.closed = true
	for index := range held.credential {
		held.credential[index] = 0
	}
	held.credential = nil
	listeners := held.listeners
	connections := held.held
	held.held = nil
	notify := held.notify
	held.notify = nil
	held.mutex.Unlock()
	for _, listener := range listeners {
		listener.Close()
	}
	for _, path := range held.paths {
		removeGuestSocket(path)
	}
	for _, connection := range connections {
		connection.Close()
	}
	if notify != nil {
		notify.Close()
	}
}

func (held *dialPlace) acceptCredential(listener *net.UnixListener) {
	for {
		connection, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		held.mutex.Lock()
		line := held.credential
		held.credential = nil
		held.mutex.Unlock()
		if line != nil {
			connection.SetWriteDeadline(time.Now().Add(replyDeadline))
			connection.Write(line)
			for index := range line {
				line[index] = 0
			}
		}
		connection.Close()
		if line != nil {
			listener.Close()
			return
		}
	}
}

func (held *dialPlace) acceptStreams(listener *net.UnixListener) {
	for {
		connection, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		held.mutex.Lock()
		if held.closed || len(held.held) >= dialHeldMost {
			held.mutex.Unlock()
			connection.Close()
			continue
		}
		held.held = append(held.held, connection)
		held.mutex.Unlock()
		held.handOver()
	}
}

func (held *dialPlace) dialGateway(path string) (*net.UnixConn, error) {
	connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	peer, err := peerCredentials(connection)
	if err != nil || peer.Uid != held.gatewayUid {
		connection.Close()
		return nil, errors.New("dial_gateway_peer_refused")
	}
	return connection, nil
}

func (held *dialPlace) watchNotify(notify *net.UnixConn) {
	one := make([]byte, 64)
	for {
		if _, err := notify.Read(one); err != nil {
			break
		}
	}
	held.mutex.Lock()
	if held.notify == notify {
		held.notify = nil
	}
	held.mutex.Unlock()
	notify.Close()
}

func dialNonce(instanceId string, handed uint64) (string, error) {
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return instanceId + "-" + strconv.FormatUint(handed, 10) + "-" + hex.EncodeToString(random), nil
}

func awaitReceived(sink *net.UnixConn) {
	sink.SetReadDeadline(time.Now().Add(dialReceivedWait))
	one := make([]byte, 1)
	sink.Read(one)
	sink.Close()
}

func (held *dialPlace) handOver() {
	held.mutex.Lock()
	defer held.mutex.Unlock()
	for !held.closed && len(held.held) > 0 {
		if held.notify == nil {
			notify, err := held.dialGateway(held.notifyPath)
			if err != nil {
				held.retryLater()
				return
			}
			held.notify = notify
			go held.watchNotify(notify)
		}
		connection := held.held[0]
		sink, err := held.dialGateway(held.handoverPath)
		if err != nil {
			held.retryLater()
			return
		}
		held.handed++
		nonce, err := dialNonce(held.instanceId, held.handed)
		if err != nil {
			sink.Close()
			held.retryLater()
			return
		}
		file, err := connection.File()
		if err != nil {
			sink.Close()
			held.held = held.held[1:]
			connection.Close()
			continue
		}
		_, _, err = sink.WriteMsgUnix([]byte(nonce), syscall.UnixRights(int(file.Fd())), nil)
		file.Close()
		if err != nil {
			sink.Close()
			held.retryLater()
			return
		}
		held.notify.SetWriteDeadline(time.Now().Add(replyDeadline))
		if _, err := held.notify.Write([]byte(nonce + "\n")); err != nil {
			sink.Close()
			held.notify.Close()
			held.notify = nil
			held.retryLater()
			return
		}
		held.held = held.held[1:]
		connection.Close()
		go awaitReceived(sink)
	}
}

func (held *dialPlace) retryLater() {
	if held.retrying {
		return
	}
	held.retrying = true
	time.AfterFunc(dialRetryEvery, func() {
		held.mutex.Lock()
		held.retrying = false
		held.mutex.Unlock()
		held.handOver()
	})
}

func (registry *dialRegistry) serveWorker(listener *net.UnixListener, workerPid func() int) {
	for {
		connection, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			peer, err := peerCredentials(connection)
			if err != nil || peer.Uid != 0 || int(peer.Pid) != workerPid() {
				logRefusal(errors.New("dial_worker_peer_refused"))
				return
			}
			reader := bufio.NewReaderSize(connection, dialWorkerLineBytes)
			for {
				line, err := reader.ReadSlice('\n')
				if err != nil {
					return
				}
				var message dialWorkerMessage
				answer := dialWorkerAnswer{Ok: true}
				if json.Unmarshal(line, &message) != nil {
					return
				}
				answer.Id = message.Id
				switch message.Op {
				case "listen":
					if err := registry.listen(message); err != nil {
						answer.Ok = false
						answer.Error = err.Error()
					}
				case "unlisten":
					registry.unlisten(message)
				default:
					answer.Ok = false
					answer.Error = "dial_op"
				}
				reply, err := json.Marshal(answer)
				if err != nil {
					return
				}
				connection.SetWriteDeadline(time.Now().Add(replyDeadline))
				if _, err := connection.Write(append(reply, '\n')); err != nil {
					return
				}
			}
		}()
	}
}

func openDialWorkerSocket(directory string) (*net.UnixListener, error) {
	dialWorkerSocket := filepath.Join(directory, dialWorkerSocketName)
	if info, err := os.Lstat(dialWorkerSocket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("dial_worker_socket_taken")
		}
		if err := os.Remove(dialWorkerSocket); err != nil {
			return nil, err
		}
	}
	previous := syscall.Umask(0077)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: dialWorkerSocket, Net: "unix"})
	syscall.Umask(previous)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(dialWorkerSocket, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}
