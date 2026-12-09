package visor

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

const maximumWorkspaceLinkTargetBytes = 4096
const workspaceFrameOverheadBytes = 2048

var errWorkspaceRefused = errors.New("workspace_refused")

type execWorkspaceRequest struct {
	Protocol         string `json:"protocol"`
	CommandID        string `json:"commandId"`
	LeaseID          string `json:"leaseId"`
	Epoch            uint64 `json:"epoch"`
	WorkspaceID      string `json:"workspaceId"`
	Action           string `json:"action"`
	InputFingerprint string `json:"inputFingerprint,omitempty"`
	Offset           int64  `json:"offset,omitempty"`
	Data             string `json:"data,omitempty"`
	Final            bool   `json:"final,omitempty"`
	Acknowledged     string `json:"acknowledged,omitempty"`
	Since            string `json:"since,omitempty"`
	Reason           string `json:"reason,omitempty"`
	Within           string `json:"within,omitempty"`
	Name             string `json:"name,omitempty"`
	Reopen           bool   `json:"reopen,omitempty"`
	TakeOver         bool   `json:"takeOver,omitempty"`
	Disk             string `json:"disk,omitempty"`
	DiskFresh        bool   `json:"diskFresh,omitempty"`
}

type execWorkspaceEntry struct {
	Kind          string  `json:"kind"`
	Path          string  `json:"path"`
	Mode          *uint32 `json:"mode,omitempty"`
	ByteLength    *int64  `json:"byteLength,omitempty"`
	ContentDigest string  `json:"contentDigest,omitempty"`
	Target        string  `json:"target,omitempty"`
}

type execWorkspaceResponse struct {
	Protocol          string               `json:"protocol"`
	CommandID         string               `json:"commandId"`
	LeaseID           string               `json:"leaseId"`
	Epoch             uint64               `json:"epoch"`
	WorkspaceID       string               `json:"workspaceId"`
	Root              string               `json:"root"`
	Available         *int64               `json:"availableBytes,omitempty"`
	StoreRoom         *int64               `json:"storeRoomBytes,omitempty"`
	Offset            int64                `json:"offset"`
	Data              string               `json:"data"`
	Final             bool                 `json:"final,omitempty"`
	Since             string               `json:"since,omitempty"`
	Entries           []execWorkspaceEntry `json:"entries"`
	NextCursor        *string              `json:"nextCursor"`
	LoadState         string               `json:"loadState,omitempty"`
	PendingWorkspaces []string             `json:"pendingWorkspaces,omitempty"`
	FailedWorkspaces  []string             `json:"failedWorkspaces,omitempty"`
	Clashes           []string             `json:"clashes,omitempty"`
}

type workspaceRememberedFile struct {
	stamp  workspaceFileStamp
	digest string
}

type execWorkspaceState struct {
	mu            sync.Mutex
	root          string
	publicRoot    string
	remembered    map[string]map[string]workspaceRememberedFile
	listings      map[string]*workspaceListings
	extractions   map[string]*workspaceExtraction
	archives      map[string]*workspaceArchive
	applications  map[string]*workspaceApplication
	forgotten     map[string]string
	materializing map[string]bool
	ready         map[string]bool
	deferred      map[string]*execDeferredWorkspace
	placed        map[string]string
	mountDeferred func(string) (execDeferredMount, error)
	contents      workspaceStores
	disks         map[string]*workspaceDisk
}

type execWorkspaceIdentity struct {
	LeaseID          string `json:"leaseId"`
	Epoch            uint64 `json:"epoch"`
	WorkspaceID      string `json:"workspaceId"`
	InputFingerprint string `json:"inputFingerprint"`
}

func workspaceDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}
func validWorkspaceDigest(value string) bool {
	if len(value) != 71 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	decoded, err := hex.DecodeString(value[7:])
	return err == nil && hex.EncodeToString(decoded) == value[7:]
}
func validWorkspacePath(value string) bool {
	return len(value) > 0 && len(value) <= 4096 && fs.ValidPath(value) && value != "." && !strings.ContainsAny(value, "\\\x00") && path.Clean(value) == value
}
func validWorkspaceLinkTarget(link string, target string) bool {
	if len(target) == 0 || len(target) > maximumWorkspaceLinkTargetBytes || strings.HasPrefix(target, "/") || strings.ContainsAny(target, "\\\x00") {
		return false
	}
	depth := strings.Count(path.Dir(link), "/") + 1
	if path.Dir(link) == "." {
		depth = 0
	}
	for _, segment := range strings.Split(target, "/") {
		switch segment {
		case "", ".":
		case "..":
			if depth == 0 {
				return false
			}
			depth--
		default:
			depth++
		}
	}
	return true
}

func workspaceStreamChunkBytes(maxFrameBytes uint32) int {
	budget := int(maxFrameBytes) - workspaceFrameOverheadBytes
	if budget < 4 {
		return 0
	}
	return budget / 4 * 3
}

func decodeWorkspace(fields map[string]json.RawMessage) (execWorkspaceRequest, error) {
	action, err := decodeString(fields["action"])
	if err != nil {
		return execWorkspaceRequest{}, errInvalidFrame
	}
	keys := []string{"protocol", "commandId", "leaseId", "epoch", "workspaceId", "action"}
	switch action {
	case "discard", "pending":
	case "fail":
		keys = append(keys, "reason")
	case "prepare", "defer":
		keys = append(keys, "inputFingerprint")
		_, within := fields["within"]
		_, named := fields["name"]
		if within != named || (within && action != "prepare") {
			return execWorkspaceRequest{}, errInvalidFrame
		}
		if within {
			keys = append(keys, "within", "name")
		}
		if reopen, present := fields["reopen"]; present {
			if within || action != "prepare" || string(reopen) != "true" {
				return execWorkspaceRequest{}, errInvalidFrame
			}
			keys = append(keys, "reopen")
		}
		if takeOver, present := fields["takeOver"]; present {
			if _, reopening := fields["reopen"]; !reopening || string(takeOver) != "true" {
				return execWorkspaceRequest{}, errInvalidFrame
			}
			keys = append(keys, "takeOver")
		}
		if _, present := fields["disk"]; present {
			if action != "prepare" {
				return execWorkspaceRequest{}, errInvalidFrame
			}
			keys = append(keys, "disk")
			if fresh, present := fields["diskFresh"]; present {
				if string(fresh) != "true" {
					return execWorkspaceRequest{}, errInvalidFrame
				}
				keys = append(keys, "diskFresh")
			}
		}
	case "extract", "apply":
		keys = append(keys, "offset", "data", "final")
	case "lacks", "holds", "seal":
		keys = append(keys, "data")
	case "survey", "thaw":
	case "letGo":
		keys = append(keys, "disk")
	case "room":
		keys = append(keys, "offset")
	case "archive":
		keys = append(keys, "offset")
		if _, present := fields["acknowledged"]; present {
			keys = append(keys, "acknowledged")
		}
		if _, present := fields["since"]; present {
			keys = append(keys, "since")
		}
	default:
		return execWorkspaceRequest{}, errInvalidFrame
	}
	if !exactKeys(fields, keys...) {
		return execWorkspaceRequest{}, errInvalidFrame
	}
	for _, key := range keys {
		if string(fields[key]) == "null" {
			return execWorkspaceRequest{}, errInvalidFrame
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return execWorkspaceRequest{}, errInvalidFrame
	}
	var request execWorkspaceRequest
	if json.Unmarshal(raw, &request) != nil {
		return request, errInvalidFrame
	}
	for _, key := range []string{"commandId", "leaseId", "workspaceId"} {
		if _, err := decodeReference(fields[key]); err != nil {
			return request, err
		}
	}
	if _, present := fields["within"]; present {
		if _, err := decodeReference(fields["within"]); err != nil || request.Within == request.WorkspaceID || !validWorkspaceFolderName(request.Name) {
			return request, errInvalidFrame
		}
	}
	if _, err := decodeEpoch(fields["epoch"]); err != nil {
		return request, err
	}
	for _, key := range []string{"acknowledged", "since"} {
		if _, present := fields[key]; present {
			if _, err := decodeReference(fields[key]); err != nil || request.Offset != 0 {
				return request, errInvalidFrame
			}
		}
	}
	if action == "fail" && !validOpenFailureReason(request.Reason) {
		return request, errInvalidFrame
	}
	if (action == "prepare" || action == "defer") && !validWorkspaceDigest(request.InputFingerprint) {
		return request, errInvalidFrame
	}
	if request.Offset < 0 {
		return request, errInvalidFrame
	}
	if action == "extract" || action == "apply" {
		decoded, err := base64.StdEncoding.Strict().DecodeString(request.Data)
		if err != nil || (len(decoded) == 0 && !request.Final) {
			return request, errInvalidFrame
		}
	}
	if action == "lacks" || action == "holds" {
		decoded, err := base64.StdEncoding.Strict().DecodeString(request.Data)
		if err != nil || len(decoded) == 0 {
			return request, errInvalidFrame
		}
	}
	if action == "seal" {
		if _, err := base64.StdEncoding.Strict().DecodeString(request.Data); err != nil {
			return request, errInvalidFrame
		}
	}
	if _, present := fields["disk"]; (present || action == "letGo") && (len(request.Disk) == 0 || len(request.Disk) > 64 || strings.ContainsAny(request.Disk, "/\x00\n")) {
		return request, errInvalidFrame
	}
	return request, nil
}

func (server *Server) processWorkspace(request execWorkspaceRequest, maxFrameBytes uint32) (execWorkspaceResponse, error) {
	if request.Action == "lacks" {
		server.workspaces.contents.awaitKeptBeforeLacks(request)
	}
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.terminal {
		return execWorkspaceResponse{}, refusedBecause(errWorkspaceRefused, "the exec server stopped after its fence could not be saved")
	}
	if server.current == nil {
		return execWorkspaceResponse{}, refusedBecause(errWorkspaceRefused, "the exec server has no fence")
	}
	if request.LeaseID != server.current.LeaseID {
		return execWorkspaceResponse{}, refusedBecause(errWorkspaceRefused, "the request's lease is not the exec server's")
	}
	if request.Epoch != server.current.Epoch {
		return execWorkspaceResponse{}, refusedBecause(errWorkspaceRefused, "the request's fence epoch %d is not the exec server's epoch %d", request.Epoch, server.current.Epoch)
	}
	server.runtime.mu.Lock()
	defer server.runtime.mu.Unlock()
	protected := server.runtime.guardsWorkspaces(request.Epoch)
	if worker := server.runtime.process; worker != nil && worker.epoch != request.Epoch {
		select {
		case <-worker.done:
		default:
			if request.Action != "archive" {
				return execWorkspaceResponse{}, refusedBecause(errWorkspaceRefused, "a worker from fence epoch %d is still running", worker.epoch)
			}
		}
	}
	state := &server.workspaces
	state.mu.Lock()
	defer state.mu.Unlock()
	base := state.root
	if base == "" {
		base = agentNames.WorkspaceRoot
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return execWorkspaceResponse{}, errWorkspaceRefused
	}
	info, err := os.Lstat(base)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return execWorkspaceResponse{}, errWorkspaceRefused
	}
	owned, err := os.OpenRoot(base)
	if err != nil {
		return execWorkspaceResponse{}, errWorkspaceRefused
	}
	defer owned.Close()
	key := workspaceDigest([]byte(request.WorkspaceID))[7:]
	placed, err := state.placementOf(owned, key)
	if err != nil {
		return execWorkspaceResponse{}, err
	}
	asked := placed
	if request.Action == "prepare" {
		asked = ""
	}
	if request.Within != "" {
		asked = workspaceDigest([]byte(request.Within))[7:] + "/" + request.Name
	}
	response := execWorkspaceResponse{Protocol: "visor.workspace-response.v1", CommandID: request.CommandID, LeaseID: request.LeaseID, Epoch: request.Epoch, WorkspaceID: request.WorkspaceID, Root: state.placedRoot(key, asked), Entries: []execWorkspaceEntry{}}
	if request.Action == "pending" {
		if request.WorkspaceID != deferredWorkspacePollIdentity {
			return response, errWorkspaceRefused
		}
		response.PendingWorkspaces, response.FailedWorkspaces = state.pendingDeferred()
		return response, nil
	}
	if request.Action == "lacks" {
		data, _ := base64.StdEncoding.Strict().DecodeString(request.Data)
		names := strings.Split(string(data), "\n")
		copyKey := ""
		if pin, present := strings.CutPrefix(names[0], "pin "); present {
			if !validWorkspaceStoreName(pin) {
				return response, refusedBecause(errWorkspaceRefused, "a copy that pins contents is not named by a sha256 digest")
			}
			copyKey = pin
			names = names[1:]
		}
		for _, name := range names {
			if !validWorkspaceStoreName(name) {
				return response, refusedBecause(errWorkspaceRefused, "a content asked about is not a sha256 digest")
			}
		}
		store, err := state.contents.open(base, key)
		if err != nil {
			return response, refusedBecause(errWorkspaceRefused, "this VM's store of contents could not be opened")
		}
		lacks := store.lacking(names, copyKey, time.Now())
		bits := make([]byte, (len(names)+7)/8)
		for index, lacking := range lacks {
			if lacking {
				bits[index/8] |= 1 << (index % 8)
			}
		}
		response.Data = base64.StdEncoding.EncodeToString(bits)
		return response, nil
	}
	if request.Action == "letGo" {
		return response, state.letDiskGo(owned, base, request.Disk)
	}
	if request.Action == "room" {
		store, err := state.contents.open(base, key)
		if err != nil {
			return response, refusedBecause(errWorkspaceRefused, "this VM's store of contents could not be opened")
		}
		available, room, err := store.makeRoom(request.Offset, time.Now())
		if err != nil {
			return response, refusedBecause(errWorkspaceRefused, "this VM's free disk could not be read")
		}
		response.Available = &available
		response.StoreRoom = &room
		return response, nil
	}
	if request.Action == "fail" {
		deferred := state.deferred[key]
		if deferred == nil || deferred.identity.LeaseID != request.LeaseID || deferred.identity.Epoch != request.Epoch {
			return response, errWorkspaceRefused
		}
		if err := state.failDeferred(owned, key, deferred, request.Reason); err != nil {
			return response, err
		}
		response.LoadState = deferred.mount.state()
		return response, nil
	}
	metadata, err := owned.ReadFile(key + ".json")
	var identity execWorkspaceIdentity
	if err == nil && json.Unmarshal(metadata, &identity) != nil {
		return response, errWorkspaceRefused
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return response, errWorkspaceRefused
	}
	if request.Action == "defer" {
		if placed != "" {
			return response, refusedBecause(errWorkspaceRefused, "a folder placed in a parent folder is not opened later")
		}
		response.LoadState, err = state.deferWorkspace(owned, key, request, identity, err, protected)
		return response, err
	}
	if request.Action == "apply" {
		if err != nil {
			return response, refusedBecause(errWorkspaceRefused, "the folder was never prepared in this environment")
		}
		if identity.LeaseID != request.LeaseID || identity.WorkspaceID != request.WorkspaceID || identity.Epoch != request.Epoch {
			return response, refusedBecause(errWorkspaceRefused, "the folder was prepared for another lease, workspace or fence epoch")
		}
		if !state.ready[key] || state.materializing[key] || state.deferred[key] != nil {
			return response, refusedBecause(errWorkspaceRefused, "the folder is not ready to take changes")
		}
		if placed != "" {
			if err := placedFolderReal(owned, placed); err != nil {
				return response, err
			}
		}
		offset, clashes, err := state.apply(owned, key, request)
		if err != nil {
			return response, err
		}
		response.Offset = offset
		response.Clashes = clashes
		return response, nil
	}
	if deferred := state.deferred[key]; deferred != nil && request.Action == "prepare" {
		if deferred.identity != (execWorkspaceIdentity{LeaseID: request.LeaseID, Epoch: request.Epoch, WorkspaceID: request.WorkspaceID, InputFingerprint: request.InputFingerprint}) || deferred.mount.state() == "failed" {
			return response, errWorkspaceRefused
		}
	}
	dataKey := state.dataKey(key)
	reopens, reopenErr := state.reopensFolder(owned, key, dataKey, request, identity, err, asked, placed)
	if reopenErr != nil {
		return response, reopenErr
	}
	completedExtraction := state.extractions[key] != nil && state.extractions[key].finished
	if protected && !state.materializing[key] && !reopens && ((request.Action == "prepare" && err == nil) || (request.Action == "extract" && !completedExtraction) || (request.Action == "discard" && err == nil)) {
		return response, errWorkspaceRefused
	}
	if request.Action == "discard" {
		if deferred := state.deferred[key]; deferred != nil {
			if deferred.identity.LeaseID != request.LeaseID || deferred.identity.Epoch != request.Epoch {
				return response, errWorkspaceRefused
			}
			deferred.mount.close()
			delete(state.deferred, key)
			if removeErr := owned.RemoveAll(dataKey); removeErr != nil {
				return response, errWorkspaceRefused
			}
		}
		if errors.Is(err, fs.ErrNotExist) {
			if removeErr := state.unplace(owned, key, placed); removeErr != nil {
				return response, removeErr
			}
			if removeErr := owned.RemoveAll(key); removeErr != nil {
				return response, errWorkspaceRefused
			}
			return response, nil
		}
		if identity.LeaseID != request.LeaseID || identity.WorkspaceID != request.WorkspaceID || identity.Epoch > request.Epoch {
			return response, errWorkspaceRefused
		}
		state.forget(key, "it was discarded")
		if err := state.releaseDisk(owned, key); err != nil {
			return response, err
		}
		if placed != "" && dataKey == placed {
			if err := state.unplace(owned, key, placed); err != nil {
				return response, err
			}
		} else if err := owned.RemoveAll(dataKey); err != nil {
			return response, errWorkspaceRefused
		}
		if dataKey != key {
			if err := owned.RemoveAll(key); err != nil {
				return response, errWorkspaceRefused
			}
		}
		if err := owned.Remove(key + ".json"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return response, errWorkspaceRefused
		}
		return response, nil
	}
	if request.Action == "prepare" {
		next := execWorkspaceIdentity{LeaseID: request.LeaseID, Epoch: request.Epoch, WorkspaceID: request.WorkspaceID, InputFingerprint: request.InputFingerprint}
		if reopens {
			state.forgetFolder(key, "the next session opened it again")
			if err := writeWorkspaceIdentity(owned, key, next); err != nil {
				return response, err
			}
			if state.materializing == nil {
				state.materializing = make(map[string]bool)
			}
			state.materializing[key] = true
			state.contents.folderBusy(key)
		} else if err == nil && identity.Epoch == request.Epoch {
			if identity != next || asked != placed {
				return response, errWorkspaceRefused
			}
		} else {
			if err == nil && (identity.Epoch > request.Epoch || identity.LeaseID != request.LeaseID || identity.WorkspaceID != request.WorkspaceID) {
				return response, errWorkspaceRefused
			}
			state.forgetFolder(key, "it was prepared again")
			if err := state.releaseDisk(owned, key); err != nil {
				return response, err
			}
			if placed != "" && dataKey == placed {
				if err := state.unplace(owned, key, placed); err != nil {
					return response, err
				}
			} else if err := owned.RemoveAll(dataKey); err != nil {
				return response, errWorkspaceRefused
			}
			if asked != "" {
				if err := state.placeFolder(owned, key, request, asked); err != nil {
					return response, err
				}
			} else if err := owned.Mkdir(state.dataKey(key), 0700); err != nil {
				return response, errWorkspaceRefused
			}
			if request.Disk != "" {
				if err := state.mountDisk(owned, base, key, state.dataKey(key), request); err != nil {
					return response, err
				}
			}
			if err := writeWorkspaceIdentity(owned, key, next); err != nil {
				return response, err
			}
			if state.materializing == nil {
				state.materializing = make(map[string]bool)
			}
			state.materializing[key] = true
			state.contents.folderBusy(key)
		}
		available, err := workspaceAvailableBytes(base)
		if err != nil {
			return response, errWorkspaceRefused
		}
		response.Available = &available
		return response, nil
	}
	if err != nil {
		return response, refusedBecause(errWorkspaceRefused, "the folder was never prepared in this environment")
	}
	if identity.LeaseID != request.LeaseID || identity.WorkspaceID != request.WorkspaceID {
		return response, refusedBecause(errWorkspaceRefused, "the folder was prepared for another lease or workspace")
	}
	if identity.Epoch != request.Epoch {
		return response, refusedBecause(errWorkspaceRefused, "the folder was prepared under fence epoch %d, not %d", identity.Epoch, request.Epoch)
	}
	if placed != "" && dataKey == placed {
		if err := placedFolderReal(owned, placed); err != nil {
			return response, err
		}
	}
	rootInfo, err := owned.Lstat(dataKey)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return response, refusedBecause(errWorkspaceRefused, "the folder's contents are missing")
	}
	switch request.Action {
	case "extract":
		offset, err := state.extract(owned, base, key, request)
		if err != nil {
			return response, errWorkspaceRefused
		}
		response.Offset = offset
		if request.Final {
			if deferred := state.deferred[key]; deferred != nil {
				if err := deferred.mount.publish(path.Join(base, dataKey)); err != nil {
					deferred.mount.fail()
					return response, errWorkspaceRefused
				}
				response.LoadState = deferred.mount.state()
			}
			delete(state.materializing, key)
			state.contents.folderIdle(key)
			if state.ready == nil {
				state.ready = map[string]bool{}
			}
			state.ready[key] = true
		}
	case "holds":
		disk := state.diskOf(key)
		if disk == nil || !disk.imageSet {
			return response, refusedBecause(errWorkspaceRefused, "the folder is not on a saved disk")
		}
		data, _ := base64.StdEncoding.Strict().DecodeString(request.Data)
		lines := strings.Split(string(data), "\n")
		bits := make([]byte, (len(lines)+7)/8)
		for index, line := range lines {
			if disk.holds(line) {
				bits[index/8] |= 1 << (index % 8)
			}
		}
		response.Data = base64.StdEncoding.EncodeToString(bits)
	case "survey":
		data, err := state.survey(owned, key)
		if err != nil {
			return response, err
		}
		response.Data = base64.StdEncoding.EncodeToString(data)
	case "seal":
		data, _ := base64.StdEncoding.Strict().DecodeString(request.Data)
		drop := []string{}
		if len(data) > 0 {
			drop = strings.Split(string(data), "\x00")
		}
		if err := state.seal(owned, key, drop); err != nil {
			return response, err
		}
	case "thaw":
		if err := state.thaw(key); err != nil {
			return response, err
		}
	case "archive":
		chunk := workspaceStreamChunkBytes(maxFrameBytes)
		if chunk <= 0 {
			return response, errFrameTooLarge
		}
		data, final, since, err := state.archive(owned, key, request, chunk)
		if err != nil {
			return response, err
		}
		response.Offset = request.Offset
		response.Data = base64.StdEncoding.EncodeToString(data)
		response.Final = final
		response.Since = since
	default:
		return response, errWorkspaceRefused
	}
	return response, nil
}

func decodeWorkspaceIdentity(metadata []byte) (execWorkspaceIdentity, error) {
	var identity execWorkspaceIdentity
	if err := json.Unmarshal(metadata, &identity); err != nil {
		return identity, errWorkspaceRefused
	}
	return identity, nil
}

func writeWorkspaceIdentity(owned *os.Root, key string, identity execWorkspaceIdentity) error {
	body, err := json.Marshal(identity)
	if err != nil {
		return errWorkspaceRefused
	}
	if err := owned.WriteFile(key+".pending", body, 0600); err != nil {
		return errWorkspaceRefused
	}
	if err := owned.Rename(key+".pending", key+".json"); err != nil {
		return errWorkspaceRefused
	}
	return nil
}

func (state *execWorkspaceState) forget(key string, reason string) {
	state.contents.release(key)
	state.forgetFolder(key, reason)
}

func (state *execWorkspaceState) forgetFolder(key string, reason string) {
	delete(state.ready, key)
	delete(state.materializing, key)
	state.contents.folderIdle(key)

	if extraction := state.extractions[key]; extraction != nil {
		extraction.abort()
		delete(state.extractions, key)
	}
	if application := state.applications[key]; application != nil {
		application.abort()
		delete(state.applications, key)
	}
	if archive := state.archives[key]; archive != nil {
		archive.abort(reason)
		delete(state.archives, key)
		if state.forgotten == nil {
			state.forgotten = map[string]string{}
		}
		state.forgotten[key] = reason
	}
	delete(state.remembered, key)
	delete(state.listings, key)
}

func (state *execWorkspaceState) remember(key string, learned map[string]workspaceRememberedFile) {
	if len(learned) == 0 {
		return
	}
	if state.remembered == nil {
		state.remembered = map[string]map[string]workspaceRememberedFile{}
	}
	files := state.remembered[key]
	if files == nil {
		files = map[string]workspaceRememberedFile{}
		state.remembered[key] = files
	}
	for name, file := range learned {
		files[name] = file
	}
}

func (state *execWorkspaceState) rememberedFiles(key string) map[string]workspaceRememberedFile {
	snapshot := map[string]workspaceRememberedFile{}
	for name, file := range state.remembered[key] {
		snapshot[name] = file
	}
	return snapshot
}

func (state *execWorkspaceState) rootFor(key string) string {
	if state.publicRoot == "" {
		return agentNames.WorkspaceRoot + "/" + key
	}
	return path.Join(state.publicRoot, key)
}
