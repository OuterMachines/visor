package visor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"sync"
	"time"
)

const workspaceStoreFolder = ".contents"
const workspaceStoreRecord = "VISOR.store"
const workspaceKeepRecord = "VISOR.keep"
const workspaceStoredTypeflag = 'O'
const workspaceStoredListBytes = 4 << 20
const workspaceStoreReserveBytes = int64(1) << 30
const workspaceStoreDiskShare = 4
const workspaceStorePinsKeptFor = time.Hour
const workspaceStoreDiskCheckBytes = int64(16) << 20
const workspaceStoreKeepWait = 10 * time.Second

var errWorkspaceStorePartDropped = errors.New("workspace_store_part_dropped")
var errWorkspaceStoreWrite = errors.New("workspace_store_write")

type workspaceStoreFile struct {
	size int64
	used time.Time
}

type workspaceStore struct {
	mu      sync.Mutex
	root    *os.Root
	folder  string
	loaded  bool
	files   map[string]workspaceStoreFile
	pending map[string]bool
	pins    map[string]workspaceStorePins
	bytes   int64
	parts   uint64
}

type workspaceStorePins struct {
	names map[string]bool
	at    time.Time
}

type workspaceStores struct {
	mu      sync.Mutex
	stores  map[string]*workspaceStore
	busy    map[string]time.Time
	queue   []workspaceKeepJob
	running *workspaceKeepRun
	changed chan struct{}
}

type workspaceStorePart struct {
	store     *workspaceStore
	name      string
	part      string
	size      int64
	file      *os.File
	failed    bool
	dropped   bool
	unchecked int64
}

func validWorkspaceStoreName(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

func (stores *workspaceStores) open(base string, key string) (*workspaceStore, error) {
	if !validWorkspaceStoreName(key) {
		return nil, errWorkspaceRefused
	}
	stores.mu.Lock()
	defer stores.mu.Unlock()
	if found := stores.stores[key]; found != nil {
		return found, nil
	}
	owned, err := os.OpenRoot(base)
	if err != nil {
		return nil, errWorkspaceRefused
	}
	defer owned.Close()
	folder := path.Join(workspaceStoreFolder, key)
	if err := owned.MkdirAll(folder, 0700); err != nil {
		return nil, errWorkspaceRefused
	}
	root, err := owned.OpenRoot(folder)
	if err != nil {
		return nil, errWorkspaceRefused
	}
	store := &workspaceStore{root: root, folder: path.Join(base, folder), files: map[string]workspaceStoreFile{}, pending: map[string]bool{}, pins: map[string]workspaceStorePins{}}
	if stores.stores == nil {
		stores.stores = map[string]*workspaceStore{}
	}
	stores.stores[key] = store
	return store, nil
}

func (store *workspaceStore) load() {
	if store.loaded {
		return
	}
	store.loaded = true
	listing, err := store.root.Open(".")
	if err != nil {
		return
	}
	defer listing.Close()
	entries, err := listing.ReadDir(-1)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if !validWorkspaceStoreName(name) || !info.Mode().IsRegular() {
			_ = store.root.RemoveAll(name)
			continue
		}
		store.files[name] = workspaceStoreFile{size: info.Size(), used: info.ModTime()}
		store.bytes += info.Size()
	}
}

func (store *workspaceStore) lacking(names []string, copyKey string, now time.Time) []bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.load()
	pins := store.pins[copyKey]
	if copyKey != "" && pins.names == nil {
		pins = workspaceStorePins{names: map[string]bool{}, at: now}
	}
	lacks := make([]bool, len(names))
	for index, name := range names {
		file, held := store.files[name]
		lacks[index] = !held
		if held {
			file.used = now
			store.files[name] = file
			if copyKey != "" {
				pins.names[name] = true
			}
		}
	}
	if copyKey != "" {
		store.pins[copyKey] = pins
	}
	return lacks
}

func (store *workspaceStore) release(copyKey string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	delete(store.pins, copyKey)
}

func (store *workspaceStore) pinned(now time.Time) map[string]bool {
	held := map[string]bool{}
	for copyKey, pins := range store.pins {
		if now.Sub(pins.at) >= workspaceStorePinsKeptFor {
			delete(store.pins, copyKey)
			continue
		}
		for name := range pins.names {
			held[name] = true
		}
	}
	return held
}

func (store *workspaceStore) clear() {
	store.mu.Lock()
	defer store.mu.Unlock()
	for name := range store.files {
		_ = store.root.Remove(name)
	}
	store.files = map[string]workspaceStoreFile{}
	store.bytes = 0
}

func (store *workspaceStore) layOut(name string, size int64, destination io.Writer, digest hash.Hash) error {
	store.mu.Lock()
	_, held := store.files[name]
	store.mu.Unlock()
	if !held {
		return refusedBecause(errWorkspaceRefused, "this VM no longer holds the content %s", name)
	}
	source, err := store.root.Open(name)
	if err != nil {
		store.clear()
		return refusedBecause(errWorkspaceRefused, "this VM's copy of the content %s could not be opened, so every content it kept is dropped", name)
	}
	defer source.Close()
	written := workspaceStoreWrittenTo{destination: destination}
	count, err := io.Copy(&written, io.TeeReader(io.LimitReader(source, size+1), digest))
	if written.err != nil {
		return refusedBecause(errWorkspaceRefused, "the content %s could not be written into the folder: %v", name, written.err)
	}
	if err != nil || count != size || hex.EncodeToString(digest.Sum(nil)) != name {
		store.clear()
		return refusedBecause(errWorkspaceRefused, "this VM's copy of the content %s changed, so every content it kept is dropped", name)
	}
	return nil
}

func (store *workspaceStore) unpinnedOldestFirst(now time.Time) []string {
	held := store.pinned(now)
	names := make([]string, 0, len(store.files))
	for name := range store.files {
		if !held[name] {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(left, right int) bool {
		return store.files[names[left]].used.Before(store.files[names[right]].used)
	})
	return names
}

func (store *workspaceStore) remove(name string) {
	store.bytes -= store.files[name].size
	delete(store.files, name)
	_ = store.root.Remove(name)
}

func (store *workspaceStore) evict(room int64, limit int64, now time.Time) {
	if store.bytes+room <= limit {
		return
	}
	target := limit - limit/10
	for _, name := range store.unpinnedOldestFirst(now) {
		if store.bytes+room <= target {
			return
		}
		store.remove(name)
	}
}

func (store *workspaceStore) makeRoom(needed int64, now time.Time) (int64, int64, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.load()
	total, available, err := workspaceDiskBytes(store.folder)
	if err != nil {
		return 0, 0, err
	}
	for _, name := range store.unpinnedOldestFirst(now) {
		if available >= needed+workspaceStoreReserveBytes {
			break
		}
		size := store.files[name].size
		store.remove(name)
		available += size
	}
	_, available, err = workspaceDiskBytes(store.folder)
	if err != nil {
		return 0, 0, err
	}
	held := store.pinned(now)
	pinnedBytes := int64(0)
	for name := range held {
		pinnedBytes += store.files[name].size
	}
	unpinnedBytes := store.bytes - pinnedBytes
	room := min(total/workspaceStoreDiskShare-pinnedBytes, available+unpinnedBytes-workspaceStoreReserveBytes)
	return available, max(room, 0), nil
}

func (stores *workspaceStores) release(copyKey string) {
	stores.mu.Lock()
	all := make([]*workspaceStore, 0, len(stores.stores))
	for _, store := range stores.stores {
		all = append(all, store)
	}
	stores.mu.Unlock()
	for _, store := range all {
		store.release(copyKey)
	}
}

func (store *workspaceStore) begin(name string, size int64, now time.Time) *workspaceStorePart {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.load()
	if _, held := store.files[name]; held || store.pending[name] {
		return nil
	}
	total, available, err := workspaceDiskBytes(store.folder)
	if err != nil {
		return nil
	}
	if available-size < workspaceStoreReserveBytes {
		return nil
	}
	limit := total / workspaceStoreDiskShare
	store.evict(size, limit, now)
	if store.bytes+size > limit {
		return nil
	}
	store.parts++
	part := name + "." + strconv.FormatUint(store.parts, 10) + ".part"
	file, err := store.root.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil
	}
	store.pending[name] = true
	return &workspaceStorePart{store: store, name: name, part: part, size: size, file: file}
}

func (part *workspaceStorePart) finish(kept bool, now time.Time) {
	store := part.store
	if part.dropped {
		store.mu.Lock()
		defer store.mu.Unlock()
		delete(store.pending, part.name)
		return
	}
	closeErr := part.file.Close()
	store.mu.Lock()
	defer store.mu.Unlock()
	delete(store.pending, part.name)
	if !kept || part.failed || closeErr != nil {
		_ = store.root.Remove(part.part)
		return
	}
	if err := store.root.Rename(part.part, part.name); err != nil {
		_ = store.root.Remove(part.part)
		return
	}
	store.files[part.name] = workspaceStoreFile{size: part.size, used: now}
	store.bytes += part.size
}

func (part *workspaceStorePart) Write(data []byte) (int, error) {
	if part.dropped {
		return len(data), nil
	}
	if _, err := part.file.Write(data); err != nil {

		part.drop()
		return len(data), nil
	}
	part.unchecked += int64(len(data))
	if part.unchecked >= workspaceStoreDiskCheckBytes {
		part.unchecked = 0
		if _, available, err := workspaceDiskBytes(part.store.folder); err != nil || available < workspaceStoreReserveBytes {
			part.drop()
		}
	}
	return len(data), nil
}

func (part *workspaceStorePart) discard() {
	part.failed = true
	part.dropped = true
	_ = part.file.Close()
	_ = part.store.root.Remove(part.part)
}

func (part *workspaceStorePart) drop() {
	part.discard()
	part.store.giveBack(time.Now())
}

func (store *workspaceStore) giveBack(now time.Time) {
	store.mu.Lock()
	defer store.mu.Unlock()
	for _, name := range store.unpinnedOldestFirst(now) {
		_, available, err := workspaceDiskBytes(store.folder)
		if err != nil || available >= workspaceStoreReserveBytes {
			return
		}
		store.remove(name)
	}
}

func (store *workspaceStore) dropUnpinned(now time.Time) bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.load()
	names := store.unpinnedOldestFirst(now)
	for _, name := range names {
		store.remove(name)
	}
	return len(names) > 0
}
