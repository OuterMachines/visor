package visor

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const workspaceKeepStall = 20 * time.Second
const workspaceKeepAwaitedStall = 2 * time.Second
const workspaceKeepLifetime = 10 * time.Minute

var errWorkspaceKeepStopped = errors.New("workspace_keep_stopped")

type workspaceStoreKeep struct {
	store *workspaceStore
	name  string
	path  string
	size  int64
}

type workspaceKeepJob struct {
	store *workspaceStore
	keep  func(run *workspaceKeepRun) bool
}

type workspaceKeepRun struct {
	stopped   atomic.Bool
	abandoned atomic.Bool
	finished  atomic.Bool
	progress  atomic.Int64
	started   time.Time
}

type workspaceStoreWrittenTo struct {
	destination io.Writer
	err         error
}

func (written *workspaceStoreWrittenTo) Write(data []byte) (int, error) {
	count, err := written.destination.Write(data)
	if err != nil {
		written.err = err
	}
	return count, err
}

type workspaceKeptWriter struct {
	part *workspaceStorePart
	run  *workspaceKeepRun
}

func (writer workspaceKeptWriter) Write(data []byte) (int, error) {
	if writer.run.stopped.Load() || writer.run.abandoned.Load() {
		return 0, errWorkspaceKeepStopped
	}
	count, err := writer.part.Write(data)
	writer.run.progress.Store(time.Now().UnixNano())
	if writer.part.dropped {
		return count, errWorkspaceStorePartDropped
	}
	return count, err
}

func (run *workspaceKeepRun) idle(now time.Time) time.Duration {
	return now.Sub(time.Unix(0, run.progress.Load()))
}

func (stores *workspaceStores) changedLocked() {
	if stores.changed != nil {
		close(stores.changed)
	}
	stores.changed = make(chan struct{})
}

func (stores *workspaceStores) busyLocked(now time.Time) bool {
	for key, since := range stores.busy {
		if now.Sub(since) >= workspaceStorePinsKeptFor {
			delete(stores.busy, key)
			continue
		}
		return true
	}
	return false
}

func (stores *workspaceStores) folderBusy(key string) {
	stores.mu.Lock()
	defer stores.mu.Unlock()
	if stores.busy == nil {
		stores.busy = map[string]time.Time{}
	}
	stores.busy[key] = time.Now()
	if stores.running != nil {
		stores.running.stopped.Store(true)
	}
	stores.changedLocked()
}

func (stores *workspaceStores) folderIdle(key string) {
	stores.mu.Lock()
	defer stores.mu.Unlock()
	if _, held := stores.busy[key]; !held {
		return
	}
	delete(stores.busy, key)
	stores.kickLocked(time.Now())
	stores.changedLocked()
}

func (stores *workspaceStores) keepLater(jobs []workspaceKeepJob) {
	if len(jobs) == 0 {
		return
	}
	stores.mu.Lock()
	defer stores.mu.Unlock()
	stores.queue = append(stores.queue, jobs...)
	stores.kickLocked(time.Now())
	stores.changedLocked()
}

func (stores *workspaceStores) kickLocked(now time.Time) {
	if stores.running != nil || len(stores.queue) == 0 || stores.busyLocked(now) {
		return
	}
	jobs := stores.queue
	stores.queue = nil
	run := &workspaceKeepRun{started: now}
	run.progress.Store(now.UnixNano())
	stores.running = run
	go stores.work(run, jobs)
	go stores.watch(run)
}

func (stores *workspaceStores) work(run *workspaceKeepRun, jobs []workspaceKeepJob) {
	left := []workspaceKeepJob{}
	for index, job := range jobs {
		if run.stopped.Load() || run.abandoned.Load() {
			left = jobs[index:]
			break
		}
		run.progress.Store(time.Now().UnixNano())
		done := job.keep(run)
		if run.abandoned.Load() {
			return
		}
		if !done {
			left = jobs[index:]
			break
		}
	}
	run.finished.Store(true)
	stores.mu.Lock()
	defer stores.mu.Unlock()
	if stores.running != run {
		return
	}
	stores.running = nil
	stores.queue = append(left, stores.queue...)
	stores.kickLocked(time.Now())
	stores.changedLocked()
}

func (stores *workspaceStores) watch(run *workspaceKeepRun) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if run.finished.Load() {
			return
		}
		now := time.Now()
		if run.idle(now) < workspaceKeepStall && now.Sub(run.started) < workspaceKeepLifetime {
			continue
		}
		stores.mu.Lock()
		if stores.running == run {
			run.abandoned.Store(true)
			stores.running = nil
			stores.kickLocked(now)
			stores.changedLocked()
		}
		stores.mu.Unlock()
		return
	}
}

func (stores *workspaceStores) awaitKept(key string, copyKey string, limit time.Duration) {
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Second / 2)
	defer ticker.Stop()
	for {
		now := time.Now()
		stores.mu.Lock()
		store := stores.stores[key]
		keeping := len(stores.queue) > 0 || (stores.running != nil && stores.running.idle(now) < workspaceKeepAwaitedStall)
		quiet := !stores.busyLocked(now)
		changed := stores.changed
		stores.mu.Unlock()
		if store == nil || !keeping || !quiet || changed == nil {
			return
		}
		store.mu.Lock()
		_, asked := store.pins[copyKey]
		store.mu.Unlock()
		if asked {
			return
		}
		select {
		case <-changed:
		case <-ticker.C:
		case <-deadline.C:
			return
		}

	}
}

func (stores *workspaceStores) awaitKeptBeforeLacks(request execWorkspaceRequest) {
	data, err := base64.StdEncoding.Strict().DecodeString(request.Data)
	if err != nil {
		return
	}
	first, _, _ := strings.Cut(string(data), "\n")
	copyKey, pinned := strings.CutPrefix(first, "pin ")
	if !pinned || !validWorkspaceStoreName(copyKey) {
		return
	}
	stores.awaitKept(workspaceDigest([]byte(request.WorkspaceID))[7:], copyKey, workspaceStoreKeepWait)
}

func (stores *workspaceStores) freeUnpinned(now time.Time) bool {
	stores.mu.Lock()
	all := make([]*workspaceStore, 0, len(stores.stores))
	for _, store := range stores.stores {
		all = append(all, store)
	}
	if stores.running != nil {
		stores.running.stopped.Store(true)
	}
	stores.mu.Unlock()
	freed := false
	for _, store := range all {
		freed = store.dropUnpinned(now) || freed
	}
	return freed
}

func (store *workspaceStore) keepJob(folder string, file string, name string, size int64) workspaceKeepJob {
	return workspaceKeepJob{store: store, keep: func(run *workspaceKeepRun) bool {
		root, err := os.OpenRoot(folder)
		if err != nil {
			return true
		}
		defer root.Close()
		source, err := root.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
		if err != nil {
			return true
		}
		defer source.Close()
		info, err := source.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() != size {
			return true
		}
		return store.keepContent(run, name, size, source)
	}}
}

func (store *workspaceStore) keepContent(run *workspaceKeepRun, name string, size int64, source io.Reader) bool {
	if run.stopped.Load() || run.abandoned.Load() {
		return false
	}
	part := store.begin(name, size, time.Now())
	if part == nil {
		return true
	}
	digest := sha256.New()
	count, err := io.Copy(io.MultiWriter(workspaceKeptWriter{part: part, run: run}, digest), io.LimitReader(source, size+1))
	if run.abandoned.Load() {
		part.finish(false, time.Now())
		return true
	}
	if errors.Is(err, errWorkspaceKeepStopped) {
		part.finish(false, time.Now())
		return false
	}
	part.finish(err == nil && count == size && hex.EncodeToString(digest.Sum(nil)) == name, time.Now())
	return true
}
