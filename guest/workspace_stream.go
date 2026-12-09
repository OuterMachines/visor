package visor

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const workspaceDigestRecord = "VISOR.sha256"
const workspaceSizeRecord = "VISOR.size"
const workspaceSnapshotBytes = 8 << 20

type workspaceExtraction struct {
	writer      *io.PipeWriter
	done        chan workspaceStreamResult
	received    int64
	lastCommand string
	lastOffset  int64
	lastLength  int64
	lastDigest  [32]byte
	finished    bool
	result      error
}

type workspaceStreamResult struct {
	learned map[string]workspaceRememberedFile
	listing []workspaceListedEntry
	keep    []workspaceStoreKeep
	named   map[string]bool
	err     error
}

type workspaceRoom struct {
	freeUp func() bool
	tried  bool
}

func (room *workspaceRoom) retry(action func() error) error {
	err := action()
	if err == nil || room.tried || !errors.Is(err, syscall.ENOSPC) {
		return err
	}
	room.tried = true
	if !room.freeUp() {
		return err
	}
	return action()
}

type workspaceRoomyFile struct {
	file *os.File
	room *workspaceRoom
}

func (roomy workspaceRoomyFile) Write(data []byte) (int, error) {
	written := 0
	err := roomy.room.retry(func() error {
		count, err := roomy.file.Write(data[written:])
		written += count
		return err
	})
	return written, err
}

type workspaceArchive struct {
	reader      *io.PipeReader
	done        chan workspaceStreamResult
	sent        int64
	lastCommand string
	last        []byte
	lastFinal   bool
	finished    bool
	stopped     string
	restarted   int64
	learned     map[string]workspaceRememberedFile
	since       string
}

func (extraction *workspaceExtraction) abort() {
	if !extraction.finished {
		_ = extraction.writer.CloseWithError(errWorkspaceRefused)
		<-extraction.done
		extraction.finished = true
		extraction.result = errWorkspaceRefused
	}
}

func (archive *workspaceArchive) abort(reason string) {
	if !archive.finished {
		_ = archive.reader.CloseWithError(errWorkspaceRefused)
		<-archive.done
		archive.finished = true
		archive.stopped = reason
	}
}

func workspaceFailure(err error) string {
	if reason := refusalReason(err); reason != "" {
		return reason
	}
	return err.Error()
}

func (state *execWorkspaceState) extract(owned *os.Root, base string, key string, request execWorkspaceRequest) (int64, error) {
	data, _ := base64.StdEncoding.Strict().DecodeString(request.Data)
	digest := sha256.Sum256(data)
	if state.extractions == nil {
		state.extractions = map[string]*workspaceExtraction{}
	}
	extraction := state.extractions[key]
	if extraction != nil && request.CommandID == extraction.lastCommand && request.Offset == extraction.lastOffset && int64(len(data)) == extraction.lastLength && digest == extraction.lastDigest {
		if extraction.finished && extraction.result != nil {
			return 0, extraction.result
		}
		return extraction.lastOffset + extraction.lastLength, nil
	}
	if extraction == nil {
		if request.Offset != 0 {
			return 0, errWorkspaceRefused
		}
		root, err := owned.OpenRoot(state.dataKey(key))
		if err != nil {
			return 0, errWorkspaceRefused
		}
		reader, writer := io.Pipe()
		extraction = &workspaceExtraction{writer: writer, done: make(chan workspaceStreamResult, 1)}
		state.extractions[key] = extraction
		stores := func(name string) *workspaceStore {
			store, err := state.contents.open(base, name)
			if err != nil {
				return nil
			}
			return store
		}
		room := &workspaceRoom{freeUp: func() bool { return state.contents.freeUnpinned(time.Now()) }}
		disk := state.diskOf(key)
		go func() {
			result := extractWorkspaceTar(root, reader, stores, room, disk)
			if result.err == nil && disk != nil {
				result = settleWorkspaceDisk(root, disk, result)
			}
			_ = root.Close()
			if result.err != nil {
				_ = reader.CloseWithError(result.err)
			} else {
				_, _ = io.Copy(io.Discard, reader)
				_ = reader.Close()
			}
			extraction.done <- result
		}()
	}
	if extraction.finished || request.Offset != extraction.received {
		return 0, errWorkspaceRefused
	}
	if len(data) > 0 {
		if _, err := extraction.writer.Write(data); err != nil {
			extraction.abort()
			return 0, errWorkspaceRefused
		}
	}
	extraction.lastCommand, extraction.lastOffset, extraction.lastLength, extraction.lastDigest = request.CommandID, request.Offset, int64(len(data)), digest
	extraction.received += int64(len(data))
	if !request.Final {
		return extraction.received, nil
	}
	_ = extraction.writer.Close()
	result := <-extraction.done
	state.contents.release(key)
	extraction.finished = true
	extraction.result = result.err
	if result.err != nil {
		return 0, errWorkspaceRefused
	}
	state.remember(key, result.learned)
	state.markTracked(key, result.named, nil)
	state.listingsFor(key).input = &workspaceListing{cursor: request.CommandID, entries: result.listing}
	if len(result.keep) > 0 {
		folder := path.Join(base, state.dataKey(key))
		jobs := make([]workspaceKeepJob, 0, len(result.keep))
		for _, kept := range result.keep {
			jobs = append(jobs, kept.store.keepJob(folder, kept.path, kept.name, kept.size))
		}
		state.contents.keepLater(jobs)
	}

	return extraction.received, nil
}

func settleWorkspaceDisk(root *os.Root, disk *workspaceDisk, result workspaceStreamResult) workspaceStreamResult {
	if err := disk.removeUnnamed(root, result.named); err != nil {
		return workspaceStreamResult{err: refusedBecause(errWorkspaceRefused, "a file the folder no longer holds could not be taken off its disk: %v", err)}
	}
	walked, err := walkWorkspaceEntries(root, workspaceDiskSkipped)
	if err != nil {
		return workspaceStreamResult{err: err}
	}
	result.listing = disk.known(walked, result.learned)
	return result
}

func clearWorkspacePathFor(root *os.Root, name string, directory bool) error {
	parts := strings.Split(name, "/")
	for depth := 1; depth < len(parts); depth++ {
		ancestor := strings.Join(parts[:depth], "/")
		info, err := root.Lstat(ancestor)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return root.Remove(ancestor)
		}
	}
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if directory && info.IsDir() {
		return nil
	}
	return root.RemoveAll(name)
}

func extractWorkspaceTar(root *os.Root, source io.Reader, stores func(string) *workspaceStore, room *workspaceRoom, disk *workspaceDisk) workspaceStreamResult {
	learned := map[string]workspaceRememberedFile{}
	listing := []workspaceListedEntry{}
	keep := []workspaceStoreKeep{}
	given := map[string]bool{}
	refused := workspaceStreamResult{err: errWorkspaceRefused}
	reader := tar.NewReader(source)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			sortWorkspaceListing(listing)
			return workspaceStreamResult{learned: learned, listing: listing, keep: keep, named: given}
		}
		if err != nil {
			return refused
		}
		name := strings.TrimSuffix(header.Name, "/")
		if !validWorkspacePath(name) {
			return refused
		}
		if disk != nil && header.Typeflag != workspaceStoredTypeflag && header.Typeflag != workspaceImageTypeflag {
			if workspaceDiskSkipped(strings.SplitN(name, "/", 2)[0]) {
				return refused
			}
			if _, kept := header.PAXRecords[workspaceKeepRecord]; !kept {
				if err := clearWorkspacePathFor(root, name, header.Typeflag == tar.TypeDir); err != nil {
					return refused
				}
				given[name] = true
			}
		}
		mode := os.FileMode(header.Mode).Perm()
		if int64(mode) != header.Mode&0o777 || header.Mode&^0o777 != 0 {
			return refused
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := room.retry(func() error { return root.MkdirAll(name, mode) }); err != nil {
				return refused
			}
			info, err := root.Lstat(name)
			if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return refused
			}
			if err := root.Chmod(name, mode); err != nil {
				return refused
			}
			listing = append(listing, workspaceListedEntry{kind: "directory", path: name, mode: uint32(mode)})
		case tar.TypeSymlink:
			if !validWorkspaceLinkTarget(name, header.Linkname) {
				return refused
			}
			if err := room.retry(func() error { return root.MkdirAll(path.Dir(name), 0700) }); err != nil {
				return refused
			}
			if err := room.retry(func() error { return root.Symlink(header.Linkname, name) }); err != nil {
				return refused
			}
			listing = append(listing, workspaceListedEntry{kind: "symlink", path: name, mode: 0o777, target: header.Linkname})
		case tar.TypeReg:
			expected := header.PAXRecords[workspaceDigestRecord]
			if !validWorkspaceDigest(expected) || header.Size < 0 {
				return refused
			}
			var store *workspaceStore
			if named, present := header.PAXRecords[workspaceStoreRecord]; present {
				if !validWorkspaceStoreName(named) {
					return refused
				}
				store = stores(named)
			}
			if kept, present := header.PAXRecords[workspaceKeepRecord]; present {
				if kept != "1" || store == nil {
					return refused
				}
				if err := keepWorkspaceContent(store, expected, header.Size, reader); err != nil {
					return refused
				}
				continue
			}
			if err := room.retry(func() error { return root.MkdirAll(path.Dir(name), 0700) }); err != nil {
				return refused
			}
			var file *os.File
			if err := room.retry(func() (err error) {
				file, err = root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				return err
			}); err != nil {
				return refused
			}
			hash := sha256.New()
			count, copyErr := io.Copy(io.MultiWriter(workspaceRoomyFile{file: file, room: room}, hash), reader)
			if store != nil && header.Size > 0 {
				keep = append(keep, workspaceStoreKeep{store: store, name: expected[7:], path: name, size: header.Size})
			}
			chmodErr := file.Chmod(mode)
			closeErr := file.Close()
			if copyErr != nil || chmodErr != nil || closeErr != nil || count != header.Size || "sha256:"+hex.EncodeToString(hash.Sum(nil)) != expected {
				return refused
			}
			info, err := root.Lstat(name)
			if err != nil {
				return refused
			}
			stamp, err := workspaceStampOf(info)
			if err != nil {
				return refused
			}
			learned[name] = workspaceRememberedFile{stamp: stamp, digest: expected}
			listing = append(listing, workspaceListedEntry{kind: "file", path: name, mode: uint32(mode), digest: expected, size: count, stamp: stamp, known: true})
		case workspaceStoredTypeflag:
			named := header.PAXRecords[workspaceStoreRecord]
			if !validWorkspaceStoreName(named) || header.Size <= 0 || header.Size > workspaceStoredListBytes {
				return refused
			}
			store := stores(named)
			if store == nil {
				return refused
			}
			list, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
			if err != nil || int64(len(list)) != header.Size {
				return refused
			}
			laid, err := layOutWorkspaceStoredList(root, store, list, learned, room, disk)
			if err != nil {
				return workspaceStreamResult{err: err}
			}
			for _, entry := range laid {
				given[entry.path] = true
			}
			listing = append(listing, laid...)
		case workspaceImageTypeflag:
			if disk == nil || !disk.imageSet || header.Size <= 0 || header.Size > workspaceImageListBytes {
				return refused
			}
			list, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
			if err != nil || int64(len(list)) != header.Size {
				return refused
			}
			if err := disk.layOutImageList(root, list, learned, given); err != nil {
				return workspaceStreamResult{err: err}
			}
		default:
			return refused
		}
	}
}

func keepWorkspaceContent(store *workspaceStore, expected string, size int64, reader io.Reader) error {
	hash := sha256.New()
	part := store.begin(expected[7:], size, time.Now())
	var count int64
	var err error
	if part == nil {
		count, err = io.Copy(hash, reader)
	} else {
		count, err = io.Copy(io.MultiWriter(hash, part), reader)
	}
	matches := err == nil && count == size && "sha256:"+hex.EncodeToString(hash.Sum(nil)) == expected
	if part != nil {
		part.finish(matches, time.Now())
	}
	if !matches {
		return errWorkspaceRefused
	}
	return nil
}

func layOutWorkspaceStoredList(root *os.Root, store *workspaceStore, list []byte, learned map[string]workspaceRememberedFile, room *workspaceRoom, disk *workspaceDisk) ([]workspaceListedEntry, error) {
	refused := refusedBecause(errWorkspaceRefused, "a list of contents this VM holds was not well formed")
	if list[len(list)-1] != 0 {
		return nil, refused
	}
	laid := []workspaceListedEntry{}
	for _, line := range strings.Split(string(list[:len(list)-1]), "\x00") {
		fields := strings.SplitN(line, " ", 4)
		if len(fields) != 4 || !validWorkspaceStoreName(fields[1]) || !validWorkspacePath(fields[3]) {
			return nil, refused
		}
		mode, err := strconv.ParseUint(fields[0], 8, 32)
		if err != nil || mode > 0o777 {
			return nil, refused
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			return nil, refused
		}
		name := fields[3]
		if disk != nil {
			if workspaceDiskSkipped(strings.SplitN(name, "/", 2)[0]) || clearWorkspacePathFor(root, name, false) != nil {
				return nil, refused
			}
		}
		if err := room.retry(func() error { return root.MkdirAll(path.Dir(name), 0700) }); err != nil {
			return nil, refused
		}
		var file *os.File
		if err := room.retry(func() (err error) {
			file, err = root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			return err
		}); err != nil {
			return nil, refused
		}
		copyErr := store.layOut(fields[1], size, workspaceRoomyFile{file: file, room: room}, sha256.New())
		chmodErr := file.Chmod(os.FileMode(mode))
		closeErr := file.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if chmodErr != nil || closeErr != nil {
			return nil, refused
		}
		info, err := root.Lstat(name)
		if err != nil {
			return nil, refused
		}
		stamp, err := workspaceStampOf(info)
		if err != nil {
			return nil, refused
		}
		digest := "sha256:" + fields[1]
		learned[name] = workspaceRememberedFile{stamp: stamp, digest: digest}
		laid = append(laid, workspaceListedEntry{kind: "file", path: name, mode: uint32(mode), digest: digest, size: size, stamp: stamp, known: true})
	}
	return laid, nil
}

func (state *execWorkspaceState) archive(owned *os.Root, key string, request execWorkspaceRequest, chunk int) ([]byte, bool, string, error) {
	offset := request.Offset
	if state.archives == nil {
		state.archives = map[string]*workspaceArchive{}
	}
	archive := state.archives[key]
	if archive != nil && archive.last != nil && request.CommandID == archive.lastCommand && offset == archive.sent-int64(len(archive.last)) {
		return archive.last, archive.lastFinal, archive.since, nil
	}
	if offset == 0 {
		restarted := int64(0)
		if archive != nil {
			if request.Acknowledged != "" && archive.finished && archive.lastFinal && archive.lastCommand == request.Acknowledged {
				state.remember(key, archive.learned)
			}
			if !archive.finished {
				restarted = archive.sent
			}
			archive.abort("another capture of the folder started")
		}
		delete(state.forgotten, key)
		root, err := owned.OpenRoot(state.dataKey(key))
		if err != nil {
			return nil, false, "", refusedBecause(errWorkspaceRefused, "the folder could not be opened: %v", err)
		}
		remembered := state.rememberedFiles(key)
		base := state.changesBase(key, request.Since)
		reader, writer := io.Pipe()
		archive = &workspaceArchive{reader: reader, done: make(chan workspaceStreamResult, 1), restarted: restarted}
		if base != nil {
			archive.since = base.cursor
		}
		state.archives[key] = archive
		go func() {
			result := writeWorkspaceTar(root, writer, remembered, base, state.skipsOf(key))
			_ = root.Close()
			if result.err != nil {
				_ = writer.CloseWithError(result.err)
			} else {
				_ = writer.Close()
			}
			archive.done <- result
		}()
	}
	if archive == nil {
		if reason, forgotten := state.forgotten[key]; forgotten {
			return nil, false, "", refusedBecause(errWorkspaceRefused, "the capture at offset %d stopped because %s", offset, reason)
		}
		return nil, false, "", refusedBecause(errWorkspaceRefused, "no capture of the folder is in progress at offset %d", offset)
	}
	if archive.finished {
		if archive.stopped != "" {
			return nil, false, "", refusedBecause(errWorkspaceRefused, "the capture at offset %d stopped because %s", offset, archive.stopped)
		}
		return nil, false, "", refusedBecause(errWorkspaceRefused, "the capture already ended before offset %d", offset)
	}
	if offset != archive.sent {
		if archive.restarted > 0 {
			return nil, false, "", refusedBecause(errWorkspaceRefused, "offset %d does not continue the capture at %d: another capture of the folder restarted it after %d bytes", offset, archive.sent, archive.restarted)
		}
		return nil, false, "", refusedBecause(errWorkspaceRefused, "offset %d does not continue the capture at %d", offset, archive.sent)
	}
	buffer := make([]byte, chunk)
	count, err := io.ReadFull(archive.reader, buffer)
	final := false
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		result := <-archive.done
		archive.finished = true
		if result.err != nil {
			archive.stopped = workspaceFailure(result.err)
			return nil, false, "", refusedBecause(errWorkspaceRefused, "the capture failed: %s", archive.stopped)
		}
		archive.learned = result.learned
		state.listingsFor(key).latest = &workspaceListing{cursor: request.CommandID, entries: result.listing}
		final = true
	} else if err != nil {
		_ = archive.reader.CloseWithError(errWorkspaceRefused)
		result := <-archive.done
		archive.finished = true
		cause := result.err
		if cause == nil {
			cause = err
		}
		archive.stopped = workspaceFailure(cause)
		return nil, false, "", refusedBecause(errWorkspaceRefused, "the capture failed: %s", archive.stopped)
	}
	data := buffer[:count]
	archive.lastCommand, archive.last, archive.lastFinal = request.CommandID, data, final
	archive.sent = offset + int64(count)
	return data, final, archive.since, nil
}

func writeWorkspaceTar(root *os.Root, destination io.Writer, remembered map[string]workspaceRememberedFile, base *workspaceListing, skip func(string) bool) workspaceStreamResult {
	walked, err := walkWorkspaceEntries(root, skip)
	if err != nil {
		return workspaceStreamResult{err: refusedBecause(errWorkspaceRefused, "the folder could not be listed: %s", workspaceFailure(err))}
	}
	held := []workspaceListedEntry{}
	if base != nil {
		held = base.entries
	}
	walked, err = workspaceConfirmAbsences(root, walked, held, skip)
	if err != nil {
		return workspaceStreamResult{err: refusedBecause(errWorkspaceRefused, "the folder could not be listed again: %s", workspaceFailure(err))}
	}
	learned := map[string]workspaceRememberedFile{}
	listing := make([]workspaceListedEntry, 0, len(walked))
	removed := map[string]bool{}
	writer := tar.NewWriter(destination)
	next := 0
	for _, entry := range walked {
		for next < len(held) && held[next].path < entry.path {
			if err := writeWorkspaceRemoval(writer, held[next], removed); err != nil {
				return workspaceStreamResult{err: err}
			}
			next++
		}
		var previous *workspaceListedEntry
		if next < len(held) && held[next].path == entry.path {
			previous = &held[next]
			next++
		}
		if previous != nil && unchangedWorkspaceEntry(entry, *previous) {
			listing = append(listing, *previous)
			continue
		}
		listed, present, err := writeWorkspaceTarEntry(root, writer, entry, remembered, learned)
		if err != nil {
			return workspaceStreamResult{err: err}
		}
		if !present && previous != nil {
			time.Sleep(workspaceAbsenceSettle)
			listed, present, err = writeWorkspaceTarEntry(root, writer, entry, remembered, learned)
			if err != nil {
				return workspaceStreamResult{err: err}
			}
		}
		if present {
			listing = append(listing, listed)
			continue
		}
		if previous != nil {
			if err := writeWorkspaceRemoval(writer, *previous, removed); err != nil {
				return workspaceStreamResult{err: err}
			}
		}
	}
	for ; next < len(held); next++ {
		if err := writeWorkspaceRemoval(writer, held[next], removed); err != nil {
			return workspaceStreamResult{err: err}
		}
	}
	if err := writer.Close(); err != nil {
		return workspaceStreamResult{err: err}
	}
	return workspaceStreamResult{learned: learned, listing: listing}
}

func writeWorkspaceTarEntry(root *os.Root, writer *tar.Writer, entry workspaceListedEntry, remembered map[string]workspaceRememberedFile, learned map[string]workspaceRememberedFile) (workspaceListedEntry, bool, error) {
	header := &tar.Header{Name: entry.path, Format: tar.FormatPAX}
	switch entry.kind {
	case "directory":
		header.Typeflag = tar.TypeDir
		header.Name = entry.path + "/"
		header.Mode = int64(entry.mode)
		return entry, true, writer.WriteHeader(header)
	case "symlink":
		header.Typeflag = tar.TypeSymlink
		header.Linkname = entry.target
		header.Mode = 0o777
		return entry, true, writer.WriteHeader(header)
	default:
		header.Typeflag = tar.TypeReg
		header.Mode = int64(entry.mode)
		return writeWorkspaceTarFile(root, writer, header, entry, remembered, learned)
	}
}

func writeWorkspaceTarFile(root *os.Root, writer *tar.Writer, header *tar.Header, entry workspaceListedEntry, remembered map[string]workspaceRememberedFile, learned map[string]workspaceRememberedFile) (workspaceListedEntry, bool, error) {
	name := entry.path
	file, err := root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return entry, false, nil
	}
	if err != nil {
		return entry, false, refusedBecause(errWorkspaceRefused, "%s could not be opened after the folder was listed: %v", name, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return entry, false, refusedBecause(errWorkspaceRefused, "%s is no longer a regular file", name)
	}
	stamp, err := workspaceStampOf(info)
	if err != nil {
		return entry, false, refusedBecause(errWorkspaceRefused, "%s could not be read", name)
	}
	if stamp.links > 1 && (stamp.links != entry.stamp.links || stamp.inode != entry.stamp.inode || stamp.device != entry.stamp.device) {
		return entry, false, nil
	}
	listed := workspaceListedEntry{kind: "file", path: name, mode: entry.mode, size: stamp.size, stamp: stamp}
	if known, ok := remembered[name]; ok && known.stamp == stamp {
		header.Size = 0
		header.PAXRecords = map[string]string{workspaceDigestRecord: known.digest, workspaceSizeRecord: strconv.FormatInt(stamp.size, 10)}
		listed.digest = known.digest
		listed.known = true
		return listed, true, writer.WriteHeader(header)
	}
	hash := sha256.New()
	if stamp.size <= workspaceSnapshotBytes {
		content, err := io.ReadAll(io.LimitReader(file, workspaceSnapshotBytes))
		if err != nil {
			return listed, false, refusedBecause(errWorkspaceRefused, "%s could not be read: %v", name, err)
		}
		header.Size = int64(len(content))
		if err := writer.WriteHeader(header); err != nil {
			return listed, false, err
		}
		if _, err := writer.Write(content); err != nil {
			return listed, false, err
		}
		hash.Write(content)
	} else {
		header.Size = stamp.size
		if err := writer.WriteHeader(header); err != nil {
			return listed, false, err
		}
		count, err := io.Copy(writer, io.TeeReader(io.LimitReader(file, stamp.size), hash))
		if err != nil {
			return listed, false, refusedBecause(errWorkspaceRefused, "%s could not be copied: %v", name, err)
		}
		if count != stamp.size {
			return listed, false, refusedBecause(errWorkspaceRefused, "%s shrank from %d to %d bytes while it was copied", name, stamp.size, count)
		}
	}
	listed.digest = "sha256:" + hex.EncodeToString(hash.Sum(nil))
	listed.size = header.Size
	after, err := file.Stat()
	if err != nil {
		return listed, true, nil
	}
	if current, err := workspaceStampOf(after); err == nil && current == stamp && header.Size == stamp.size {
		learned[name] = workspaceRememberedFile{stamp: stamp, digest: listed.digest}
		listed.known = true
	}
	return listed, true, nil
}
