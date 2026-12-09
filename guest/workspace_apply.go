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
	"sort"
	"strconv"
	"strings"
)

const workspaceBaseRecord = "VISOR.base"
const workspaceBaseAbsent = "absent"
const maximumWorkspaceClashes = 128

type workspaceApplied struct {
	kind   string
	path   string
	mode   uint32
	target string
	digest string
	size   int64
	staged string
}

type workspaceApplyResult struct {
	learned map[string]workspaceRememberedFile
	applied []workspaceApplied
	removed []string
	clashes []string
	err     error
}

type workspaceApplication struct {
	writer      *io.PipeWriter
	done        chan workspaceApplyResult
	received    int64
	lastCommand string
	lastOffset  int64
	lastLength  int64
	lastDigest  [32]byte
	finished    bool
	clashes     []string
	result      error
}

func (application *workspaceApplication) abort() error {
	if !application.finished {
		_ = application.writer.CloseWithError(errWorkspaceRefused)
		result := <-application.done
		application.finished = true
		application.result = errWorkspaceRefused
		if result.err != nil {
			application.result = result.err
		}
	}
	return application.result
}

func workspaceStagingKey(key string) string {
	return key + ".apply"
}

func (state *execWorkspaceState) apply(owned *os.Root, key string, request execWorkspaceRequest) (int64, []string, error) {
	data, _ := base64.StdEncoding.Strict().DecodeString(request.Data)
	digest := sha256.Sum256(data)
	if state.applications == nil {
		state.applications = map[string]*workspaceApplication{}
	}
	application := state.applications[key]
	if application != nil && request.CommandID == application.lastCommand && request.Offset == application.lastOffset && int64(len(data)) == application.lastLength && digest == application.lastDigest {
		if application.finished && application.result != nil {
			return 0, nil, application.result
		}
		return application.lastOffset + application.lastLength, application.clashes, nil
	}
	if application != nil && application.finished {
		delete(state.applications, key)
		application = nil
	}
	if application == nil {
		if request.Offset != 0 {
			return 0, nil, refusedBecause(errWorkspaceRefused, "a change to the folder must start at offset 0, not %d", request.Offset)
		}
		dataKey := state.dataKey(key)
		root, err := owned.OpenRoot(dataKey)
		if err != nil {
			return 0, nil, refusedBecause(errWorkspaceRefused, "the folder could not be opened: %v", err)
		}
		staging := workspaceStagingKey(key)
		if err := owned.RemoveAll(staging); err != nil {
			_ = root.Close()
			return 0, nil, errWorkspaceRefused
		}
		if err := owned.Mkdir(staging, 0700); err != nil {
			_ = root.Close()
			return 0, nil, errWorkspaceRefused
		}
		stage, err := owned.OpenRoot(staging)
		if err != nil {
			_ = root.Close()
			return 0, nil, errWorkspaceRefused
		}
		remembered := state.rememberedFiles(key)
		reader, writer := io.Pipe()
		application = &workspaceApplication{writer: writer, done: make(chan workspaceApplyResult, 1)}
		state.applications[key] = application
		go func() {
			result := applyWorkspaceTar(root, stage, reader, remembered, state.skipsOf(key))
			_ = stage.Close()
			_ = root.Close()
			_ = owned.RemoveAll(staging)
			if result.err != nil {
				_ = reader.CloseWithError(result.err)
			} else {
				_, _ = io.Copy(io.Discard, reader)
				_ = reader.Close()
			}
			application.done <- result
		}()
	}
	if application.finished || request.Offset != application.received {
		return 0, nil, refusedBecause(errWorkspaceRefused, "offset %d does not continue the change to the folder at %d", request.Offset, application.received)
	}
	if len(data) > 0 {
		if _, err := application.writer.Write(data); err != nil {
			if reason := application.abort(); reason != errWorkspaceRefused {
				return 0, nil, reason
			}
			return 0, nil, refusedBecause(errWorkspaceRefused, "the change to the folder stopped")
		}
	}
	application.lastCommand, application.lastOffset, application.lastLength, application.lastDigest = request.CommandID, request.Offset, int64(len(data)), digest
	application.received += int64(len(data))
	if !request.Final {
		return application.received, nil, nil
	}
	_ = application.writer.Close()
	result := <-application.done
	application.finished = true
	application.result = result.err
	if result.err != nil {
		return 0, nil, result.err
	}
	application.clashes = result.clashes
	if len(result.clashes) > 0 {
		return application.received, result.clashes, nil
	}
	state.remember(key, result.learned)
	appliedNames := map[string]bool{}
	for _, change := range result.applied {
		appliedNames[change.path] = true
	}
	state.markTracked(key, appliedNames, result.removed)
	state.settleApplied(key, request.CommandID, result)
	return application.received, nil, nil
}

func (state *execWorkspaceState) settleApplied(key string, cursor string, result workspaceApplyResult) {
	listings := state.listingsFor(key)
	base := listings.latest
	if base == nil {
		base = listings.input
	}
	held := map[string]workspaceListedEntry{}
	if base != nil {
		for _, entry := range base.entries {
			held[entry.path] = entry
		}
	}
	for _, removed := range result.removed {
		delete(held, removed)
		for name := range held {
			if strings.HasPrefix(name, removed+"/") {
				delete(held, name)
			}
		}
	}
	for _, applied := range result.applied {
		entry := workspaceListedEntry{kind: applied.kind, path: applied.path, mode: applied.mode, target: applied.target}
		if applied.kind == "file" {
			entry.digest = applied.digest
			entry.size = applied.size
			if learned, ok := result.learned[applied.path]; ok {
				entry.stamp = learned.stamp
				entry.known = true
			}
		}
		held[applied.path] = entry
	}
	entries := make([]workspaceListedEntry, 0, len(held))
	for _, entry := range held {
		entries = append(entries, entry)
	}
	sortWorkspaceListing(entries)
	settled := &workspaceListing{cursor: cursor, entries: entries}
	listings.input = settled
	listings.latest = settled
	listings.named = nil
}

func workspaceCurrentBase(root *os.Root, name string, remembered map[string]workspaceRememberedFile) (string, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return workspaceBaseAbsent, nil
	}
	if err != nil {
		return "", err
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		target, err := root.Readlink(name)
		if err != nil {
			return "", err
		}
		return "symlink:" + target, nil
	case info.IsDir():
		return "directory", nil
	case info.Mode().IsRegular():
		stamp, err := workspaceStampOf(info)
		if err != nil {
			return "", err
		}
		mode := strconv.FormatUint(uint64(info.Mode().Perm()), 8)
		if known, ok := remembered[name]; ok && known.stamp == stamp {
			return "file:" + known.digest + ":" + mode, nil
		}
		file, err := root.Open(name)
		if err != nil {
			return "", err
		}
		defer file.Close()
		hash := sha256.New()
		if _, err := io.Copy(hash, file); err != nil {
			return "", err
		}
		return "file:sha256:" + hex.EncodeToString(hash.Sum(nil)) + ":" + mode, nil
	default:
		return "special", nil
	}
}

func workspaceUnderOutsideLink(root *os.Root, name string) bool {
	parts := strings.Split(name, "/")
	for count := 1; count < len(parts); count++ {
		ancestor := strings.Join(parts[:count], "/")
		info, err := root.Lstat(ancestor)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if _, err := root.Stat(ancestor); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return true
			}
		}
	}
	return false
}

func workspaceBaseMatches(expected string, current string) bool {
	if expected == current {
		return true
	}
	return strings.HasPrefix(expected, "directory") && current == "directory"
}

func workspaceAlreadyHolds(header *tar.Header, current string) bool {
	switch header.Typeflag {
	case workspaceRemovedType:
		return current == workspaceBaseAbsent
	case tar.TypeDir:
		return current == "directory"
	case tar.TypeSymlink:
		return current == "symlink:"+header.Linkname
	case tar.TypeReg:
		digest := header.PAXRecords[workspaceDigestRecord]
		return validWorkspaceDigest(digest) && strings.HasPrefix(current, "file:"+digest+":")
	}
	return false
}

func applyWorkspaceTar(root *os.Root, stage *os.Root, source io.Reader, remembered map[string]workspaceRememberedFile, skip func(string) bool) workspaceApplyResult {
	refused := func(format string, arguments ...any) workspaceApplyResult {
		return workspaceApplyResult{err: refusedBecause(errWorkspaceRefused, format, arguments...)}
	}
	applied := []workspaceApplied{}
	removed := []string{}
	clashes := []string{}
	seen := map[string]bool{}
	reader := tar.NewReader(source)
	staged := 0
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return refused("the change to the folder is not a valid stream")
		}
		name := strings.TrimSuffix(header.Name, "/")
		if !validWorkspacePath(name) || seen[name] {
			return refused("the change to the folder names %q more than once or not as a folder path", name)
		}
		seen[name] = true
		if skip != nil && skip(strings.SplitN(name, "/", 2)[0]) {
			return refused("%s is in a folder this copy's disk keeps for itself", name)
		}
		expected, present := header.PAXRecords[workspaceBaseRecord]
		if !present {
			return refused("the change to %s does not say what the folder held there", name)
		}
		if workspaceUnderOutsideLink(root, name) {
			if len(clashes) < maximumWorkspaceClashes {
				clashes = append(clashes, name)
			}
			continue
		}
		current, err := workspaceCurrentBase(root, name, remembered)
		if err != nil {
			return refused("%s could not be read: %v", name, err)
		}
		if !workspaceBaseMatches(expected, current) && !workspaceAlreadyHolds(header, current) && len(clashes) < maximumWorkspaceClashes {
			clashes = append(clashes, name)
		}
		mode := uint32(os.FileMode(header.Mode).Perm())
		switch header.Typeflag {
		case workspaceRemovedType:
			removed = append(removed, name)
		case tar.TypeDir:
			applied = append(applied, workspaceApplied{kind: "directory", path: name, mode: mode})
		case tar.TypeSymlink:
			if !validWorkspaceLinkTarget(name, header.Linkname) {
				return refused("%s links outside the folder", name)
			}
			applied = append(applied, workspaceApplied{kind: "symlink", path: name, mode: 0o777, target: header.Linkname})
		case tar.TypeReg:
			digest := header.PAXRecords[workspaceDigestRecord]
			if !validWorkspaceDigest(digest) || header.Size < 0 {
				return refused("%s carries no valid digest", name)
			}
			staged++
			stagedName := strconv.Itoa(staged)
			file, err := stage.OpenFile(stagedName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return refused("%s could not be staged: %v", name, err)
			}
			hash := sha256.New()
			count, copyErr := io.Copy(io.MultiWriter(file, hash), reader)
			chmodErr := file.Chmod(os.FileMode(mode))
			closeErr := file.Close()
			if copyErr != nil || chmodErr != nil || closeErr != nil || count != header.Size || "sha256:"+hex.EncodeToString(hash.Sum(nil)) != digest {
				return refused("%s did not arrive whole", name)
			}
			applied = append(applied, workspaceApplied{kind: "file", path: name, mode: mode, digest: digest, size: count, staged: stagedName})
		default:
			return refused("%s is of a kind the folder cannot take", name)
		}
	}
	if len(clashes) > 0 {
		sort.Strings(clashes)
		return workspaceApplyResult{clashes: clashes}
	}
	for _, name := range removed {
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return workspaceApplyResult{clashes: []string{name}}
		}
	}
	sort.SliceStable(applied, func(i, j int) bool { return applied[i].path < applied[j].path })
	learned := map[string]workspaceRememberedFile{}
	for _, change := range applied {
		if err := root.MkdirAll(path.Dir(change.path), 0700); err != nil && path.Dir(change.path) != "." {
			return refused("the folder for %s could not be made: %v", change.path, err)
		}
		switch change.kind {
		case "directory":
			if info, err := root.Lstat(change.path); err == nil && !info.IsDir() {
				if err := root.Remove(change.path); err != nil {
					return refused("%s could not be replaced: %v", change.path, err)
				}
			}
			if err := root.MkdirAll(change.path, os.FileMode(change.mode)); err != nil {
				return refused("%s could not be made: %v", change.path, err)
			}
			if err := root.Chmod(change.path, os.FileMode(change.mode)); err != nil {
				return refused("%s could not be set: %v", change.path, err)
			}
		case "symlink":
			if err := root.RemoveAll(change.path); err != nil {
				return refused("%s could not be replaced: %v", change.path, err)
			}
			if err := root.Symlink(change.target, change.path); err != nil {
				return refused("%s could not be linked: %v", change.path, err)
			}
		default:
			if info, err := root.Lstat(change.path); err == nil && info.IsDir() {
				if err := root.RemoveAll(change.path); err != nil {
					return refused("%s could not be replaced: %v", change.path, err)
				}
			}
			if err := workspaceMoveStaged(stage, root, change.staged, change.path); err != nil {
				return refused("%s could not be written: %v", change.path, err)
			}
			info, err := root.Lstat(change.path)
			if err != nil {
				return refused("%s could not be read back: %v", change.path, err)
			}
			stamp, err := workspaceStampOf(info)
			if err != nil {
				return refused("%s could not be read back: %v", change.path, err)
			}
			learned[change.path] = workspaceRememberedFile{stamp: stamp, digest: change.digest}
		}
	}
	return workspaceApplyResult{learned: learned, applied: applied, removed: removed}
}

func workspaceMoveStaged(stage *os.Root, root *os.Root, staged string, name string) error {
	source, err := stage.Open(staged)
	if err != nil {
		return err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return err
	}
	temporary := name + ".visor-apply"
	_ = root.Remove(temporary)
	target, err := root.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(target, source)
	chmodErr := target.Chmod(info.Mode().Perm())
	closeErr := target.Close()
	if copyErr != nil || chmodErr != nil || closeErr != nil {
		_ = root.Remove(temporary)
		return errors.Join(copyErr, chmodErr, closeErr)
	}
	return root.Rename(temporary, name)
}
