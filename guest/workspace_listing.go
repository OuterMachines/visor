package visor

import (
	"archive/tar"
	"errors"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

const workspaceAbsenceSettle = 100 * time.Millisecond

const workspaceRemovedType = 'R'

type workspaceListedEntry struct {
	kind   string
	path   string
	mode   uint32
	target string
	digest string
	size   int64
	stamp  workspaceFileStamp
	known  bool
}

type workspaceListing struct {
	cursor  string
	entries []workspaceListedEntry
}

type workspaceListings struct {
	input  *workspaceListing
	named  *workspaceListing
	latest *workspaceListing
}

func (listings *workspaceListings) find(cursor string) *workspaceListing {
	for _, listing := range []*workspaceListing{listings.input, listings.named, listings.latest} {
		if listing != nil && listing.cursor == cursor {
			return listing
		}
	}
	return nil
}

func (state *execWorkspaceState) listingsFor(key string) *workspaceListings {
	if state.listings == nil {
		state.listings = map[string]*workspaceListings{}
	}
	listings := state.listings[key]
	if listings == nil {
		listings = &workspaceListings{}
		state.listings[key] = listings
	}
	return listings
}

func (state *execWorkspaceState) changesBase(key string, cursor string) *workspaceListing {
	if cursor == "" {
		return nil
	}
	listings := state.listings[key]
	if listings == nil {
		return nil
	}
	base := listings.find(cursor)
	if base != nil {
		listings.named = base
	}
	return base
}

func sortWorkspaceListing(entries []workspaceListedEntry) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].path < entries[j].path })
}

type workspaceFolderStamp struct {
	name  string
	stamp workspaceFileStamp
}

func walkWorkspaceEntries(root *os.Root, skip func(string) bool) ([]workspaceListedEntry, error) {
	entries := []workspaceListedEntry{}
	folders := []workspaceFolderStamp{}
	if info, err := root.Lstat("."); err == nil {
		if stamp, err := workspaceStampOf(info); err == nil {
			folders = append(folders, workspaceFolderStamp{".", stamp})
		}
	}
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if name != "." && errors.Is(walkErr, fs.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if name == "." {
			return nil
		}
		if skip != nil && !strings.Contains(name, "/") && skip(name) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !validWorkspacePath(name) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return refusedBecause(errWorkspaceRefused, "%s changed while the folder was listed: %v", name, err)
		}
		item := workspaceListedEntry{path: name, mode: uint32(info.Mode().Perm())}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := root.Readlink(name)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return refusedBecause(errWorkspaceRefused, "%s could not be read", name)
			}
			if !validWorkspaceLinkTarget(name, target) {
				return nil
			}
			item.kind = "symlink"
			item.mode = 0o777
			item.target = target
		case info.IsDir():
			item.kind = "directory"
			if stamp, err := workspaceStampOf(info); err == nil {
				folders = append(folders, workspaceFolderStamp{name, stamp})
			}
		case info.Mode().IsRegular():
			stamp, err := workspaceStampOf(info)
			if err != nil {
				return refusedBecause(errWorkspaceRefused, "%s could not be read", name)
			}
			item.kind = "file"
			item.size = info.Size()
			item.stamp = stamp
		default:
			return nil
		}
		entries = append(entries, item)
		return nil
	})
	if err != nil {
		return nil, err
	}
	entries = withoutOutsideNames(entries, foldersUnchanged(root, folders))
	sortWorkspaceListing(entries)
	return entries, nil
}

func foldersUnchanged(root *os.Root, folders []workspaceFolderStamp) bool {
	for _, folder := range folders {
		info, err := root.Lstat(folder.name)
		if err != nil || !info.IsDir() {
			return false
		}
		stamp, err := workspaceStampOf(info)
		if err != nil || stamp.device != folder.stamp.device || stamp.inode != folder.stamp.inode || stamp.changed != folder.stamp.changed {
			return false
		}
	}
	return true
}

type workspaceInode struct {
	device uint64
	inode  uint64
}

func withoutOutsideNames(entries []workspaceListedEntry, steady bool) []workspaceListedEntry {
	names := map[workspaceInode]uint64{}
	for _, entry := range entries {
		if entry.kind == "file" && entry.stamp.links > 1 {
			names[workspaceInode{entry.stamp.device, entry.stamp.inode}]++
		}
	}
	kept := entries[:0]
	for _, entry := range entries {
		if entry.kind == "file" && entry.stamp.links > 1 && (!steady || entry.stamp.links > names[workspaceInode{entry.stamp.device, entry.stamp.inode}]) {
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

func unchangedWorkspaceEntry(walked workspaceListedEntry, held workspaceListedEntry) bool {
	if walked.kind != held.kind {
		return false
	}
	switch walked.kind {
	case "directory":
		return walked.mode == held.mode
	case "symlink":
		return walked.target == held.target
	default:
		return walked.mode == held.mode && held.known && walked.stamp == held.stamp
	}
}

func workspaceRemovedUnder(removed map[string]bool, name string) bool {
	for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
		if removed[parent] {
			return true
		}
	}
	return false
}

func writeWorkspaceRemoval(writer *tar.Writer, held workspaceListedEntry, removed map[string]bool) error {
	if workspaceRemovedUnder(removed, held.path) {
		return nil
	}
	if held.kind == "directory" {
		removed[held.path] = true
	}
	return writer.WriteHeader(&tar.Header{Name: held.path, Typeflag: workspaceRemovedType, Format: tar.FormatPAX})
}

func workspaceConfirmAbsences(root *os.Root, walked []workspaceListedEntry, held []workspaceListedEntry, skip func(string) bool) ([]workspaceListedEntry, error) {
	present := make(map[string]bool, len(walked))
	for _, entry := range walked {
		present[entry.path] = true
	}
	missing := map[string]bool{}
	for _, entry := range held {
		if !present[entry.path] {
			missing[entry.path] = true
		}
	}
	if len(missing) == 0 {
		return walked, nil
	}
	time.Sleep(workspaceAbsenceSettle)
	again, err := walkWorkspaceEntries(root, skip)
	if err != nil {
		return nil, err
	}
	confirmed := walked
	for _, entry := range again {
		if missing[entry.path] {
			confirmed = append(confirmed, entry)
		}
	}
	if len(confirmed) == len(walked) {
		return walked, nil
	}
	sortWorkspaceListing(confirmed)
	return confirmed, nil
}
