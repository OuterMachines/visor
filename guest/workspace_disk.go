package visor

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
)

const workspaceDiskFolder = ".visor-disk"
const workspaceDiskLostFound = "lost+found"
const workspaceDiskManifest = workspaceDiskFolder + "/manifest.v1"
const workspaceDiskIgnore = workspaceDiskFolder + "/.gitignore"
const workspaceDiskCache = workspaceDiskFolder + "/cache/bun"
const workspaceDiskRecordSuffix = ".disk"
const workspaceImageTypeflag = 'I'
const workspaceImageListBytes = 4 << 20
const maximumWorkspaceSurveyed = 4096

type workspaceDiskRow struct {
	Kind     string `json:"k"`
	Path     string `json:"p"`
	Mode     uint32 `json:"m"`
	Target   string `json:"t,omitempty"`
	Size     int64  `json:"s,omitempty"`
	Inode    uint64 `json:"i,omitempty"`
	Modified int64  `json:"mt,omitempty"`
	Changed  int64  `json:"ct,omitempty"`
	Links    uint64 `json:"n,omitempty"`
	Digest   string `json:"d,omitempty"`
	Tracked  bool   `json:"tr,omitempty"`
}

type workspaceDisk struct {
	device   string
	mount    string
	image    map[string]workspaceDiskRow
	tracked  map[string]bool
	frozen   bool
	imageSet bool
}

func workspaceDiskSkipped(name string) bool {
	return name == workspaceDiskFolder || name == workspaceDiskLostFound
}

func (state *execWorkspaceState) diskOf(key string) *workspaceDisk {
	if state.disks == nil {
		return nil
	}
	return state.disks[key]
}

func (state *execWorkspaceState) skipsOf(key string) func(string) bool {
	if state.diskOf(key) == nil {
		return nil
	}
	return workspaceDiskSkipped
}

func readWorkspaceDiskManifest(root *os.Root) (map[string]workspaceDiskRow, error) {
	file, err := root.Open(workspaceDiskManifest)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]workspaceDiskRow{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	rows := map[string]workspaceDiskRow{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		var row workspaceDiskRow
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil || !validWorkspacePath(row.Path) {
			return nil, refusedBecause(errWorkspaceRefused, "the disk's listing could not be read")
		}
		rows[row.Path] = row
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}

func writeWorkspaceDiskManifest(root *os.Root, entries []workspaceListedEntry, remembered map[string]workspaceRememberedFile, tracked map[string]bool) (int, error) {
	pending := workspaceDiskManifest + ".pending"
	file, err := root.OpenFile(pending, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return 0, err
	}
	writer := bufio.NewWriterSize(file, 1<<20)
	encoder := json.NewEncoder(writer)
	for _, entry := range entries {
		row := workspaceDiskRow{Kind: entry.kind, Path: entry.path, Mode: entry.mode, Target: entry.target, Tracked: tracked[entry.path]}
		if entry.kind == "file" {
			row.Size = entry.stamp.size
			row.Inode = entry.stamp.inode
			row.Modified = entry.stamp.modified
			row.Changed = entry.stamp.changed
			row.Links = entry.stamp.links
			if known, ok := remembered[entry.path]; ok && known.stamp == entry.stamp {
				row.Digest = known.digest
			}
		}
		if err := encoder.Encode(row); err != nil {
			_ = file.Close()
			return 0, err
		}
	}
	if err := writer.Flush(); err != nil {
		_ = file.Close()
		return 0, err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return 0, err
	}
	if err := file.Close(); err != nil {
		return 0, err
	}
	return len(entries), root.Rename(pending, workspaceDiskManifest)
}

func prepareWorkspaceDiskFolders(root *os.Root) error {
	if err := root.MkdirAll(workspaceDiskCache, 0755); err != nil {
		return err
	}
	if err := root.WriteFile(workspaceDiskIgnore, []byte("*\n"), 0644); err != nil {
		return err
	}
	return nil
}

func (state *execWorkspaceState) recordDisk(owned *os.Root, key string, disk *workspaceDisk) error {
	if state.disks == nil {
		state.disks = map[string]*workspaceDisk{}
	}
	state.disks[key] = disk
	return owned.WriteFile(key+workspaceDiskRecordSuffix, []byte(disk.mount+"\n"+disk.device+"\n"), 0600)
}

func (state *execWorkspaceState) releaseDisk(owned *os.Root, key string) error {
	mount := ""
	if disk := state.diskOf(key); disk != nil {
		mount = disk.mount
		if disk.frozen {
			_ = thawWorkspaceDisk(disk.mount)
		}
	} else if data, err := owned.ReadFile(key + workspaceDiskRecordSuffix); err == nil {
		mount, _, _ = strings.Cut(string(data), "\n")
	}
	if mount != "" {
		if err := unmountWorkspaceDisk(mount); err != nil {
			return refusedBecause(errWorkspaceRefused, "the folder's disk could not be let go: %v", err)
		}
	}
	if state.disks != nil {
		delete(state.disks, key)
	}
	if err := owned.Remove(key + workspaceDiskRecordSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errWorkspaceRefused
	}
	return nil
}

func (state *execWorkspaceState) mountDisk(owned *os.Root, base string, key string, dataKey string, request execWorkspaceRequest) error {
	device, err := workspaceDiskDevice(request.Disk)
	if err != nil {
		return refusedBecause(errWorkspaceRefused, "the folder's disk was not found in this VM: %v", err)
	}
	if err := workspaceDiskUnused(device); err != nil {
		return refusedBecause(errWorkspaceRefused, "the folder's disk is still in use in this VM: %v", err)
	}
	if err := flushWorkspaceDiskBuffers(device); err != nil {
		return refusedBecause(errWorkspaceRefused, "the folder's disk could not be read afresh: %v", err)
	}
	if request.DiskFresh {
		if err := formatWorkspaceDisk(device); err != nil {
			return refusedBecause(errWorkspaceRefused, "the folder's new disk could not be made: %v", err)
		}
	}
	mount := path.Join(base, dataKey)
	if err := mountWorkspaceDisk(device, mount); err != nil {
		return refusedBecause(errWorkspaceRefused, "the folder's disk could not be mounted: %v", err)
	}
	root, err := owned.OpenRoot(dataKey)
	if err != nil {
		_ = unmountWorkspaceDisk(mount)
		return errWorkspaceRefused
	}
	defer root.Close()
	if request.DiskFresh {
		_ = root.Remove(workspaceDiskLostFound)
	}
	image := map[string]workspaceDiskRow{}
	if !request.DiskFresh {
		image, err = readWorkspaceDiskManifest(root)
		if err != nil {
			_ = unmountWorkspaceDisk(mount)
			return err
		}
	}
	if err := prepareWorkspaceDiskFolders(root); err != nil {
		_ = unmountWorkspaceDisk(mount)
		return refusedBecause(errWorkspaceRefused, "the folder's disk could not be set up: %v", err)
	}
	disk := &workspaceDisk{device: device, mount: mount, image: image, tracked: map[string]bool{}, imageSet: !request.DiskFresh}
	if err := state.recordDisk(owned, key, disk); err != nil {
		_ = unmountWorkspaceDisk(mount)
		return errWorkspaceRefused
	}
	return nil
}

func (state *execWorkspaceState) letDiskGo(owned *os.Root, base string, serial string) error {
	device, err := workspaceDiskDevice(serial)
	if err != nil {
		return nil
	}
	mounts, err := workspaceDiskMounts(device)
	if err != nil {
		return refusedBecause(errWorkspaceRefused, "the mounts of the folder's disk could not be read: %v", err)
	}
	sort.Slice(mounts, func(i, j int) bool { return len(mounts[i]) > len(mounts[j]) })
	for _, mount := range mounts {
		if !strings.HasPrefix(mount, strings.TrimSuffix(base, "/")+"/") {
			return refusedBecause(errWorkspaceRefused, "the folder's disk is mounted at %s, outside this VM's folders", mount)
		}
		_ = thawWorkspaceDisk(mount)
		if err := unmountWorkspaceDiskWhole(mount); err != nil {
			return refusedBecause(errWorkspaceRefused, "the folder's disk could not be let go from %s: %v", mount, err)
		}
	}
	for key, disk := range state.disks {
		if disk.device == device {
			delete(state.disks, key)
		}
	}
	records, err := fs.Glob(owned.FS(), "*"+workspaceDiskRecordSuffix)
	if err == nil {
		for _, record := range records {
			data, err := owned.ReadFile(record)
			if err != nil {
				continue
			}
			_, recorded, _ := strings.Cut(string(data), "\n")
			if strings.TrimSpace(recorded) == device {
				_ = owned.Remove(record)
			}
		}
	}
	if err := workspaceDiskUnused(device); err != nil {
		return refusedBecause(errWorkspaceRefused, "the folder's disk is still in use in this VM: %v", err)
	}
	return nil
}

func workspaceUnderDirectories(root *os.Root, name string) (bool, error) {
	parts := strings.Split(name, "/")
	for depth := 1; depth < len(parts); depth++ {
		info, err := root.Lstat(strings.Join(parts[:depth], "/"))
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !info.IsDir() {
			return false, nil
		}
	}
	return true, nil
}

func (disk *workspaceDisk) holds(line string) bool {
	fields := strings.SplitN(line, " ", 3)
	if len(fields) != 3 {
		return false
	}
	mode, err := strconv.ParseUint(fields[1], 8, 32)
	if err != nil {
		return false
	}
	row, ok := disk.image[fields[2]]
	return ok && row.Kind == "file" && row.Tracked && row.Digest == "sha256:"+fields[0] && row.Mode == uint32(mode)
}

func (disk *workspaceDisk) layOutImageList(root *os.Root, list []byte, learned map[string]workspaceRememberedFile, named map[string]bool) error {
	refused := refusedBecause(errWorkspaceRefused, "a list of files the disk holds was not well formed")
	if len(list) == 0 || list[len(list)-1] != 0 {
		return refused
	}
	for _, line := range strings.Split(string(list[:len(list)-1]), "\x00") {
		fields := strings.SplitN(line, " ", 4)
		if len(fields) != 4 || !validWorkspaceStoreName(fields[1]) || !validWorkspacePath(fields[3]) {
			return refused
		}
		mode, err := strconv.ParseUint(fields[0], 8, 32)
		if err != nil || mode > 0o777 {
			return refused
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			return refused
		}
		name := fields[3]
		digest := "sha256:" + fields[1]
		row, ok := disk.image[name]
		if !ok || row.Kind != "file" || row.Digest != digest || row.Mode != uint32(mode) || row.Size != size {
			return refusedBecause(errWorkspaceRefused, "the disk no longer holds %s as it was listed", name)
		}
		under, err := workspaceUnderDirectories(root, name)
		if err != nil || !under {
			return refusedBecause(errWorkspaceRefused, "the disk no longer holds %s", name)
		}
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return refusedBecause(errWorkspaceRefused, "the disk no longer holds %s", name)
		}
		stamp, err := workspaceStampOf(info)
		if err != nil || stamp.inode != row.Inode || stamp.size != row.Size || stamp.modified != row.Modified || stamp.changed != row.Changed {
			return refusedBecause(errWorkspaceRefused, "%s changed on the disk since it was saved", name)
		}
		learned[name] = workspaceRememberedFile{stamp: stamp, digest: digest}
		named[name] = true
	}
	return nil
}

func (disk *workspaceDisk) removeUnnamed(root *os.Root, named map[string]bool) error {
	gone := []string{}
	for name, row := range disk.image {
		if row.Tracked && !named[name] {
			gone = append(gone, name)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return len(gone[i]) > len(gone[j]) })
	for _, name := range gone {
		under, err := workspaceUnderDirectories(root, name)
		if err != nil {
			return err
		}
		if !under {
			continue
		}
		info, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.IsDir() {
			_ = root.Remove(name)
			continue
		}
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (disk *workspaceDisk) known(walked []workspaceListedEntry, learned map[string]workspaceRememberedFile) []workspaceListedEntry {
	listing := make([]workspaceListedEntry, 0, len(walked))
	for _, entry := range walked {
		if entry.kind == "file" {
			if known, ok := learned[entry.path]; ok && known.stamp == entry.stamp {
				entry.digest = known.digest
				entry.known = true
			} else if row, ok := disk.image[entry.path]; ok && row.Kind == "file" && row.Inode == entry.stamp.inode && row.Size == entry.stamp.size && row.Modified == entry.stamp.modified && row.Changed == entry.stamp.changed {
				entry.digest = row.Digest
				entry.known = true
			}
		}
		listing = append(listing, entry)
	}
	return listing
}

func (state *execWorkspaceState) markTracked(key string, named map[string]bool, removed []string) {
	disk := state.diskOf(key)
	if disk == nil {
		return
	}
	for _, gone := range removed {
		delete(disk.tracked, gone)
		for name := range disk.tracked {
			if strings.HasPrefix(name, gone+"/") {
				delete(disk.tracked, name)
			}
		}
	}
	for name := range named {
		disk.tracked[name] = true
	}
}

func (state *execWorkspaceState) survey(owned *os.Root, key string) ([]byte, error) {
	disk := state.diskOf(key)
	if disk == nil {
		return nil, refusedBecause(errWorkspaceRefused, "the folder is not on a disk of its own")
	}
	root, err := owned.OpenRoot(state.dataKey(key))
	if err != nil {
		return nil, errWorkspaceRefused
	}
	defer root.Close()
	walked, err := walkWorkspaceEntries(root, workspaceDiskSkipped)
	if err != nil {
		return nil, err
	}
	lines := []string{}
	for _, entry := range walked {
		if disk.tracked[entry.path] {
			continue
		}
		parent := path.Dir(entry.path)
		if parent != "." && !disk.tracked[parent] {
			continue
		}
		if len(lines) == maximumWorkspaceSurveyed {
			return nil, refusedBecause(errWorkspaceRefused, "the folder holds more than %d paths it does not track, so what it may keep on its disk could not all be checked", maximumWorkspaceSurveyed)
		}
		kind := "f"
		if entry.kind == "directory" {
			kind = "d"
		}
		lines = append(lines, kind+" "+entry.path)
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func (state *execWorkspaceState) seal(owned *os.Root, key string, drop []string) error {
	disk := state.diskOf(key)
	if disk == nil {
		return refusedBecause(errWorkspaceRefused, "the folder is not on a disk of its own")
	}
	if disk.frozen {
		return refusedBecause(errWorkspaceRefused, "the folder's disk is held still already")
	}
	root, err := owned.OpenRoot(state.dataKey(key))
	if err != nil {
		return errWorkspaceRefused
	}
	defer root.Close()
	for _, name := range drop {
		if !validWorkspacePath(name) || disk.tracked[name] || workspaceDiskSkipped(strings.SplitN(name, "/", 2)[0]) {
			return refusedBecause(errWorkspaceRefused, "%s is not a file the folder may leave out of its disk", name)
		}
		if err := root.RemoveAll(name); err != nil {
			return refusedBecause(errWorkspaceRefused, "%s could not be left out: %v", name, err)
		}
	}
	walked, err := walkWorkspaceEntries(root, workspaceDiskSkipped)
	if err != nil {
		return err
	}
	if _, err := writeWorkspaceDiskManifest(root, walked, state.rememberedFiles(key), disk.tracked); err != nil {
		return refusedBecause(errWorkspaceRefused, "the disk's listing could not be written: %v", err)
	}
	if err := freezeWorkspaceDisk(disk.mount); err != nil {
		return refusedBecause(errWorkspaceRefused, "the folder's disk could not be held still: %v", err)
	}
	disk.frozen = true
	return nil
}

func (state *execWorkspaceState) thaw(key string) error {
	disk := state.diskOf(key)
	if disk == nil || !disk.frozen {
		return nil
	}
	if err := thawWorkspaceDisk(disk.mount); err != nil {
		return refusedBecause(errWorkspaceRefused, "the folder's disk could not be let move again: %v", err)
	}
	disk.frozen = false
	return nil
}
