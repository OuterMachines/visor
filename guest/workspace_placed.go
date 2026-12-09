package visor

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
)

const workspacePlacedSuffix = ".placed"
const workspaceAsideSuffix = ".before-checkout"
const maximumWorkspaceFolderNameBytes = 64
const maximumWorkspaceAsides = 64

func validWorkspaceFolderName(name string) bool {
	if len(name) == 0 || len(name) > maximumWorkspaceFolderNameBytes {
		return false
	}
	for index, character := range name {
		lower := character >= 'a' && character <= 'z'
		digit := character >= '0' && character <= '9'
		if index == 0 && !lower && !digit {
			return false
		}
		if !lower && !digit && character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func validWorkspaceKey(key string) bool {
	decoded, err := hex.DecodeString(key)
	return err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == key
}

func validWorkspacePlacement(placed string) bool {
	parent, name, found := strings.Cut(placed, "/")
	return found && validWorkspaceKey(parent) && validWorkspaceFolderName(name)
}

func (state *execWorkspaceState) placementOf(owned *os.Root, key string) (string, error) {
	if placed, known := state.placed[key]; known {
		return placed, nil
	}
	data, err := owned.ReadFile(key + workspacePlacedSuffix)
	if errors.Is(err, fs.ErrNotExist) {
		state.rememberPlacement(key, "")
		return "", nil
	}
	if err != nil || !validWorkspacePlacement(string(data)) {
		return "", refusedBecause(errWorkspaceRefused, "the record of where the folder was placed could not be read")
	}
	state.rememberPlacement(key, string(data))
	return string(data), nil
}

func (state *execWorkspaceState) rememberPlacement(key string, placed string) {
	if state.placed == nil {
		state.placed = map[string]string{}
	}
	state.placed[key] = placed
}

func realWorkspaceDirectory(owned *os.Root, name string) (bool, error) {
	info, err := owned.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errWorkspaceRefused
	}
	return info.IsDir() && info.Mode()&os.ModeSymlink == 0, nil
}

func placedFolderReal(owned *os.Root, placed string) error {
	parent, _, _ := strings.Cut(placed, "/")
	for _, name := range []string{parent, placed} {
		real, err := realWorkspaceDirectory(owned, name)
		if err != nil || !real {
			return refusedBecause(errWorkspaceRefused, "the folder is no longer a real folder in its parent folder")
		}
	}
	return nil
}

func (state *execWorkspaceState) occupantsOf(owned *os.Root, placed string) ([]string, error) {
	listing, err := owned.Open(".")
	if err != nil {
		return nil, errWorkspaceRefused
	}
	defer listing.Close()
	names, err := listing.Readdirnames(-1)
	if err != nil {
		return nil, errWorkspaceRefused
	}
	occupants := []string{}
	for _, name := range names {
		key, found := strings.CutSuffix(name, workspacePlacedSuffix)
		if !found || !validWorkspaceKey(key) {
			continue
		}
		recorded, err := state.placementOf(owned, key)
		if err == nil && recorded == placed {
			occupants = append(occupants, key)
		}
	}
	return occupants, nil
}

func setAsideInTaskFolder(owned *os.Root, placed string) error {
	for attempt := 1; attempt <= maximumWorkspaceAsides; attempt++ {
		aside := placed + workspaceAsideSuffix
		if attempt > 1 {
			aside += "-" + strconv.Itoa(attempt)
		}
		if _, err := owned.Lstat(aside); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return errWorkspaceRefused
		}
		if err := owned.Rename(placed, aside); err != nil {
			return errWorkspaceRefused
		}
		return nil
	}
	return refusedBecause(errWorkspaceRefused, "too many earlier folders were set aside under the folder's name")
}

func (state *execWorkspaceState) placeFolder(owned *os.Root, key string, request execWorkspaceRequest, placed string) error {
	parentKey, _, _ := strings.Cut(placed, "/")
	if parentKey == key {
		return refusedBecause(errWorkspaceRefused, "a folder cannot be placed inside itself")
	}
	metadata, err := owned.ReadFile(parentKey + ".json")
	if err != nil {
		return refusedBecause(errWorkspaceRefused, "the parent folder to place the folder in was never prepared")
	}
	parent, err := decodeWorkspaceIdentity(metadata)
	if err != nil || parent.LeaseID != request.LeaseID || parent.Epoch != request.Epoch || parent.WorkspaceID != request.Within {
		return refusedBecause(errWorkspaceRefused, "the parent folder to place the folder in was prepared for another lease, workspace or fence epoch")
	}
	if state.materializing[parentKey] || state.deferred[parentKey] != nil {
		return refusedBecause(errWorkspaceRefused, "the parent folder to place the folder in is not ready")
	}
	if within, err := state.placementOf(owned, parentKey); err != nil || within != "" {
		return refusedBecause(errWorkspaceRefused, "a folder is placed only in a parent folder of its own")
	}
	if real, err := realWorkspaceDirectory(owned, parentKey); err != nil || !real {
		return refusedBecause(errWorkspaceRefused, "the parent folder to place the folder in is not a real folder")
	}
	occupants, err := state.occupantsOf(owned, placed)
	if err != nil {
		return err
	}
	for _, occupant := range occupants {
		if occupant != key {
			state.forget(occupant, "another copy took its folder")
		}
		if err := state.releaseDisk(owned, occupant); err != nil {
			return err
		}
		if err := owned.Remove(occupant + workspacePlacedSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errWorkspaceRefused
		}
		state.rememberPlacement(occupant, "")
		if occupant != key {
			if err := owned.Remove(occupant + ".json"); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return errWorkspaceRefused
			}
		}
	}
	if len(occupants) > 0 {
		if err := owned.RemoveAll(placed); err != nil {
			return errWorkspaceRefused
		}
	} else if _, err := owned.Lstat(placed); err == nil {
		if err := setAsideInTaskFolder(owned, placed); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return errWorkspaceRefused
	}
	if err := owned.Mkdir(placed, 0700); err != nil {
		return errWorkspaceRefused
	}
	if err := owned.WriteFile(key+workspacePlacedSuffix+".pending", []byte(placed), 0600); err != nil {
		return errWorkspaceRefused
	}
	if err := owned.Rename(key+workspacePlacedSuffix+".pending", key+workspacePlacedSuffix); err != nil {
		return errWorkspaceRefused
	}
	state.rememberPlacement(key, placed)
	return nil
}

func (state *execWorkspaceState) unplace(owned *os.Root, key string, placed string) error {
	if placed == "" {
		return nil
	}
	parentKey, _, _ := strings.Cut(placed, "/")
	if err := state.releaseDisk(owned, key); err != nil {
		return err
	}
	real, err := realWorkspaceDirectory(owned, parentKey)
	if err != nil {
		return err
	}
	if real {
		if err := owned.RemoveAll(placed); err != nil {
			return errWorkspaceRefused
		}
	}
	if err := owned.Remove(key + workspacePlacedSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errWorkspaceRefused
	}
	state.rememberPlacement(key, "")
	return nil
}

func (state *execWorkspaceState) placedRoot(key string, placed string) string {
	if placed == "" {
		return state.rootFor(key)
	}
	if state.publicRoot == "" {
		return path.Join(agentNames.WorkspaceRoot, placed)
	}
	return path.Join(state.publicRoot, placed)
}
