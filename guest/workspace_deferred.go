package visor

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
)

const maximumDeferredWorkspaces = 256
const deferredWorkspacePollIdentity = "visor:deferred-folders"
const maximumOpenFailureReasonBytes = 256
const openFailureFile = ".failed"

type execDeferredMount interface {
	state() string
	publish(string) error
	fail()
	close()
}

type execDeferredWorkspace struct {
	identity execWorkspaceIdentity
	mount    execDeferredMount
}

func (state *execWorkspaceState) dataKey(key string) string {
	if state.deferred[key] != nil {
		return ".lazy-" + key
	}
	if placed := state.placed[key]; placed != "" {
		return placed
	}
	return key
}

func (state *execWorkspaceState) closeDeferred() {
	state.mu.Lock()
	defer state.mu.Unlock()
	for key, workspace := range state.deferred {
		workspace.mount.close()
		state.forget(key, "its fence changed")
		delete(state.deferred, key)
	}
}

func (state *execWorkspaceState) pendingDeferred() ([]string, []string) {
	pending := []string{}
	failed := []string{}
	for _, workspace := range state.deferred {
		switch workspace.mount.state() {
		case "requested":
			pending = append(pending, workspace.identity.WorkspaceID)
		case "failed":
			failed = append(failed, workspace.identity.WorkspaceID)
		}
	}
	sort.Strings(pending)
	sort.Strings(failed)
	return pending, failed
}

func validOpenFailureReason(value string) bool {
	if len(value) == 0 || len(value) > maximumOpenFailureReasonBytes || value != strings.TrimSpace(value) {
		return false
	}
	for _, character := range value {
		if character < ' ' || character == 0x7f {
			return false
		}
	}
	return true
}

func (state *execWorkspaceState) failDeferred(owned *os.Root, key string, deferred *execDeferredWorkspace, reason string) error {
	if status := deferred.mount.state(); status != "ready" && status != "closed" {
		if err := owned.WriteFile(key+openFailureFile+".next", []byte(reason), 0644); err != nil {
			return errWorkspaceRefused
		}
		if err := owned.Rename(key+openFailureFile+".next", key+openFailureFile); err != nil {
			return errWorkspaceRefused
		}
	}
	deferred.mount.fail()
	return nil
}

func (state *execWorkspaceState) deferWorkspace(owned *os.Root, key string, request execWorkspaceRequest, previous execWorkspaceIdentity, previousError error, protected bool) (string, error) {
	identity := execWorkspaceIdentity{LeaseID: request.LeaseID, Epoch: request.Epoch, WorkspaceID: request.WorkspaceID, InputFingerprint: request.InputFingerprint}
	if existing := state.deferred[key]; existing != nil {
		if existing.identity != identity {
			return "", errWorkspaceRefused
		}
		return existing.mount.state(), nil
	}
	if previousError == nil && previous == identity && state.ready[key] {
		return "ready", nil
	}
	if previousError == nil && (protected || previous.LeaseID != request.LeaseID || previous.Epoch > request.Epoch || previous.WorkspaceID != request.WorkspaceID) {
		return "", errWorkspaceRefused
	}
	if previousError != nil && !errors.Is(previousError, fs.ErrNotExist) {
		return "", errWorkspaceRefused
	}
	if len(state.deferred) >= maximumDeferredWorkspaces {
		return "", errWorkspaceRefused
	}
	state.forget(key, "it was deferred again")
	if err := owned.RemoveAll(key); err != nil {
		return "", errWorkspaceRefused
	}
	if err := owned.Remove(key + ".json"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", errWorkspaceRefused
	}
	if err := owned.RemoveAll(".lazy-" + key); err != nil {
		return "", errWorkspaceRefused
	}
	if err := owned.Remove(key + openFailureFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", errWorkspaceRefused
	}
	if err := owned.Mkdir(key, 0700); err != nil {
		return "", errWorkspaceRefused
	}
	create := state.mountDeferred
	if create == nil {
		create = mountDeferredWorkspace
	}
	mount, err := create(path.Join(owned.Name(), key))
	if err != nil {
		return "", errWorkspaceRefused
	}
	if state.deferred == nil {
		state.deferred = map[string]*execDeferredWorkspace{}
	}
	state.deferred[key] = &execDeferredWorkspace{identity: identity, mount: mount}
	return mount.state(), nil
}
