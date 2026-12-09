package visor

import (
	"os"
	"path/filepath"
)

func privateStateDirectory(statePath string) error {
	directory := filepath.Dir(statePath)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return errPrivateState
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return errPrivateState
	}
	return nil
}

type heldFenceStore struct{}

func (heldFenceStore) load() (*fenceMetadata, error) {
	return nil, nil
}

func (heldFenceStore) save(fenceMetadata) error {
	return nil
}

func streamWorkspaceRoot(statePath string, asRoot bool) string {
	if asRoot {
		return agentNames.WorkspaceRoot
	}
	return filepath.Join(filepath.Dir(statePath), "workspace")
}
