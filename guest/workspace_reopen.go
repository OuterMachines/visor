package visor

import "os"

const folderReopenCapability = "folder-reopen"

const folderTakeOverCapability = "folder-take-over"

func (state *execWorkspaceState) reopensFolder(owned *os.Root, key string, dataKey string, request execWorkspaceRequest, identity execWorkspaceIdentity, readErr error, asked string, placed string) (bool, error) {
	if request.Action != "prepare" || !request.Reopen || readErr != nil || asked != "" || placed != "" || dataKey != key {
		return false, nil
	}
	if (identity.LeaseID != request.LeaseID && !request.TakeOver) || identity.WorkspaceID != request.WorkspaceID || identity.InputFingerprint != request.InputFingerprint || identity.Epoch > request.Epoch {
		return false, nil
	}
	if (identity.Epoch == request.Epoch && state.materializing[key]) || state.deferred[key] != nil {
		return false, nil
	}
	return realWorkspaceDirectory(owned, key)
}
