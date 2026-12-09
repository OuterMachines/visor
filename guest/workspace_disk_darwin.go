package visor

import "errors"

var errWorkspaceDiskUnsupported = errors.New("folder disks are made only in Linux VMs")

func workspaceDiskDevice(serial string) (string, error) {
	return "", errWorkspaceDiskUnsupported
}

func flushWorkspaceDiskBuffers(device string) error {
	return errWorkspaceDiskUnsupported
}

func formatWorkspaceDisk(device string) error {
	return errWorkspaceDiskUnsupported
}

func mountWorkspaceDisk(device string, target string) error {
	return errWorkspaceDiskUnsupported
}

func unmountWorkspaceDisk(target string) error {
	return nil
}

func unmountWorkspaceDiskWhole(target string) error {
	return nil
}

func freezeWorkspaceDisk(target string) error {
	return errWorkspaceDiskUnsupported
}

func thawWorkspaceDisk(target string) error {
	return nil
}

func workspaceDiskUnused(device string) error {
	return nil
}

func workspaceDiskMounts(device string) ([]string, error) {
	return nil, nil
}
