package visor

import "syscall"

func workspaceAvailableBytes(path string) (int64, error) {
	_, available, err := workspaceDiskBytes(path)
	return available, err
}

func workspaceDiskBytes(path string) (int64, int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, 0, err
	}
	return int64(stat.Blocks) * int64(stat.Bsize), int64(stat.Bavail) * int64(stat.Bsize), nil
}
