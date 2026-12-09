package visor

import (
	"os"
	"syscall"
)

type workspaceFileStamp struct {
	device   uint64
	inode    uint64
	size     int64
	modified int64
	changed  int64
	links    uint64
}

func workspaceStampOf(info os.FileInfo) (workspaceFileStamp, error) {
	status, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return workspaceFileStamp{}, errWorkspaceRefused
	}
	return workspaceFileStamp{
		device:   uint64(status.Dev),
		inode:    status.Ino,
		size:     status.Size,
		modified: status.Mtimespec.Nano(),
		links:    uint64(status.Nlink),
		changed:  status.Ctimespec.Nano(),
	}, nil
}
