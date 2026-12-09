package visor

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	ext4ResizeFilesystem = 0x40086610
	ext4SuperMagic       = 0xEF53
	blockDeviceSector    = 512
)

func rootDeviceBytes(device uint64) (uint64, error) {
	major := ((device >> 8) & 0xfff) | ((device >> 32) & 0xfffff000)
	minor := (device & 0xff) | ((device >> 12) & 0xffffff00)
	sizePath := fmt.Sprintf("/sys/dev/block/%d:%d/size", major, minor)
	contents, err := os.ReadFile(sizePath)
	if err != nil {
		return 0, err
	}
	sectors, err := strconv.ParseUint(strings.TrimSpace(string(contents)), 10, 64)
	if err != nil {
		return 0, err
	}
	return sectors * blockDeviceSector, nil
}

func growRootFilesystem() error {
	var filesystem syscall.Statfs_t
	if err := syscall.Statfs("/", &filesystem); err != nil {
		return err
	}
	if filesystem.Type != ext4SuperMagic || filesystem.Bsize <= 0 {
		return nil
	}
	var root syscall.Stat_t
	if err := syscall.Stat("/", &root); err != nil {
		return err
	}
	deviceBytes, err := rootDeviceBytes(uint64(root.Dev))
	if err != nil {
		return err
	}
	blocks := deviceBytes / uint64(filesystem.Bsize)
	if blocks <= uint64(filesystem.Blocks) {
		return nil
	}
	directory, err := os.Open("/")
	if err != nil {
		return err
	}
	defer directory.Close()
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		directory.Fd(),
		ext4ResizeFilesystem,
		uintptr(unsafe.Pointer(&blocks)),
	)
	if errno != 0 {
		return errno
	}
	return nil
}
