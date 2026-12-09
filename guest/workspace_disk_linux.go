package visor

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const blockFlushBuffers = 0x1261
const filesystemFreeze = 0xC0045877
const filesystemThaw = 0xC0045878
const workspaceDiskMountOptions = "noinit_itable,nodiscard"

func workspaceDiskDevice(serial string) (string, error) {
	if serial == "" || strings.ContainsAny(serial, "/\x00\n") {
		return "", errors.New("no disk was named")
	}
	found, err := filepath.Glob("/sys/block/vd*/serial")
	if err != nil {
		return "", err
	}
	for _, candidate := range found {
		data, err := os.ReadFile(candidate)
		if err != nil {
			continue
		}
		if strings.TrimRight(string(data), "\x00\n ") == serial {
			return "/dev/" + filepath.Base(filepath.Dir(candidate)), nil
		}
	}
	return "", errors.New("no disk here carries serial " + serial)
}

func blockIoctl(device string, request uintptr) error {
	file, err := os.OpenFile(device, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, file.Fd(), request, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func flushWorkspaceDiskBuffers(device string) error {
	return blockIoctl(device, blockFlushBuffers)
}

func formatWorkspaceDisk(device string) error {
	command := exec.Command("mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "lazy_itable_init=1,lazy_journal_init=1,nodiscard", "-L", "visor-folder", device)
	command.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	output, err := command.CombinedOutput()
	if err != nil {
		return errors.New(strings.TrimSpace(string(output)) + ": " + err.Error())
	}
	return nil
}

func mountWorkspaceDisk(device string, target string) error {
	return syscall.Mount(device, target, "ext4", syscall.MS_NOATIME, workspaceDiskMountOptions)
}

func unmountWorkspaceDisk(target string) error {
	err := unmountWorkspaceDiskWhole(target)
	if errors.Is(err, syscall.EBUSY) {
		return syscall.Unmount(target, syscall.MNT_DETACH)
	}
	return err
}

func unmountWorkspaceDiskWhole(target string) error {
	err := syscall.Unmount(target, 0)
	if err == nil || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOENT) {
		return nil
	}
	return err
}

func workspaceDiskUnused(device string) error {
	descriptor, err := syscall.Open(device, syscall.O_RDONLY|syscall.O_EXCL|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	return syscall.Close(descriptor)
}

func workspaceDiskNumbers(device string) (string, error) {
	data, err := os.ReadFile(filepath.Join("/sys/block", filepath.Base(device), "dev"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func workspaceDiskMounts(device string) ([]string, error) {
	numbers, err := workspaceDiskNumbers(device)
	if err != nil {
		return nil, err
	}
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	mounts := []string{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 || fields[2] != numbers {
			continue
		}
		point, err := unescapeMountPoint(fields[4])
		if err != nil {
			return nil, err
		}
		mounts = append(mounts, point)
	}
	return mounts, scanner.Err()
}

func directoryIoctl(target string, request uintptr) error {
	directory, err := os.Open(target)
	if err != nil {
		return err
	}
	defer directory.Close()
	var unused int
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, directory.Fd(), request, uintptr(unsafe.Pointer(&unused)))
	if errno != 0 {
		return errno
	}
	return nil
}

func freezeWorkspaceDisk(target string) error {
	syscall.Sync()
	return directoryIoctl(target, filesystemFreeze)
}

func thawWorkspaceDisk(target string) error {
	return directoryIoctl(target, filesystemThaw)
}
