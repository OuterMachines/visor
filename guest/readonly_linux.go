package visor

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

const (
	readOnlyUnprivilegedID = 65534
	readOnlyReadCapability = 2
)

var readOnlyMountFlags = map[string]uintptr{
	"nodev":      syscall.MS_NODEV,
	"noexec":     syscall.MS_NOEXEC,
	"noatime":    syscall.MS_NOATIME,
	"nodiratime": syscall.MS_NODIRATIME,
	"relatime":   syscall.MS_RELATIME,
}

type readOnlyMount struct {
	point string
	flags uintptr
}

func runReadOnly(arguments []string, usage string) int {
	if len(arguments) > 2 && arguments[0] == "--mounts" && arguments[1] == "--" {
		return runReadOnlyInside(arguments[2:])
	}
	if len(arguments) < 2 || arguments[0] != "--" || !filepath.IsAbs(arguments[1]) {
		fmt.Fprintln(os.Stderr, usage)
		return readOnlyRefusedCode
	}
	runtime.LockOSThread()
	self, err := os.Executable()
	if err != nil {
		return readOnlyRefused("its own executable could not be found")
	}
	command := exec.Command(self, append([]string{"read-only", "--mounts", "--"}, arguments[1:]...)...)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		Pdeathsig:  syscall.SIGKILL,
	}
	return readOnlyExitCode(command.Run())
}

func runReadOnlyInside(arguments []string) int {
	if os.Getpid() != 1 || !filepath.IsAbs(arguments[0]) {
		return readOnlyRefused("it is not alone in a namespace of its own")
	}
	runtime.LockOSThread()
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return readOnlyRefused("its mounts could not be made private")
	}
	mounts, err := readOnlyMounts()
	if err != nil {
		return readOnlyRefused("its mounts could not be read")
	}
	for _, mount := range mounts {
		if err := syscall.Mount("", mount.point, "", syscall.MS_REMOUNT|syscall.MS_BIND|syscall.MS_RDONLY|syscall.MS_NOSUID|mount.flags, ""); err != nil {
			return readOnlyRefused(fmt.Sprintf("%s could not be made read-only", mount.point))
		}
	}
	command := exec.Command(arguments[0], arguments[1:]...)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: readOnlyUnprivilegedID, Gid: readOnlyUnprivilegedID, Groups: []uint32{}},
		AmbientCaps: []uintptr{readOnlyReadCapability},
		Pdeathsig:   syscall.SIGKILL,
	}
	return readOnlyExitCode(command.Run())
}

func readOnlyMounts() ([]readOnlyMount, error) {
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	mounts := []readOnlyMount{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 {
			return nil, errors.New("mountinfo line is short")
		}
		point, err := unescapeMountPoint(fields[4])
		if err != nil {
			return nil, err
		}
		var flags uintptr
		for _, option := range strings.Split(fields[5], ",") {
			flags |= readOnlyMountFlags[option]
		}
		mounts = append(mounts, readOnlyMount{point: point, flags: flags})
	}
	return mounts, scanner.Err()
}

func unescapeMountPoint(escaped string) (string, error) {
	var point strings.Builder
	for index := 0; index < len(escaped); index++ {
		if escaped[index] != '\\' {
			point.WriteByte(escaped[index])
			continue
		}
		if index+4 > len(escaped) {
			return "", errors.New("mount point escape is short")
		}
		value, err := strconv.ParseUint(escaped[index+1:index+4], 8, 8)
		if err != nil {
			return "", err
		}
		point.WriteByte(byte(value))
		index += 3
	}
	return point.String(), nil
}
