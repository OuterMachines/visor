package visor

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const defaultGuestExecutable = "/usr/sbin/visor-agent"

const vsockDialPollable = true

func guestDialSource() string {
	return "/proc/cmdline"
}

const linuxAFVSOCK = 40

type sockaddrVM struct {
	family   uint16
	reserved uint16
	port     uint32
	cid      uint32
	flags    uint8
	zero     [3]uint8
}

func openVSOCKSocket() (int, error) {
	return syscall.Socket(linuxAFVSOCK, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
}

func pollVSOCK(descriptors []pollDescriptor) syscall.Errno {
	_, _, pollErr := syscall.Syscall6(
		syscall.SYS_PPOLL,
		uintptr(unsafe.Pointer(&descriptors[0])),
		uintptr(len(descriptors)),
		0,
		0,
		0,
		0,
	)
	runtime.KeepAlive(descriptors)
	return pollErr
}

func connectVSOCK(descriptor int, cid uint32, port uint32) syscall.Errno {
	address := sockaddrVM{family: linuxAFVSOCK, port: port, cid: cid}
	_, _, connectErr := syscall.Syscall(
		syscall.SYS_CONNECT,
		uintptr(descriptor),
		uintptr(unsafe.Pointer(&address)),
		unsafe.Sizeof(address),
	)
	runtime.KeepAlive(&address)
	return connectErr
}

func endGuest() {
	if os.Getpid() != 1 {
		return
	}
	syscall.Sync()
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
}
