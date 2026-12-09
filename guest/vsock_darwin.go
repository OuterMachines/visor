package visor

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const defaultGuestExecutable = "/usr/local/sbin/visor-agent"

const vsockDialPollable = false

func guestDialSource() string {
	return agentNames.BootDialFile
}

const guestShutdownPath = "/sbin/shutdown"

const darwinAFVSOCK = 40

type sockaddrVM struct {
	length   uint8
	family   uint8
	reserved uint16
	port     uint32
	cid      uint32
}

func openVSOCKSocket() (int, error) {
	descriptor, err := syscall.Socket(darwinAFVSOCK, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	syscall.CloseOnExec(descriptor)
	if err := syscall.SetNonblock(descriptor, true); err != nil {
		_ = syscall.Close(descriptor)
		return -1, err
	}
	return descriptor, nil
}

func pollVSOCK(descriptors []pollDescriptor) syscall.Errno {
	forever := -1
	_, _, pollErr := syscall.Syscall(
		syscall.SYS_POLL,
		uintptr(unsafe.Pointer(&descriptors[0])),
		uintptr(len(descriptors)),
		uintptr(forever),
	)
	runtime.KeepAlive(descriptors)
	return pollErr
}

func connectVSOCK(descriptor int, cid uint32, port uint32) syscall.Errno {
	address := sockaddrVM{family: darwinAFVSOCK, port: port, cid: cid}
	address.length = uint8(unsafe.Sizeof(address))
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
	if os.Getppid() != 1 || os.Geteuid() != 0 {
		return
	}
	_ = syscall.Exec(guestShutdownPath, []string{guestShutdownPath, "-h", "now"}, os.Environ())
}
