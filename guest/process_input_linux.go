package visor

import (
	"io"
	"syscall"
)

const processInputPipeBytes = 1 << 20

const fcntlSetPipeSize = 1031

func widenProcessInput(stdin io.WriteCloser) {
	connection, ok := stdin.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := connection.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(descriptor uintptr) {
		_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, descriptor, fcntlSetPipeSize, processInputPipeBytes)
	})
}
