package visor

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

func openPseudoTerminal() (*os.File, *os.File, error) {
	controller, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var name [128]byte
	for _, step := range []struct {
		request  uintptr
		argument unsafe.Pointer
	}{{syscall.TIOCPTYGRANT, nil}, {syscall.TIOCPTYUNLK, nil}, {syscall.TIOCPTYGNAME, unsafe.Pointer(&name[0])}} {
		if err := terminalControl(controller, step.request, step.argument); err != nil {
			_ = controller.Close()
			return nil, nil, err
		}
	}
	length := bytes.IndexByte(name[:], 0)
	if length <= 0 {
		_ = controller.Close()
		return nil, nil, syscall.ENOENT
	}
	follower, err := os.OpenFile(string(name[:length]), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = controller.Close()
		return nil, nil, err
	}
	return controller, follower, nil
}
