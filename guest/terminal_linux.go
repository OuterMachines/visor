package visor

import (
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

func openPseudoTerminal() (*os.File, *os.File, error) {
	controller, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	unlocked := int32(0)
	if err := terminalControl(controller, syscall.TIOCSPTLCK, unsafe.Pointer(&unlocked)); err != nil {
		_ = controller.Close()
		return nil, nil, err
	}
	var number uint32
	if err := terminalControl(controller, syscall.TIOCGPTN, unsafe.Pointer(&number)); err != nil {
		_ = controller.Close()
		return nil, nil, err
	}
	follower, err := os.OpenFile("/dev/pts/"+strconv.FormatUint(uint64(number), 10), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = controller.Close()
		return nil, nil, err
	}
	return controller, follower, nil
}
