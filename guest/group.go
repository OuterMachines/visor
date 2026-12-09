package visor

import "syscall"

type ProcessGroup interface {
	Signal(syscall.Signal) error
	Release()
	Direct() bool
}

type DirectGroup int

func (group DirectGroup) Signal(number syscall.Signal) error {
	if group <= 1 {
		return syscall.ESRCH
	}
	if number == 0 {
		reapOrphansOf(int(group))
	}
	err := syscall.Kill(-int(group), number)
	if number == syscall.SIGKILL {
		reapKilled(int(group))
	}
	return err
}

func (group DirectGroup) Release() {}

func (group DirectGroup) Direct() bool { return true }
