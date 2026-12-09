package visor

import (
	"syscall"
	"time"
)

func configurePlatform(server *Server) {}

func configureGuest(server *Server) {
	server.flush = func() error {
		syscall.Sync()
		return nil
	}
	server.setClock = func(host time.Time) error {
		value := syscall.NsecToTimeval(host.UnixNano())
		return syscall.Settimeofday(&value)
	}
}

func growRootFilesystem() error {
	return nil
}
