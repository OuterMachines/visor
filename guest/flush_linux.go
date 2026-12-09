package visor

import (
	"syscall"
	"time"
)

func flushGuestWrites() error {
	syscall.Sync()
	return nil
}

func setGuestClock(host time.Time) error {
	value := syscall.NsecToTimeval(host.UnixNano())
	return syscall.Settimeofday(&value)
}

func configurePlatform(server *Server) {
	server.flush = flushGuestWrites
	server.setClock = setGuestClock
}

func configureGuest(server *Server) {
	configurePlatform(server)
}
