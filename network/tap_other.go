//go:build !linux

package main

import (
	"errors"
	"net"
)

func openTap(string) (net.Conn, error) {
	return nil, errors.New("a tap device is only opened on Linux")
}

func listenTapSocket(string) (*net.UnixListener, error) {
	return nil, errors.New("a tap device is only handed over on Linux")
}

func acceptTap(*net.UnixListener) (net.Conn, error) {
	return nil, errors.New("a tap device is only handed over on Linux")
}
