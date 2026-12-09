package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"time"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const tapHandoverWait = 10 * time.Second

type tapDevice struct {
	file *os.File
	name string
}

type tapAddress string

func (a tapAddress) Network() string { return "tap" }
func (a tapAddress) String() string  { return string(a) }

func openTap(name string) (net.Conn, error) {
	if len(name) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("the device name %q is too long", name)
	}
	descriptor, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var request [unix.IFNAMSIZ + 64]byte
	copy(request[:unix.IFNAMSIZ], name)
	*(*uint16)(unsafe.Pointer(&request[unix.IFNAMSIZ])) = unix.IFF_TAP | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(descriptor), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&request[0]))); errno != 0 {
		unix.Close(descriptor)
		return nil, errno
	}
	if err := unix.SetNonblock(descriptor, true); err != nil {
		unix.Close(descriptor)
		return nil, err
	}
	return &tapDevice{file: os.NewFile(uintptr(descriptor), "/dev/net/tun"), name: name}, nil
}

func listenTapSocket(path string) (*net.UnixListener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	previous := unix.Umask(0o077)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	unix.Umask(previous)
	return listener, err
}

func acceptTap(listener *net.UnixListener) (net.Conn, error) {
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		device, err := receiveTap(conn)
		conn.Close()
		if err == nil {
			listener.Close()
			return device, nil
		}
		log.Warnf("a tap device handed over was refused: %v", err)
	}
}

func receiveTap(conn *net.UnixConn) (net.Conn, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var credential *unix.Ucred
	var observed error
	if err := raw.Control(func(fd uintptr) {
		credential, observed = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	if observed != nil {
		return nil, observed
	}
	if credential.Uid != 0 {
		return nil, fmt.Errorf("uid %d is not root", credential.Uid)
	}
	_ = conn.SetDeadline(time.Now().Add(tapHandoverWait))
	message := make([]byte, 16)
	rights := make([]byte, unix.CmsgSpace(4*4))
	_, rightsBytes, _, _, err := conn.ReadMsgUnix(message, rights)
	if err != nil {
		return nil, err
	}
	controls, err := unix.ParseSocketControlMessage(rights[:rightsBytes])
	if err != nil {
		return nil, err
	}
	var descriptors []int
	for _, control := range controls {
		received, err := unix.ParseUnixRights(&control)
		if err == nil {
			descriptors = append(descriptors, received...)
		}
	}
	if len(descriptors) != 1 {
		for _, descriptor := range descriptors {
			unix.Close(descriptor)
		}
		return nil, fmt.Errorf("%d descriptors arrived instead of one", len(descriptors))
	}
	device, err := tapOf(descriptors[0])
	if err != nil {
		unix.Close(descriptors[0])
		return nil, err
	}
	if _, err := conn.Write([]byte("ok\n")); err != nil {
		device.Close()
		return nil, err
	}
	return device, nil
}

func tapOf(descriptor int) (*tapDevice, error) {
	unix.CloseOnExec(descriptor)
	var request [unix.IFNAMSIZ + 64]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(descriptor), uintptr(unix.TUNGETIFF), uintptr(unsafe.Pointer(&request[0]))); errno != 0 {
		return nil, fmt.Errorf("the descriptor is not a tap device: %w", errno)
	}
	flags := *(*uint16)(unsafe.Pointer(&request[unix.IFNAMSIZ]))
	if flags&(unix.IFF_TAP|unix.IFF_TUN|unix.IFF_NO_PI) != unix.IFF_TAP|unix.IFF_NO_PI {
		return nil, errors.New("the device is not a tap device without packet information")
	}
	if err := unix.SetNonblock(descriptor, true); err != nil {
		return nil, err
	}
	name := string(bytes.TrimRight(request[:unix.IFNAMSIZ], "\x00"))
	return &tapDevice{file: os.NewFile(uintptr(descriptor), "/dev/net/tun"), name: name}, nil
}

func (t *tapDevice) Read(b []byte) (int, error)           { return t.file.Read(b) }
func (t *tapDevice) Write(b []byte) (int, error)          { return t.file.Write(b) }
func (t *tapDevice) Close() error                         { return t.file.Close() }
func (t *tapDevice) LocalAddr() net.Addr                  { return tapAddress(t.name) }
func (t *tapDevice) RemoteAddr() net.Addr                 { return tapAddress(t.name) }
func (t *tapDevice) SetDeadline(deadline time.Time) error { return t.file.SetDeadline(deadline) }
func (t *tapDevice) SetReadDeadline(deadline time.Time) error {
	return t.file.SetReadDeadline(deadline)
}
func (t *tapDevice) SetWriteDeadline(deadline time.Time) error {
	return t.file.SetWriteDeadline(deadline)
}
