package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const networkCardDevice = "tap1"
const networkNamespaceRoot = "/run/netns"
const networkCardHandoverWait = 5 * time.Second
const tunSetInterface = 0x400454ca
const tapWithoutPacketInformation = 0x0002 | 0x1000
const interfaceRequestBytes = 40
const interfaceNameBytes = 16

var networkNamespaceNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type networkCardAnswer struct {
	Result struct {
		Value struct {
			NetworkNamespace string `json:"networkNamespace"`
		} `json:"value"`
	} `json:"result"`
}

func networkNamespaceOf(response []byte, prefix string) (string, error) {
	var answer networkCardAnswer
	if json.Unmarshal(response, &answer) != nil {
		return "", errors.New("network_card_answer")
	}
	namespace := answer.Result.Value.NetworkNamespace
	name := filepath.Base(namespace)
	if prefix == "" || filepath.Clean(namespace) != namespace || filepath.Dir(namespace) != networkNamespaceRoot || !networkNamespaceNamePattern.MatchString(name) || !strings.HasPrefix(name, prefix) {
		return "", errors.New("network_namespace_refused")
	}
	return namespace, nil
}

func openTapInNamespace(namespace string) (*os.File, error) {
	type opened struct {
		file *os.File
		err  error
	}
	result := make(chan opened, 1)
	go func() {
		runtime.LockOSThread()
		file, err := openTapLocked(namespace)
		result <- opened{file: file, err: err}
	}()
	answer := <-result
	return answer.file, answer.err
}

func openTapLocked(namespace string) (*os.File, error) {
	target, err := syscall.Open(namespace, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(target)
	if _, _, errno := syscall.RawSyscall(setnsCall, uintptr(target), syscall.CLONE_NEWNET, 0); errno != 0 {
		return nil, errno
	}
	descriptor, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var request [interfaceRequestBytes]byte
	copy(request[:interfaceNameBytes], networkCardDevice)
	*(*uint16)(unsafe.Pointer(&request[interfaceNameBytes])) = tapWithoutPacketInformation
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(descriptor), tunSetInterface, uintptr(unsafe.Pointer(&request[0]))); errno != 0 {
		syscall.Close(descriptor)
		return nil, errno
	}
	return os.NewFile(uintptr(descriptor), "/dev/net/tun"), nil
}

func handOverNetworkCard(response []byte, socketPath string, prefix string, gatewayUid uint32) error {
	if !validGatewaySocketPath(socketPath) {
		return errors.New("network_card_socket_path")
	}
	namespace, err := networkNamespaceOf(response, prefix)
	if err != nil {
		return err
	}
	device, err := openTapInNamespace(namespace)
	if err != nil {
		return err
	}
	defer device.Close()
	connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer connection.Close()
	peer, err := peerCredentials(connection)
	if err != nil || peer.Uid != gatewayUid {
		return errors.New("network_card_peer_refused")
	}
	connection.SetDeadline(time.Now().Add(networkCardHandoverWait))
	if _, _, err := connection.WriteMsgUnix([]byte("tap"), syscall.UnixRights(int(device.Fd())), nil); err != nil {
		return err
	}
	acknowledged := make([]byte, 3)
	count, err := connection.Read(acknowledged)
	if err != nil || string(acknowledged[:count]) != "ok\n" {
		return errors.New("network_card_not_taken")
	}
	return nil
}
