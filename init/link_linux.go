package main

import (
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"unsafe"
)

type interfaceRequest struct {
	name  [syscall.IFNAMSIZ]byte
	value [24]byte
}

func interfaceControl(name string, request uintptr, control *interfaceRequest) error {
	if len(name) >= syscall.IFNAMSIZ {
		return errors.New("interface name too long")
	}
	socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(socket)
	copy(control.name[:], name)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(socket), request, uintptr(unsafe.Pointer(control)))
	if errno != 0 {
		return errno
	}
	return nil
}

func setLinkUp(name string) error {
	var control interfaceRequest
	if err := interfaceControl(name, syscall.SIOCGIFFLAGS, &control); err != nil {
		return err
	}
	flags := binary.NativeEndian.Uint16(control.value[0:2])
	if flags&syscall.IFF_UP != 0 {
		return nil
	}
	binary.NativeEndian.PutUint16(control.value[0:2], flags|syscall.IFF_UP)
	return interfaceControl(name, syscall.SIOCSIFFLAGS, &control)
}

func setLinkMTU(name string, mtu int) error {
	var control interfaceRequest
	binary.NativeEndian.PutUint32(control.value[0:4], uint32(mtu))
	return interfaceControl(name, syscall.SIOCSIFMTU, &control)
}

var netlinkSequence atomic.Uint32

func netlinkAttribute(kind uint16, value []byte) []byte {
	length := syscall.SizeofRtAttr + len(value)
	encoded := make([]byte, (length+3)&^3)
	binary.NativeEndian.PutUint16(encoded[0:2], uint16(length))
	binary.NativeEndian.PutUint16(encoded[2:4], kind)
	copy(encoded[syscall.SizeofRtAttr:], value)
	return encoded
}

func netlinkRequest(kind uint16, flags uint16, body []byte, attributes ...[]byte) error {
	socket, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(socket)
	if err := syscall.Bind(socket, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	sequence := netlinkSequence.Add(1)
	message := make([]byte, syscall.SizeofNlMsghdr, 128)
	message = append(message, body...)
	for _, attribute := range attributes {
		message = append(message, attribute...)
	}
	binary.NativeEndian.PutUint32(message[0:4], uint32(len(message)))
	binary.NativeEndian.PutUint16(message[4:6], kind)
	binary.NativeEndian.PutUint16(message[6:8], flags|syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	binary.NativeEndian.PutUint32(message[8:12], sequence)
	if err := syscall.Sendto(socket, message, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	answer := make([]byte, 8192)
	for {
		count, _, err := syscall.Recvfrom(socket, answer, 0)
		if err != nil {
			return err
		}
		messages, err := syscall.ParseNetlinkMessage(answer[:count])
		if err != nil {
			return err
		}
		for _, reply := range messages {
			if reply.Header.Seq != sequence || reply.Header.Type != syscall.NLMSG_ERROR {
				continue
			}
			if len(reply.Data) < 4 {
				return errors.New("short netlink answer")
			}
			code := int32(binary.NativeEndian.Uint32(reply.Data[0:4]))
			if code == 0 {
				return nil
			}
			return syscall.Errno(-code)
		}
	}
}

func addressMessage(index int, prefix int) []byte {
	body := make([]byte, syscall.SizeofIfAddrmsg)
	body[0] = syscall.AF_INET
	body[1] = byte(prefix)
	body[3] = syscall.RT_SCOPE_UNIVERSE
	binary.NativeEndian.PutUint32(body[4:8], uint32(index))
	return body
}

func replaceAddress(index int, address net.IP, prefix int) error {
	return netlinkRequest(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, addressMessage(index, prefix),
		netlinkAttribute(syscall.IFA_LOCAL, address.To4()),
		netlinkAttribute(syscall.IFA_ADDRESS, address.To4()))
}

func removeAddress(index int, address net.IP, prefix int) error {
	return netlinkRequest(syscall.RTM_DELADDR, 0, addressMessage(index, prefix),
		netlinkAttribute(syscall.IFA_LOCAL, address.To4()),
		netlinkAttribute(syscall.IFA_ADDRESS, address.To4()))
}

func replaceDefaultRoute(index int, gateway net.IP) error {
	body := make([]byte, syscall.SizeofRtMsg)
	body[0] = syscall.AF_INET
	body[4] = syscall.RT_TABLE_MAIN
	body[5] = syscall.RTPROT_BOOT
	body[6] = syscall.RT_SCOPE_UNIVERSE
	body[7] = syscall.RTN_UNICAST
	outbound := make([]byte, 4)
	binary.NativeEndian.PutUint32(outbound, uint32(index))
	return netlinkRequest(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, body,
		netlinkAttribute(syscall.RTA_GATEWAY, gateway.To4()),
		netlinkAttribute(syscall.RTA_OIF, outbound))
}
