package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpAck      = 5
	dhcpNak      = 6

	dhcpOptionMask       = 1
	dhcpOptionRouter     = 3
	dhcpOptionResolvers  = 6
	dhcpOptionDomain     = 15
	dhcpOptionMTU        = 26
	dhcpOptionRequested  = 50
	dhcpOptionLeaseTime  = 51
	dhcpOptionType       = 53
	dhcpOptionServer     = 54
	dhcpOptionParameters = 55
	dhcpOptionEnd        = 255

	dhcpClientPort    = 68
	dhcpServerPort    = 67
	dhcpFirstWait     = 5 * time.Second
	dhcpAnswerWait    = time.Second
	dhcpCarrierWait   = 2 * time.Second
	dhcpRoundPause    = 5 * time.Second
	dhcpPacketOutward = 4
)

var dhcpCookie = []byte{99, 130, 83, 99}

var dhcpDiscoverWaits = []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, time.Second, time.Second, time.Second}

type dhcpLease struct {
	address   net.IP
	prefix    int
	router    net.IP
	resolvers []net.IP
	domain    string
	server    net.IP
	duration  time.Duration
	mtu       int
}

type dhcpMessage struct {
	kind  byte
	lease dhcpLease
}

type dhcpClient struct {
	name     string
	index    int
	hardware net.HardwareAddr
	socket   int
	current  *dhcpLease
}

func etherLinks() []net.Interface {
	deadline := time.Now().Add(2 * time.Second)
	for {
		var found []net.Interface
		if links, err := net.Interfaces(); err == nil {
			for _, link := range links {
				kind, err := os.ReadFile("/sys/class/net/" + link.Name + "/type")
				if err != nil || strings.TrimSpace(string(kind)) != "1" || len(link.HardwareAddr) != 6 || link.Flags&net.FlagLoopback != 0 {
					continue
				}
				if _, err := os.Stat("/sys/class/net/" + link.Name + "/device"); err != nil {
					continue
				}
				found = append(found, link)
			}
		}
		if len(found) > 0 || time.Now().After(deadline) {
			return found
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func startDHCP() {
	links := etherLinks()
	if len(links) == 0 {
		say("the kernel command line asks for DHCP, but this VM has no network interface")
		return
	}
	bound := make(chan struct{}, len(links))
	for _, link := range links {
		client := &dhcpClient{name: link.Name, index: link.Index, hardware: link.HardwareAddr, socket: -1}
		go client.run(bound)
	}
	select {
	case <-bound:
	case <-time.After(dhcpFirstWait):
		say("no DHCP lease yet; still asking in the background")
	}
}

func networkOrder(value uint16) uint16 {
	return value<<8 | value>>8
}

func (client *dhcpClient) open() error {
	socket, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(networkOrder(syscall.ETH_P_IP)))
	if err != nil {
		return err
	}
	if err := syscall.Bind(socket, &syscall.SockaddrLinklayer{Protocol: networkOrder(syscall.ETH_P_IP), Ifindex: client.index}); err != nil {
		syscall.Close(socket)
		return err
	}
	client.socket = socket
	return nil
}

func (client *dhcpClient) run(bound chan<- struct{}) {
	if err := setLinkUp(client.name); err != nil {
		say("could not bring %s up: %v", client.name, err)
		return
	}
	client.awaitCarrier()
	if err := client.open(); err != nil {
		say("could not open a DHCP socket on %s: %v", client.name, err)
		return
	}
	announced := false
	for {
		lease, found := client.obtain()
		if !found {
			time.Sleep(dhcpRoundPause)
			continue
		}
		client.apply(lease)
		if !announced {
			bound <- struct{}{}
			announced = true
		}
		client.keep()
	}
}

func (client *dhcpClient) awaitCarrier() {
	deadline := time.Now().Add(dhcpCarrierWait)
	for time.Now().Before(deadline) {
		state, err := os.ReadFile("/sys/class/net/" + client.name + "/carrier")
		if err == nil && strings.TrimSpace(string(state)) == "1" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (client *dhcpClient) obtain() (dhcpLease, bool) {
	for _, wait := range dhcpDiscoverWaits {
		transaction := newTransaction()
		if client.send(dhcpDiscover, transaction, nil, nil) != nil {
			time.Sleep(wait)
			continue
		}
		offer, answered := client.receive(transaction, wait)
		if !answered || offer.kind != dhcpOffer || offer.lease.server == nil {
			continue
		}
		if client.send(dhcpRequest, transaction, nil, [][]byte{
			dhcpOption(dhcpOptionRequested, offer.lease.address.To4()),
			dhcpOption(dhcpOptionServer, offer.lease.server.To4()),
		}) != nil {
			continue
		}
		reply, answered := client.receive(transaction, dhcpAnswerWait)
		if answered && reply.kind == dhcpAck {
			return reply.lease, true
		}
	}
	return dhcpLease{}, false
}

func (client *dhcpClient) keep() {
	for {
		lease := client.current
		if lease == nil {
			return
		}
		if lease.duration <= 0 {
			select {}
		}
		acquired := time.Now()
		expiry := acquired.Add(lease.duration)
		time.Sleep(lease.duration / 2)
		renewed := false
		for !renewed && time.Now().Before(expiry) {
			transaction := newTransaction()
			if client.send(dhcpRequest, transaction, lease.address, nil) == nil {
				reply, answered := client.receive(transaction, dhcpAnswerWait)
				if answered && reply.kind == dhcpNak {
					client.drop()
					return
				}
				if answered && reply.kind == dhcpAck {
					client.apply(reply.lease)
					renewed = true
					continue
				}
			}
			time.Sleep(min(max(time.Until(expiry)/2, dhcpRoundPause), time.Minute))
		}
		if !renewed {
			client.drop()
			return
		}
	}
}

func newTransaction() uint32 {
	return rand.Uint32()
}

func dhcpOption(code byte, value []byte) []byte {
	return append([]byte{code, byte(len(value))}, value...)
}

func (client *dhcpClient) send(kind byte, transaction uint32, current net.IP, extra [][]byte) error {
	payload := make([]byte, 240, 320)
	payload[0] = 1
	payload[1] = 1
	payload[2] = 6
	binary.BigEndian.PutUint32(payload[4:8], transaction)
	if current == nil {
		binary.BigEndian.PutUint16(payload[10:12], 0x8000)
	} else {
		copy(payload[12:16], current.To4())
	}
	copy(payload[28:34], client.hardware)
	copy(payload[236:240], dhcpCookie)
	payload = append(payload, dhcpOption(dhcpOptionType, []byte{kind})...)
	for _, option := range extra {
		payload = append(payload, option...)
	}
	payload = append(payload, dhcpOption(dhcpOptionParameters, []byte{dhcpOptionMask, dhcpOptionRouter, dhcpOptionResolvers, dhcpOptionDomain, dhcpOptionMTU, dhcpOptionLeaseTime, dhcpOptionServer})...)
	payload = append(payload, dhcpOptionEnd)
	for len(payload) < 300 {
		payload = append(payload, 0)
	}
	datagram := udpDatagram(net.IPv4zero.To4(), net.IPv4bcast.To4(), payload)
	return syscall.Sendto(client.socket, datagram, 0, &syscall.SockaddrLinklayer{
		Protocol: networkOrder(syscall.ETH_P_IP),
		Ifindex:  client.index,
		Halen:    6,
		Addr:     [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	})
}

func checksum(parts ...[]byte) uint16 {
	var sum uint32
	for _, part := range parts {
		for index := 0; index+1 < len(part); index += 2 {
			sum += uint32(binary.BigEndian.Uint16(part[index : index+2]))
		}
		if len(part)%2 == 1 {
			sum += uint32(part[len(part)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func udpDatagram(source net.IP, destination net.IP, payload []byte) []byte {
	const headers = 28
	packet := make([]byte, headers+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = syscall.IPPROTO_UDP
	copy(packet[12:16], source)
	copy(packet[16:20], destination)
	binary.BigEndian.PutUint16(packet[10:12], checksum(packet[0:20]))
	udp := packet[20:]
	binary.BigEndian.PutUint16(udp[0:2], dhcpClientPort)
	binary.BigEndian.PutUint16(udp[2:4], dhcpServerPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], source)
	copy(pseudo[4:8], destination)
	pseudo[9] = syscall.IPPROTO_UDP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udp)))
	sum := checksum(pseudo, udp)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], sum)
	return packet
}

func (client *dhcpClient) receive(transaction uint32, wait time.Duration) (dhcpMessage, bool) {
	deadline := time.Now().Add(wait)
	buffer := make([]byte, 2048)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return dhcpMessage{}, false
		}
		timeout := syscall.NsecToTimeval(remaining.Nanoseconds())
		if timeout.Sec == 0 && timeout.Usec == 0 {
			timeout.Usec = 1
		}
		syscall.SetsockoptTimeval(client.socket, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout)
		count, from, err := syscall.Recvfrom(client.socket, buffer, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return dhcpMessage{}, false
		}
		if link, isLink := from.(*syscall.SockaddrLinklayer); isLink && link.Pkttype == dhcpPacketOutward {
			continue
		}
		message, valid := client.parse(buffer[:count], transaction)
		if valid {
			return message, true
		}
	}
}

func (client *dhcpClient) parse(packet []byte, transaction uint32) (dhcpMessage, bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 || packet[9] != syscall.IPPROTO_UDP {
		return dhcpMessage{}, false
	}
	headerLength := int(packet[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(packet[2:4]))
	if headerLength < 20 || total > len(packet) || total < headerLength+8 {
		return dhcpMessage{}, false
	}
	udp := packet[headerLength:total]
	if binary.BigEndian.Uint16(udp[2:4]) != dhcpClientPort {
		return dhcpMessage{}, false
	}
	length := int(binary.BigEndian.Uint16(udp[4:6]))
	if length < 8 || length > len(udp) {
		return dhcpMessage{}, false
	}
	payload := udp[8:length]
	if len(payload) < 240 || payload[0] != 2 || binary.BigEndian.Uint32(payload[4:8]) != transaction ||
		!bytes.Equal(payload[28:34], client.hardware) || !bytes.Equal(payload[236:240], dhcpCookie) {
		return dhcpMessage{}, false
	}
	message := dhcpMessage{lease: dhcpLease{address: net.IP(bytes.Clone(payload[16:20])), prefix: 24}}
	options := payload[240:]
	for index := 0; index < len(options); {
		code := options[index]
		if code == 0 {
			index++
			continue
		}
		if code == dhcpOptionEnd || index+1 >= len(options) {
			break
		}
		size := int(options[index+1])
		if index+2+size > len(options) {
			break
		}
		value := options[index+2 : index+2+size]
		index += 2 + size
		switch code {
		case dhcpOptionType:
			if size == 1 {
				message.kind = value[0]
			}
		case dhcpOptionMask:
			if size == 4 {
				if ones, bits := net.IPMask(value).Size(); bits == 32 {
					message.lease.prefix = ones
				}
			}
		case dhcpOptionRouter:
			if size >= 4 {
				message.lease.router = net.IP(bytes.Clone(value[0:4]))
			}
		case dhcpOptionResolvers:
			for offset := 0; offset+4 <= size; offset += 4 {
				message.lease.resolvers = append(message.lease.resolvers, net.IP(bytes.Clone(value[offset:offset+4])))
			}
		case dhcpOptionDomain:
			message.lease.domain = strings.TrimRight(string(value), "\x00")
		case dhcpOptionLeaseTime:
			if size == 4 {
				seconds := binary.BigEndian.Uint32(value)
				if seconds != 0xffffffff {
					message.lease.duration = time.Duration(seconds) * time.Second
				}
			}
		case dhcpOptionServer:
			if size == 4 {
				message.lease.server = net.IP(bytes.Clone(value))
			}
		case dhcpOptionMTU:
			if size == 2 {
				message.lease.mtu = int(binary.BigEndian.Uint16(value))
			}
		}
	}
	if message.kind == 0 {
		return dhcpMessage{}, false
	}
	return message, true
}

func (client *dhcpClient) apply(lease dhcpLease) {
	if client.current != nil && !client.current.address.Equal(lease.address) {
		removeAddress(client.index, client.current.address, client.current.prefix)
	}
	if err := replaceAddress(client.index, lease.address, lease.prefix); err != nil {
		say("could not give %s the address %s/%d: %v", client.name, lease.address, lease.prefix, err)
	}
	if lease.mtu >= 576 {
		if err := setLinkMTU(client.name, lease.mtu); err != nil {
			say("could not set the MTU of %s to %d: %v", client.name, lease.mtu, err)
		}
	}
	if lease.router != nil {
		if err := replaceDefaultRoute(client.index, lease.router); err != nil {
			say("could not route through %s on %s: %v", lease.router, client.name, err)
		}
	}
	if len(lease.resolvers) > 0 {
		writeResolvers(lease)
	}
	client.current = &lease
}

func (client *dhcpClient) drop() {
	if client.current == nil {
		return
	}
	removeAddress(client.index, client.current.address, client.current.prefix)
	client.current = nil
}

func writeResolvers(lease dhcpLease) {
	var content strings.Builder
	if lease.domain != "" && !hasControlCharacter(lease.domain) && !strings.ContainsAny(lease.domain, " #;") {
		content.WriteString("search " + lease.domain + "\n")
	}
	for _, resolver := range lease.resolvers {
		content.WriteString("nameserver " + resolver.String() + "\n")
	}
	replaceResolvers(content.String())
}
