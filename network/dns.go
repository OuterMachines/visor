package main

import (
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

const answerTTL = 60

type resolver struct {
	names *nameBook
}

func (g *gateway) serveDNS() error {
	address := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(netip.MustParseAddr(g.cfg.GatewayIP).As4()),
		Port: 53,
	}
	udpConn, err := gonet.DialUDP(g.stack, &address, nil, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	tcpListener, err := gonet.ListenTCP(g.stack, address, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	go func() {
		if err := (&dns.Server{PacketConn: udpConn, Handler: g.dns}).ActivateAndServe(); err != nil {
			log.Errorf("dns (udp): %v", err)
		}
	}()
	go func() {
		if err := (&dns.Server{Listener: tcpListener, Handler: g.dns}).ActivateAndServe(); err != nil {
			log.Errorf("dns (tcp): %v", err)
		}
	}()
	return nil
}

func (r *resolver) ServeDNS(w dns.ResponseWriter, request *dns.Msg) {
	reply := r.answer(request)
	size := dns.MinMsgSize
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		size = dns.MaxMsgSize
	}
	if edns := request.IsEdns0(); edns != nil {
		size = int(edns.UDPSize())
	}
	reply.Truncate(size)
	if err := w.WriteMsg(reply); err != nil {
		log.Debugf("dns reply: %v", err)
	}
}

func (r *resolver) answer(request *dns.Msg) *dns.Msg {
	reply := new(dns.Msg)
	reply.SetReply(request)
	reply.RecursionAvailable = true
	if request.Opcode != dns.OpcodeQuery || len(request.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		return reply
	}
	question := request.Question[0]
	if question.Qclass != dns.ClassINET {
		reply.Rcode = dns.RcodeNotImplemented
		return reply
	}
	if question.Qtype == dns.TypePTR {
		address, ok := reverseAddress(question.Name)
		if !ok {
			reply.Rcode = dns.RcodeNameError
			return reply
		}
		name, known := r.names.name(address)
		if !known {
			reply.Rcode = dns.RcodeNameError
			return reply
		}
		reply.Answer = append(reply.Answer, &dns.PTR{
			Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: answerTTL},
			Ptr: dns.Fqdn(name),
		})
		return reply
	}
	name := strings.TrimSuffix(strings.ToLower(question.Name), ".")
	if !validName(name) {
		reply.Rcode = dns.RcodeNameError
		return reply
	}
	if question.Qtype != dns.TypeA {
		return reply
	}
	address, err := r.names.address(name)
	if err != nil {
		log.Errorf("dns: %v", err)
		reply.Rcode = dns.RcodeServerFailure
		return reply
	}
	reply.Answer = append(reply.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: answerTTL},
		A:   net.IP(address.AsSlice()),
	})
	return reply
}

func (r *resolver) exchange(conn net.Conn) {
	defer conn.Close()
	buffer := make([]byte, dns.MaxMsgSize)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		count, err := conn.Read(buffer)
		if err != nil {
			return
		}
		request := new(dns.Msg)
		if err := request.Unpack(buffer[:count]); err != nil {
			continue
		}
		reply := r.answer(request)
		size := dns.MinMsgSize
		if edns := request.IsEdns0(); edns != nil {
			size = int(edns.UDPSize())
		}
		reply.Truncate(size)
		packed, err := reply.Pack()
		if err != nil {
			continue
		}
		if _, err := conn.Write(packed); err != nil {
			return
		}
	}
}

func reverseAddress(name string) (netip.Addr, bool) {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".")
	if len(labels) != 6 || labels[4] != "in-addr" || labels[5] != "arpa" {
		return netip.Addr{}, false
	}
	address, err := netip.ParseAddr(labels[3] + "." + labels[2] + "." + labels[1] + "." + labels[0])
	if err != nil {
		return netip.Addr{}, false
	}
	return address, true
}
