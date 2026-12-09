// Copyright The gvisor-tap-vsock Authors.
// Copyright Cua AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License. You may obtain a
// copy of the License at http://www.apache.org/licenses/LICENSE-2.0 (also in
// LICENSES/Apache-2.0-gvisor-tap-vsock.txt).
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//
// MODIFIED: adapted from cua-netgw internal/gateway/gateway.go, itself
// adapted from gvisor-tap-vsock v0.9.0 pkg/virtualnetwork/virtualnetwork.go
// and pkg/virtualnetwork/services.go. Changes by visor: one guest with a
// fixed address; no rules file, host address, published ports, tree or
// events; the resolver answers every name with an address of its own range;
// the forwarders open every connection through a CONNECT proxy.

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/tap"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type gateway struct {
	cfg         *config
	subnet      netip.Prefix
	stack       *stack.Stack
	sw          *tap.Switch
	names       *nameBook
	egress      *egress
	dns         *resolver
	dialTimeout time.Duration
}

func newGateway(cfg *config, names *nameBook, out *egress) (*gateway, error) {
	subnet := netip.MustParsePrefix(cfg.Subnet).Masked()
	pool, err := tap.NewIPPool(cfg.Subnet)
	if err != nil {
		return nil, fmt.Errorf("subnet: %w", err)
	}
	if err := pool.Reserve(cfg.GatewayIP, cfg.GatewayMAC); err != nil {
		return nil, fmt.Errorf("gateway address: %w", err)
	}
	if cfg.GuestIP != "" {
		if err := pool.Reserve(cfg.GuestIP, cfg.GuestMAC); err != nil {
			return nil, fmt.Errorf("guest address: %w", err)
		}
	}
	link, err := tap.NewLinkEndpoint(false, uint32(cfg.MTU), cfg.GatewayMAC, cfg.GatewayIP, nil)
	if err != nil {
		return nil, fmt.Errorf("link: %w", err)
	}
	sw := tap.NewSwitch(false)
	link.Connect(sw)
	sw.Connect(link)

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := s.CreateNIC(1, link); err != nil {
		return nil, errors.New(err.String())
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(netip.MustParseAddr(cfg.GatewayIP).As4()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return nil, errors.New(err.String())
	}
	s.SetSpoofing(1, true)
	s.SetPromiscuousMode(1, true)
	routed, err := tcpip.NewSubnet(
		tcpip.AddrFrom4(subnet.Addr().As4()),
		tcpip.MaskFromBytes(net.CIDRMask(subnet.Bits(), 32)),
	)
	if err != nil {
		return nil, fmt.Errorf("subnet: %w", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: routed, NIC: 1}})

	g := &gateway{
		cfg:         cfg,
		subnet:      subnet,
		stack:       s,
		sw:          sw,
		names:       names,
		egress:      out,
		dns:         &resolver{names: names},
		dialTimeout: time.Duration(cfg.DialTimeoutSeconds) * time.Second,
	}
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, g.tcpForwarder().HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, g.udpForwarder().HandlePacket)
	if err := g.serveDNS(); err != nil {
		return nil, fmt.Errorf("dns: %w", err)
	}
	server, err := newDHCPServer(&types.Configuration{
		MTU:               cfg.MTU,
		Subnet:            cfg.Subnet,
		GatewayIP:         cfg.GatewayIP,
		GatewayMacAddress: cfg.GatewayMAC,
	}, s, pool)
	if err != nil {
		return nil, fmt.Errorf("dhcp: %w", err)
	}
	go func() {
		if err := server.Serve(); err != nil {
			log.Errorf("dhcp: %v", err)
		}
	}()
	return g, nil
}

func toAddr(address tcpip.Address) netip.Addr {
	parsed, _ := netip.AddrFromSlice(address.AsSlice())
	return parsed.Unmap()
}
