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
// MODIFIED: adapted from cua-netgw internal/gateway/forward.go, itself
// adapted from gvisor-tap-vsock v0.9.0 pkg/services/forwarder/tcp.go and
// udp.go. Changes by visor: a TCP connection is opened as an HTTP CONNECT
// through a CONNECT proxy, to the name the resolver handed out for its
// address or else to the address itself, and is refused when the proxy
// refuses it; UDP reaches only the resolver, whatever address it is sent to.

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"

	"github.com/inetaf/tcpproxy"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const tcpMaxInFlight = 256

func (g *gateway) target(destination netip.Addr, port uint16) (string, bool) {
	portText := strconv.Itoa(int(port))
	if g.names.contains(destination) {
		name, ok := g.names.name(destination)
		if !ok {
			return "", false
		}
		return net.JoinHostPort(name, portText), true
	}
	if g.subnet.Contains(destination) || !destination.Is4() {
		return "", false
	}
	return net.JoinHostPort(destination.String(), portText), true
}

func (g *gateway) tcpForwarder() *tcp.Forwarder {
	return tcp.NewForwarder(g.stack, 0, tcpMaxInFlight, func(request *tcp.ForwarderRequest) {
		id := request.ID()
		target, ok := g.target(toAddr(id.LocalAddress), id.LocalPort)
		if !ok {
			request.Complete(true)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), g.dialTimeout)
		outbound, err := g.egress.dial(ctx, target)
		cancel()
		if err != nil {
			var refused *refusal
			if errors.As(err, &refused) || errors.Is(err, os.ErrNotExist) {
				log.Debugf("%s: %v", target, err)
			} else {
				log.Warnf("%s: %v", target, err)
			}
			request.Complete(true)
			return
		}
		var queue waiter.Queue
		endpoint, tcpErr := request.CreateEndpoint(&queue)
		request.Complete(false)
		if tcpErr != nil {
			outbound.Close()
			if _, refused := tcpErr.(*tcpip.ErrConnectionRefused); !refused {
				log.Errorf("guest endpoint: %v", tcpErr)
			}
			return
		}
		guest := gonet.NewTCPConn(&queue, endpoint)
		remote := tcpproxy.DialProxy{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return outbound, nil
			},
		}
		remote.HandleConn(guest)
	})
}

func (g *gateway) udpForwarder() *udp.Forwarder {
	return udp.NewForwarder(g.stack, func(request *udp.ForwarderRequest) bool {
		id := request.ID()
		if id.LocalAddress == header.IPv4Broadcast || id.LocalPort != 53 {
			return true
		}
		var queue waiter.Queue
		endpoint, tcpErr := request.CreateEndpoint(&queue)
		if tcpErr != nil {
			if _, refused := tcpErr.(*tcpip.ErrConnectionRefused); !refused {
				log.Errorf("guest endpoint: %v", tcpErr)
			}
			return false
		}
		go g.dns.exchange(gonet.NewUDPConn(&queue, endpoint))
		return true
	})
}
