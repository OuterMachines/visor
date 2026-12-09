package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type egress struct {
	file          string
	refusalHeader string
	subject       string
	mu            sync.Mutex
	modified      time.Time
	size          int64
	proxy         *url.URL
}

type refusal struct {
	subject string
	status  int
	reason  string
}

func (r *refusal) Error() string {
	if r.reason == "" {
		return fmt.Sprintf("%s answered %d", r.subject, r.status)
	}
	return fmt.Sprintf("%s answered %d (%s)", r.subject, r.status, r.reason)
}

func (e *egress) current() (*url.URL, error) {
	info, err := os.Stat(e.file)
	if err != nil {
		return nil, fmt.Errorf("egress %s: %w", e.file, err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.proxy != nil && info.ModTime().Equal(e.modified) && info.Size() == e.size {
		return e.proxy, nil
	}
	data, err := os.ReadFile(e.file)
	if err != nil {
		return nil, fmt.Errorf("egress %s: %w", e.file, err)
	}
	proxy, err := url.Parse(strings.TrimSpace(string(data)))
	if err != nil || proxy.Scheme != "http" || proxy.Host == "" {
		return nil, fmt.Errorf("egress %s does not name an http proxy", e.file)
	}
	e.proxy, e.modified, e.size = proxy, info.ModTime(), info.Size()
	return proxy, nil
}

func (e *egress) dial(ctx context.Context, target string) (net.Conn, error) {
	proxy, err := e.current()
	if err != nil {
		return nil, err
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", proxy.Host)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	request := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if proxy.User != nil {
		password, _ := proxy.User.Password()
		credential := base64.StdEncoding.EncodeToString([]byte(proxy.User.Username() + ":" + password))
		request += "Proxy-Authorization: Basic " + credential + "\r\n"
	}
	request += "\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		conn.Close()
		reason := response.Header.Get(e.refusalHeader)
		return nil, &refusal{subject: e.subject, status: response.StatusCode, reason: reason}
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *bufferedConn) CloseWrite() error {
	if closer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return errors.New("the egress connection cannot close only its write side")
}
