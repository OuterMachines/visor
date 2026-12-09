package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
)

type nameBook struct {
	mu     sync.Mutex
	prefix netip.Prefix
	next   netip.Addr
	byName map[string]netip.Addr
	byAddr map[netip.Addr]string
	file   *os.File
}

func openNameBook(path string, prefix netip.Prefix) (*nameBook, error) {
	book := &nameBook{
		prefix: prefix.Masked(),
		next:   prefix.Masked().Addr().Next(),
		byName: map[string]netip.Addr{},
		byAddr: map[netip.Addr]string{},
	}
	if existing, err := os.Open(path); err == nil {
		scanner := bufio.NewScanner(existing)
		for scanner.Scan() {
			address, name, found := strings.Cut(scanner.Text(), " ")
			parsed, err := netip.ParseAddr(address)
			if !found || err != nil || !book.prefix.Contains(parsed) || !validName(name) {
				continue
			}
			book.byName[name] = parsed
			book.byAddr[parsed] = name
			if !parsed.Less(book.next) {
				book.next = parsed.Next()
			}
		}
		existing.Close()
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("names %s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("names %s: %w", path, err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("names %s: %w", path, err)
	}
	book.file = file
	return book, nil
}

func (b *nameBook) address(name string) (netip.Addr, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if address, ok := b.byName[name]; ok {
		return address, nil
	}
	if !b.prefix.Contains(b.next) || b.next == lastAddress(b.prefix) {
		return netip.Addr{}, fmt.Errorf("every address in %s is taken", b.prefix)
	}
	address := b.next
	if _, err := fmt.Fprintf(b.file, "%s %s\n", address, name); err != nil {
		return netip.Addr{}, err
	}
	b.next = address.Next()
	b.byName[name] = address
	b.byAddr[address] = name
	return address, nil
}

func (b *nameBook) name(address netip.Addr) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	name, ok := b.byAddr[address]
	return name, ok
}

func (b *nameBook) contains(address netip.Addr) bool {
	return b.prefix.Contains(address)
}

func lastAddress(prefix netip.Prefix) netip.Addr {
	bytes := prefix.Masked().Addr().As4()
	host := 32 - prefix.Bits()
	value := uint32(bytes[0])<<24 | uint32(bytes[1])<<16 | uint32(bytes[2])<<8 | uint32(bytes[3])
	value |= (1 << host) - 1
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if name == "localhost" || strings.HasSuffix(name, ".localhost") || strings.HasSuffix(name, ".local") || strings.HasSuffix(name, ".arpa") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' || character == '_') {
				return false
			}
		}
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	return true
}
