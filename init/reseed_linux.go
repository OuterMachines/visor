package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	addEntropyRequest  = 0x40085203
	reseedCRNGRequest  = 0x5207
	reseedMaximumBytes = 4096
)

func reseed(text string) int {
	entropy, err := hex.DecodeString(text)
	if err != nil || len(entropy) == 0 || len(entropy) > reseedMaximumBytes {
		fmt.Fprintln(os.Stderr, "visor-init reseed: takes one hex string of fresh entropy")
		return 2
	}
	random, err := os.OpenFile("/dev/urandom", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "visor-init reseed: could not open /dev/urandom: %v\n", err)
		return 2
	}
	defer random.Close()
	pool := make([]byte, 8+len(entropy))
	binary.NativeEndian.PutUint32(pool[0:4], uint32(len(entropy)*8))
	binary.NativeEndian.PutUint32(pool[4:8], uint32(len(entropy)))
	copy(pool[8:], entropy)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, random.Fd(), addEntropyRequest, uintptr(unsafe.Pointer(&pool[0])))
	runtime.KeepAlive(pool)
	if errno != 0 {
		fmt.Fprintf(os.Stderr, "visor-init reseed: the kernel did not take the entropy: %v\n", errno)
		return 3
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, random.Fd(), reseedCRNGRequest, 0); errno != 0 {
		fmt.Fprintf(os.Stderr, "visor-init reseed: the kernel did not reseed its generator: %v\n", errno)
		return 4
	}
	return 0
}
