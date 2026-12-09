package visor

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

const autofsReady = 0x9360
const autofsFail = 0x9361
const autofsCatatonic = 0x9362
const autofsPacketBytes = 304
const openStoppedReason = "the copy stopped"

type autofsWorkspace struct {
	mu      sync.Mutex
	target  string
	reader  *os.File
	writer  *os.File
	control *os.File
	status  string
	token   uint32
	timer   *time.Timer
}

func mountDeferredWorkspace(target string) (execDeferredMount, error) {
	if syscall.Getpgrp() == 0 {
		if err := syscall.Setpgid(0, 0); err != nil {
			return nil, err
		}
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	options := fmt.Sprintf("fd=%d,pgrp=%d,minproto=5,maxproto=5,direct", writer.Fd(), syscall.Getpgrp())
	if err := syscall.Mount("visor-folder", target, "autofs", syscall.MS_NOSUID|syscall.MS_NODEV, options); err != nil {
		reader.Close()
		writer.Close()
		return nil, err
	}
	control, err := os.Open(target)
	if err != nil {
		syscall.Unmount(target, syscall.MNT_DETACH)
		reader.Close()
		writer.Close()
		return nil, err
	}
	mount := &autofsWorkspace{target: target, reader: reader, writer: writer, control: control, status: "deferred"}
	go mount.listen()
	return mount, nil
}

func (mount *autofsWorkspace) ioctl(command uintptr, token uint32) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, mount.control.Fd(), command, uintptr(token))
	if errno != 0 {
		return errno
	}
	return nil
}

func (mount *autofsWorkspace) listen() {
	packet := make([]byte, autofsPacketBytes)
	for {
		if _, err := io.ReadFull(mount.reader, packet); err != nil {
			mount.fail()
			return
		}
		if binary.LittleEndian.Uint32(packet[0:4]) != 5 || binary.LittleEndian.Uint32(packet[4:8]) != 5 {
			mount.fail()
			return
		}
		token := binary.LittleEndian.Uint32(packet[8:12])
		mount.mu.Lock()
		switch mount.status {
		case "deferred":
			mount.token = token
			mount.status = "requested"
			mount.timer = time.AfterFunc(120*time.Second, mount.expire)
		case "ready":
			mount.ioctl(autofsReady, token)
		case "requested":
			if token != mount.token {
				mount.ioctl(autofsFail, token)
			}
		default:
			mount.ioctl(autofsFail, token)
		}
		mount.mu.Unlock()
	}
}

func (mount *autofsWorkspace) state() string {
	mount.mu.Lock()
	defer mount.mu.Unlock()
	return mount.status
}

func (mount *autofsWorkspace) publish(source string) error {
	mount.mu.Lock()
	defer mount.mu.Unlock()
	if mount.status == "ready" {
		return nil
	}
	if mount.status != "requested" && mount.status != "deferred" {
		return errWorkspaceRefused
	}
	if err := syscall.Mount(source, mount.target, "", syscall.MS_BIND, ""); err != nil {
		return err
	}
	if mount.token != 0 {
		if err := mount.ioctl(autofsReady, mount.token); err != nil {
			syscall.Unmount(mount.target, syscall.MNT_DETACH)
			return err
		}
	}
	if mount.timer != nil {
		mount.timer.Stop()
	}
	mount.status = "ready"
	mount.token = 0
	return nil
}

func (mount *autofsWorkspace) expire() {
	mount.mu.Lock()
	defer mount.mu.Unlock()
	if mount.status != "requested" {
		return
	}
	record := mount.target + openFailureFile
	if os.WriteFile(record+".expired", []byte(openStoppedReason), 0644) == nil {
		os.Rename(record+".expired", record)
	}
	mount.failLocked()
}

func (mount *autofsWorkspace) fail() {
	mount.mu.Lock()
	defer mount.mu.Unlock()
	mount.failLocked()
}

func (mount *autofsWorkspace) failLocked() {
	if mount.status == "ready" || mount.status == "closed" {
		return
	}
	if mount.timer != nil {
		mount.timer.Stop()
	}
	if mount.token != 0 {
		mount.ioctl(autofsFail, mount.token)
	}
	mount.token = 0
	mount.status = "failed"
}

func (mount *autofsWorkspace) close() {
	mount.mu.Lock()
	defer mount.mu.Unlock()
	if mount.status == "closed" {
		return
	}
	if mount.timer != nil {
		mount.timer.Stop()
	}
	mount.ioctl(autofsCatatonic, 0)
	if mount.status == "ready" {
		syscall.Unmount(mount.target, syscall.MNT_DETACH)
	}
	syscall.Unmount(mount.target, syscall.MNT_DETACH)
	mount.status = "closed"
	mount.reader.Close()
	mount.writer.Close()
	mount.control.Close()
}
