package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	agentDiskLabel   = "visor-agent"
	folderDiskLabel  = "visor-folder"
	ext4Magic        = 0xef53
	agentDiskPatient = 3 * time.Second
)

type blockDisk struct {
	name  string
	label string
}

func ext4Label(device string) (string, bool) {
	file, err := os.Open(device)
	if err != nil {
		return "", false
	}
	defer file.Close()
	superblock := make([]byte, 1024)
	if _, err := file.ReadAt(superblock, 1024); err != nil {
		return "", false
	}
	if binary.LittleEndian.Uint16(superblock[0x38:0x3a]) != ext4Magic {
		return "", false
	}
	return string(bytes.TrimRight(superblock[0x78:0x88], "\x00")), true
}

func rootDevice() uint64 {
	var status syscall.Stat_t
	if err := syscall.Stat("/", &status); err != nil {
		return 0
	}
	return uint64(status.Dev)
}

func blockDisks() []blockDisk {
	entries, err := os.ReadDir("/sys/class/block")
	if err != nil {
		return nil
	}
	root := rootDevice()
	var disks []blockDisk
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") {
			continue
		}
		device := "/dev/" + name
		var status syscall.Stat_t
		if err := syscall.Stat(device, &status); err != nil || status.Mode&syscall.S_IFMT != syscall.S_IFBLK || uint64(status.Rdev) == root {
			continue
		}
		label, isExt4 := ext4Label(device)
		if !isExt4 || label == folderDiskLabel {
			continue
		}
		disks = append(disks, blockDisk{name: name, label: label})
	}
	sort.SliceStable(disks, func(left, right int) bool {
		leftLabelled := disks[left].label == agentDiskLabel
		rightLabelled := disks[right].label == agentDiskLabel
		if leftLabelled != rightLabelled {
			return leftLabelled
		}
		return disks[left].name < disks[right].name
	})
	return disks
}

func singleAgent(mount string) (string, bool) {
	matches, _ := filepath.Glob(filepath.Join(mount, "*", "agent", "visor-agent"))
	var agents []string
	for _, match := range matches {
		info, err := os.Lstat(match)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			agents = append(agents, match)
		}
	}
	if len(agents) != 1 {
		return "", false
	}
	return agents[0], true
}

func mountAgentDisk() string {
	if err := os.MkdirAll(agentDiskMount, 0o755); err != nil {
		fatal("could not make the agent disk's mount point %s: %v", agentDiskMount, err)
	}
	deadline := time.Now().Add(agentDiskPatient)
	var disks []blockDisk
	for {
		disks = blockDisks()
		if len(disks) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(disks) == 0 {
		fatal("this VM has no visor agent disk attached, so its agent cannot start")
	}
	var looked []string
	for _, disk := range disks {
		device := "/dev/" + disk.name
		looked = append(looked, disk.name)
		labelled := disk.label == agentDiskLabel
		data := "noload"
		if labelled {
			data = ""
		}
		if err := syscall.Mount(device, agentDiskMount, "ext4", syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV, data); err != nil {
			if labelled {
				fatal("could not mount the agent disk %s at %s: %v", device, agentDiskMount, err)
			}
			continue
		}
		if agent, found := singleAgent(agentDiskMount); found {
			return agent
		}
		if labelled {
			fatal("the agent disk %s holds no single visor-agent", device)
		}
		syscall.Unmount(agentDiskMount, 0)
	}
	fatal("no attached disk holds a single visor-agent (looked at %s)", strings.Join(looked, ", "))
	return ""
}
