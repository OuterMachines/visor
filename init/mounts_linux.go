package main

import (
	"errors"
	"os"
	"strings"
	"syscall"
)

type systemMount struct {
	target string
	source string
	kind   string
	flags  uintptr
	data   []string
	mode   os.FileMode
	needed bool
}

func mountedKinds() map[string]string {
	content, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return map[string]string{}
	}
	kinds := map[string]string{}
	for line := range strings.SplitSeq(string(content), "\n") {
		before, after, found := strings.Cut(line, " - ")
		if !found {
			continue
		}
		fields := strings.Fields(before)
		tail := strings.Fields(after)
		if len(fields) < 5 || len(tail) < 1 {
			continue
		}
		kinds[unescapeMountPath(fields[4])] = tail[0]
	}
	return kinds
}

func unescapeMountPath(value string) string {
	if !strings.Contains(value, "\\") {
		return value
	}
	var built strings.Builder
	for index := 0; index < len(value); index++ {
		if value[index] == '\\' && index+3 < len(value) {
			code := 0
			valid := true
			for _, digit := range value[index+1 : index+4] {
				if digit < '0' || digit > '7' {
					valid = false
					break
				}
				code = code*8 + int(digit-'0')
			}
			if valid {
				built.WriteByte(byte(code))
				index += 3
				continue
			}
		}
		built.WriteByte(value[index])
	}
	return built.String()
}

func mountOne(entry systemMount, kinds map[string]string) error {
	if kinds[entry.target] == entry.kind {
		return nil
	}
	if err := os.MkdirAll(entry.target, entry.mode); err != nil {
		return err
	}
	var last error
	for _, data := range entry.data {
		last = syscall.Mount(entry.source, entry.target, entry.kind, entry.flags, data)
		if last == nil {
			return nil
		}
		if !errors.Is(last, syscall.EINVAL) {
			return last
		}
	}
	return last
}

func mountSystem() {
	const hardened = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC
	if _, err := os.Stat("/proc/self/mountinfo"); err != nil {
		os.MkdirAll("/proc", 0o555)
		if err := syscall.Mount("proc", "/proc", "proc", hardened, ""); err != nil {
			fatal("could not mount /proc: %v", err)
		}
	}
	early := []systemMount{
		{target: "/sys", source: "sysfs", kind: "sysfs", flags: hardened, data: []string{""}, mode: 0o555, needed: true},
		{target: "/dev", source: "devtmpfs", kind: "devtmpfs", flags: syscall.MS_NOSUID, data: []string{"mode=0755"}, mode: 0o755, needed: true},
	}
	for _, entry := range early {
		if err := mountOne(entry, mountedKinds()); err != nil {
			fatal("could not mount %s: %v", entry.target, err)
		}
	}
	for name, target := range map[string]string{"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		link := "/dev/" + name
		if _, err := os.Lstat(link); err != nil {
			os.Symlink(target, link)
		}
	}
	makeRootWritable()
	later := []systemMount{
		{target: "/dev/pts", source: "devpts", kind: "devpts", flags: syscall.MS_NOSUID | syscall.MS_NOEXEC, data: []string{"gid=5,mode=0620,ptmxmode=0666"}, mode: 0o755, needed: true},
		{target: "/dev/shm", source: "shm", kind: "tmpfs", flags: syscall.MS_NOSUID | syscall.MS_NODEV, data: []string{"mode=1777"}, mode: 0o755, needed: true},
		{target: "/run", source: "tmpfs", kind: "tmpfs", flags: syscall.MS_NOSUID | syscall.MS_NODEV, data: []string{"mode=0755"}, mode: 0o755, needed: true},
		{target: "/tmp", source: "tmpfs", kind: "tmpfs", flags: syscall.MS_NOSUID | syscall.MS_NODEV, data: []string{"mode=1777"}, mode: 0o755, needed: true},
		{target: "/sys/fs/cgroup", source: "cgroup2", kind: "cgroup2", flags: hardened, data: []string{"nsdelegate,memory_recursiveprot", "nsdelegate", ""}, mode: 0o555, needed: false},
	}
	for _, entry := range later {
		if err := mountOne(entry, mountedKinds()); err != nil {
			if entry.needed {
				fatal("could not mount %s: %v", entry.target, err)
			}
			say("could not mount %s, going on without it: %v", entry.target, err)
		}
	}
	if _, err := os.Lstat("/dev/ptmx"); err != nil {
		os.Symlink("pts/ptmx", "/dev/ptmx")
	}
	if err := os.MkdirAll(agentStateFolder, 0o700); err != nil {
		fatal("could not make %s: %v", agentStateFolder, err)
	}
	if err := os.Chmod(agentStateFolder, 0o700); err != nil {
		fatal("could not make %s private: %v", agentStateFolder, err)
	}
}

func makeRootWritable() {
	var status syscall.Statfs_t
	if err := syscall.Statfs("/", &status); err != nil {
		fatal("could not read the root disk's state: %v", err)
	}
	const mountedReadOnly = 0x1
	if status.Flags&mountedReadOnly == 0 {
		return
	}
	if err := syscall.Mount("", "/", "", syscall.MS_REMOUNT, ""); err != nil {
		fatal("could not make the root disk writable: %v", err)
	}
}
