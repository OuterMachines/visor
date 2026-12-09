package main

import (
	"bufio"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

var guestModules = []string{"vmw_vsock_virtio_transport", "overlay", "virtio_net"}

func loadModules() {
	if _, err := os.Stat("/proc/modules"); err != nil {
		return
	}
	program, err := exec.LookPath("modprobe")
	if err != nil {
		return
	}
	for _, module := range guestModules {
		command := exec.Command(program, "-q", module)
		command.Env = []string{"PATH=" + searchPath}
		command.Run()
	}
}

func setHostname() {
	name := "visor"
	if content, err := os.ReadFile("/etc/hostname"); err == nil {
		first, _, _ := strings.Cut(string(content), "\n")
		first = strings.TrimSpace(first)
		if validHostname(first) {
			name = first
		}
	}
	if err := syscall.Sethostname([]byte(name)); err != nil {
		fatal("could not set the hostname %s: %v", name, err)
	}
}

func validHostname(name string) bool {
	if name == "" || len(name) > 64 || name[0] == '-' || name[0] == '.' {
		return false
	}
	for _, character := range name {
		letter := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
		digit := character >= '0' && character <= '9'
		if !letter && !digit && character != '-' && character != '.' {
			return false
		}
	}
	return true
}

func readCommandLine() map[string]string {
	values := map[string]string{}
	content, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return values
	}
	for _, field := range strings.Fields(string(content)) {
		name, value, _ := strings.Cut(field, "=")
		values[name] = value
	}
	return values
}

func writeKernelResolvers() {
	if resolversUsable() {
		return
	}
	file, err := os.Open("/proc/net/pnp")
	if err != nil {
		return
	}
	defer file.Close()
	var content strings.Builder
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "nameserver ") || strings.HasPrefix(line, "domain ") || strings.HasPrefix(line, "search ") {
			if !hasControlCharacter(line) {
				content.WriteString(line + "\n")
			}
		}
	}
	if !strings.Contains(content.String(), "nameserver ") {
		return
	}
	replaceResolvers(content.String())
}
