package main

import (
	"fmt"
	"os"
	"syscall"
)

const (
	agentStatePath     = "/var/lib/visor/agent-fence.json"
	agentStateFolder   = "/var/lib/visor"
	agentDiskMount     = "/usr/lib/visor/agent-disk"
	agentMaxFrameBytes = "1048576"
	imageConfigPath    = "/etc/visor/image.json"
	imageConfigName    = "VISOR_IMAGE_CONFIG"
	searchPath         = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "reseed" {
		os.Exit(reseed(os.Args[2]))
	}
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "visor-init: runs only as the VM's first process")
		os.Exit(2)
	}
	os.Setenv("PATH", searchPath)
	os.Setenv("LANG", "C.UTF-8")
	syscall.Umask(0o022)
	mountSystem()
	syscall.Reboot(syscall.LINUX_REBOOT_CMD_CAD_OFF)
	loadModules()
	setHostname()
	if err := setLinkUp("lo"); err != nil {
		fatal("could not bring the loopback interface up: %v", err)
	}
	commandLine := readCommandLine()
	if commandLine["visor.net"] == "dhcp" {
		startDHCP()
	} else {
		writeKernelResolvers()
	}
	configured := readImageConfig()
	agent := mountAgentDisk()
	supervise(agent, configured)
}
