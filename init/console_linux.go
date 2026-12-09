package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
)

func say(format string, arguments ...any) {
	line := "visor-init: " + fmt.Sprintf(format, arguments...) + "\n"
	console, err := os.OpenFile("/dev/console", os.O_WRONLY|syscall.O_NOCTTY, 0)
	if err != nil {
		os.Stderr.WriteString(line)
		return
	}
	console.WriteString(line)
	console.Close()
}

func fatal(format string, arguments ...any) {
	say(format, arguments...)
	powerOff()
}

func powerOff() {
	syscall.Sync()
	command := syscall.LINUX_REBOOT_CMD_POWER_OFF
	if runtime.GOARCH == "amd64" {
		command = syscall.LINUX_REBOOT_CMD_RESTART
	}
	if err := syscall.Reboot(command); err != nil {
		say("could not power off: %v", err)
	}
	for {
		time.Sleep(time.Hour)
	}
}
