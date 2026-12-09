package main

import (
	"bufio"
	"io"
	"os"
	"strings"
	"syscall"
)

const (
	resolversPath      = "/etc/resolv.conf"
	resolversFolder    = "/etc"
	resolversStaging   = ".resolv.conf.visor-*"
	resolversReadBytes = 65_536
)

func resolversUsable() bool {
	var named syscall.Stat_t
	if err := syscall.Stat(resolversPath, &named); err != nil || named.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return false
	}
	file, err := os.OpenFile(resolversPath, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return false
	}
	defer file.Close()
	var opened syscall.Stat_t
	if err := syscall.Fstat(int(file.Fd()), &opened); err != nil || opened.Mode&syscall.S_IFMT != syscall.S_IFREG || opened.Dev != named.Dev || opened.Ino != named.Ino {
		return false
	}
	scanner := bufio.NewScanner(io.LimitReader(file, resolversReadBytes))
	for scanner.Scan() {
		if strings.HasPrefix(strings.TrimSpace(scanner.Text()), "nameserver ") {
			return true
		}
	}
	return false
}

func hasControlCharacter(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

func replaceResolvers(content string) {
	file, err := os.CreateTemp(resolversFolder, resolversStaging)
	if err != nil {
		say("could not write the resolvers: %v", err)
		return
	}
	staged := file.Name()
	_, writeErr := file.WriteString(content)
	modeErr := file.Chmod(0o644)
	closeErr := file.Close()
	if writeErr != nil || modeErr != nil || closeErr != nil {
		os.Remove(staged)
		say("could not write the resolvers: %v %v %v", writeErr, modeErr, closeErr)
		return
	}
	if information, err := os.Lstat(resolversPath); err == nil && information.IsDir() {
		if err := os.RemoveAll(resolversPath); err != nil {
			os.Remove(staged)
			say("could not replace the folder at %s: %v", resolversPath, err)
			return
		}
	}
	if err := os.Rename(staged, resolversPath); err != nil {
		os.Remove(staged)
		say("could not write the resolvers: %v", err)
	}
}
