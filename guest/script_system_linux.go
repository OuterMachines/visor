package visor

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	guestRootHome      = "/root"
	scriptShellPath    = "/usr/bin/bash"
	defaultSetupFolder = "/run/visor-setup"
)

func scriptProcessStartTime(pid int) (uint64, error) {
	entry, err := procEntry(pid)
	if err != nil {
		return 0, err
	}
	return entry.startTime, nil
}

func scriptProcesses() ([]execScriptProcessEntry, error) {
	names, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	entries := []execScriptProcessEntry{}
	for _, name := range names {
		pid, err := strconv.Atoi(name.Name())
		if err != nil || pid <= 0 {
			continue
		}
		entry, err := procEntry(pid)
		if err != nil {
			continue
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func procEntry(pid int) (execScriptProcessEntry, error) {
	contents, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return execScriptProcessEntry{}, err
	}
	return parseProcStat(pid, string(contents))
}

func parseProcStat(pid int, contents string) (execScriptProcessEntry, error) {
	closing := strings.LastIndexByte(contents, ')')
	if closing < 0 || closing+2 > len(contents) {
		return execScriptProcessEntry{}, errScriptRefused
	}
	fields := strings.Fields(contents[closing+2:])
	if len(fields) < 20 {
		return execScriptProcessEntry{}, errScriptRefused
	}
	flags, err := strconv.ParseUint(fields[6], 10, 64)
	if err != nil {
		return execScriptProcessEntry{}, errScriptRefused
	}
	startTime, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return execScriptProcessEntry{}, errScriptRefused
	}
	return execScriptProcessEntry{pid: pid, startTime: startTime, flags: flags, zombie: fields[0] == "Z" || fields[0] == "X"}, nil
}
