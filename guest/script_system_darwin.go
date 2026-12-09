package visor

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	guestRootHome      = "/var/root"
	scriptShellPath    = "/bin/bash"
	defaultSetupFolder = "/private/var/run/visor-setup"
)

type darwinProcess struct {
	pid     int
	parent  int
	zombie  bool
	started uint64
}

func listDarwinProcesses() ([]darwinProcess, error) {
	command := exec.Command("/bin/ps", "-axww", "-o", "pid=,ppid=,stat=,lstart=")
	command.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C", "TZ=UTC"}
	output, err := command.Output()
	if err != nil {
		return nil, errScriptRefused
	}
	processes := []darwinProcess{}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 8 {
			continue
		}
		pid, pidErr := strconv.Atoi(fields[0])
		parent, parentErr := strconv.Atoi(fields[1])
		started, startedErr := time.Parse(time.ANSIC, strings.Join(fields[3:], " "))
		if pidErr != nil || parentErr != nil || startedErr != nil || started.Unix() < 0 {
			continue
		}
		processes = append(processes, darwinProcess{
			pid:     pid,
			parent:  parent,
			zombie:  strings.HasPrefix(fields[2], "Z"),
			started: uint64(started.Unix()),
		})
	}
	return processes, nil
}

func scriptProcessStartTime(pid int) (uint64, error) {
	processes, err := listDarwinProcesses()
	if err != nil {
		return 0, err
	}
	for _, process := range processes {
		if process.pid == pid {
			return process.started, nil
		}
	}
	return 0, errScriptRefused
}

func scriptProcesses() ([]execScriptProcessEntry, error) {
	processes, err := listDarwinProcesses()
	if err != nil {
		return nil, err
	}
	parents := make(map[int]int, len(processes))
	for _, process := range processes {
		parents[process.pid] = process.parent
	}
	self := os.Getpid()
	descends := func(pid int) bool {
		for current, hops := pid, 0; current > 1 && hops < len(processes); hops++ {
			parent, known := parents[current]
			if !known {
				return false
			}
			if parent == self {
				return true
			}
			current = parent
		}
		return false
	}
	entries := []execScriptProcessEntry{}
	for _, process := range processes {
		if descends(process.pid) {
			entries = append(entries, execScriptProcessEntry{pid: process.pid, startTime: process.started, zombie: process.zombie})
		}
	}
	return entries, nil
}
