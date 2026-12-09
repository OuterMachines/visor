package visor

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const orphanReapTries = 30
const orphanReapEvery = 100 * time.Millisecond

func reapOrphansOf(group int) {
	if os.Getpid() != 1 {
		return
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if err != nil {
			continue
		}
		closing := strings.LastIndexByte(string(stat), ')')
		if closing < 0 {
			continue
		}
		fields := strings.Fields(string(stat)[closing+1:])
		if len(fields) < 3 || fields[0] != "Z" || fields[1] != "1" || fields[2] != strconv.Itoa(group) {
			continue
		}
		var status syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
	}
}

func reapKilled(group int) {
	if os.Getpid() != 1 {
		return
	}
	go func() {
		for try := 0; try < orphanReapTries; try++ {
			time.Sleep(orphanReapEvery)
			reapOrphansOf(group)
			if syscall.Kill(-group, 0) != nil {
				return
			}
		}
	}()
}
