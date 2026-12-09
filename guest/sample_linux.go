package visor

import (
	"os"
	"strconv"
	"strings"
)

const linuxClockTicksPerSecond = 100

func sampleProcess(pid int) (int64, int64, error) {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, 0, errProcessRefused
	}
	closing := strings.LastIndexByte(string(stat), ')')
	if closing < 0 {
		return 0, 0, errProcessRefused
	}
	fields := strings.Fields(string(stat)[closing+1:])
	if len(fields) < 22 {
		return 0, 0, errProcessRefused
	}
	user, userErr := strconv.ParseInt(fields[11], 10, 64)
	system, systemErr := strconv.ParseInt(fields[12], 10, 64)
	pages, pagesErr := strconv.ParseInt(fields[21], 10, 64)
	if userErr != nil || systemErr != nil || pagesErr != nil {
		return 0, 0, errProcessRefused
	}
	return pages * int64(os.Getpagesize()), (user + system) * 1000 / linuxClockTicksPerSecond, nil
}
