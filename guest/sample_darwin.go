package visor

import (
	"os/exec"
	"strconv"
	"strings"
)

func sampleProcess(pid int) (int64, int64, error) {
	command := exec.Command("/bin/ps", "-o", "rss=,time=", "-p", strconv.Itoa(pid))
	command.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	output, err := command.Output()
	if err != nil {
		return 0, 0, errProcessRefused
	}
	fields := strings.Fields(string(output))
	if len(fields) != 2 {
		return 0, 0, errProcessRefused
	}
	rssKiB, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || rssKiB < 0 {
		return 0, 0, errProcessRefused
	}
	cpu, err := processorTime(fields[1])
	if err != nil {
		return 0, 0, err
	}
	return rssKiB * 1024, cpu, nil
}

func processorTime(value string) (int64, error) {
	days := int64(0)
	if before, after, found := strings.Cut(value, "-"); found {
		parsed, err := strconv.ParseInt(before, 10, 64)
		if err != nil || parsed < 0 {
			return 0, errProcessRefused
		}
		days, value = parsed, after
	}
	clock := strings.Split(value, ":")
	if len(clock) < 2 || len(clock) > 3 {
		return 0, errProcessRefused
	}
	hours := int64(0)
	if len(clock) == 3 {
		parsed, err := strconv.ParseInt(clock[0], 10, 64)
		if err != nil || parsed < 0 {
			return 0, errProcessRefused
		}
		hours = parsed
	}
	minutes, err := strconv.ParseInt(clock[len(clock)-2], 10, 64)
	if err != nil || minutes < 0 {
		return 0, errProcessRefused
	}
	seconds, err := strconv.ParseFloat(clock[len(clock)-1], 64)
	if err != nil || seconds < 0 {
		return 0, errProcessRefused
	}
	return ((days*24+hours)*60+minutes)*60_000 + int64(seconds*1000+0.5), nil
}
