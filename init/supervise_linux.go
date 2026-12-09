package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const (
	agentStopGrace  = 10 * time.Second
	othersStopGrace = 3 * time.Second
	reapPause       = 20 * time.Millisecond
)

func agentStreams() []*os.File {
	if console, err := os.OpenFile("/dev/console", os.O_RDWR|syscall.O_NOCTTY, 0); err == nil {
		return []*os.File{console, console, console}
	}
	empty, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		fatal("could not open %s for the agent: %v", os.DevNull, err)
	}
	return []*os.File{empty, empty, empty}
}

func agentEnvironment(configured bool) []string {
	environment := os.Environ()
	if configured {
		environment = append(environment, imageConfigName+"="+imageConfigPath)
	}
	return environment
}

func supervise(agent string, configured bool) {
	signals := make(chan os.Signal, 64)
	signal.Notify(signals, syscall.SIGCHLD, syscall.SIGTERM, syscall.SIGINT, syscall.SIGPWR)
	streams := agentStreams()
	process, err := os.StartProcess(agent, []string{
		agent,
		"--state-path", agentStatePath,
		"--max-frame-bytes", agentMaxFrameBytes,
		"--attached-root", filepath.Dir(filepath.Dir(agent)),
	}, &os.ProcAttr{Dir: "/", Env: agentEnvironment(configured), Files: streams})
	if err != nil {
		fatal("could not start %s: %v", agent, err)
	}
	streams[0].Close()
	agentID := process.Pid
	asked := false
	var grace <-chan time.Time
	for {
		if exited, status := reap(agentID); exited {
			shutDown(asked, status)
		}
		select {
		case received := <-signals:
			if received == syscall.SIGCHLD {
				continue
			}
			forward := received.(syscall.Signal)
			if forward == syscall.SIGPWR {
				forward = syscall.SIGTERM
			}
			syscall.Kill(agentID, forward)
			asked = true
			if grace == nil {
				grace = time.After(agentStopGrace)
			}
		case <-grace:
			syscall.Kill(agentID, syscall.SIGKILL)
		}
	}
}

func reap(agentID int) (bool, syscall.WaitStatus) {
	exited := false
	var agentStatus syscall.WaitStatus
	for {
		var status syscall.WaitStatus
		reaped, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || reaped <= 0 {
			return exited, agentStatus
		}
		if reaped == agentID {
			exited = true
			agentStatus = status
		}
	}
}

func describeExit(status syscall.WaitStatus) string {
	if status.Signaled() {
		return fmt.Sprintf("signal %s", status.Signal())
	}
	return fmt.Sprintf("exit %d", status.ExitStatus())
}

func reapAll(grace time.Duration) bool {
	deadline := time.Now().Add(grace)
	for {
		var status syscall.WaitStatus
		reaped, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.ECHILD) {
			return true
		}
		if reaped > 0 || errors.Is(err, syscall.EINTR) {
			continue
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(reapPause)
	}
}

func shutDown(asked bool, status syscall.WaitStatus) {
	if !asked {
		say("the agent stopped (%s); powering off", describeExit(status))
	}
	syscall.Kill(-1, syscall.SIGTERM)
	if !reapAll(othersStopGrace) {
		syscall.Kill(-1, syscall.SIGKILL)
		reapAll(othersStopGrace)
	}
	syscall.Sync()
	syscall.Unmount(agentDiskMount, syscall.MNT_DETACH)
	syscall.Mount("", "/", "", syscall.MS_REMOUNT|syscall.MS_RDONLY, "")
	powerOff()
}
