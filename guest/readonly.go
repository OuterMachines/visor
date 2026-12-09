package visor

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const readOnlyRefusedCode = 126

func readOnlyRefused(reason string) int {
	fmt.Fprintf(os.Stderr, "The command was not run read-only: %s.\n", reason)
	return readOnlyRefusedCode
}

func readOnlyExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exited *exec.ExitError
	if errors.As(err, &exited) {
		if status, ok := exited.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
		return exited.ExitCode()
	}
	return readOnlyRefused("it could not start")
}
