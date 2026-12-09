package visor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os/exec"
	"time"
)

const (
	maximumRunArguments     = 64
	maximumRunArgumentBytes = 4096
	maximumRunTimeoutMs     = uint64(120_000)
	maximumRunOutputBytes   = uint64(32_768)
	runResponseOverhead     = 512
)

var errRunRefused = errors.New("exec_refused")

type execRun struct {
	Protocol       string   `json:"protocol"`
	CommandID      string   `json:"commandId"`
	LeaseID        string   `json:"leaseId"`
	Epoch          uint64   `json:"epoch"`
	Argv           []string `json:"argv"`
	TimeoutMs      uint64   `json:"timeoutMs"`
	MaxOutputBytes uint64   `json:"maxOutputBytes"`
}

type execRunResponse struct {
	Protocol    string `json:"protocol"`
	CommandID   string `json:"commandId"`
	LeaseID     string `json:"leaseId"`
	Epoch       uint64 `json:"epoch"`
	Disposition string `json:"disposition"`
	ExitCode    int    `json:"exitCode"`
	Stdout      string `json:"stdout"`
	Stderr      string `json:"stderr"`
	Truncated   bool   `json:"truncated"`
}

type boundedBuffer struct {
	limit     int
	buffer    bytes.Buffer
	truncated bool
}

func (bounded *boundedBuffer) Write(source []byte) (int, error) {
	remaining := bounded.limit - bounded.buffer.Len()
	if remaining <= 0 {
		bounded.truncated = true
		return len(source), nil
	}
	if len(source) > remaining {
		bounded.truncated = true
		bounded.buffer.Write(source[:remaining])
		return len(source), nil
	}
	bounded.buffer.Write(source)
	return len(source), nil
}

var execRunEnvironment = []string{
	"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	"HOME=" + guestRootHome,
	"LANG=C.UTF-8",
}

func decodeRun(fields map[string]json.RawMessage) (execRun, error) {
	if !exactKeys(fields, "protocol", "commandId", "leaseId", "epoch", "argv", "timeoutMs", "maxOutputBytes") {
		return execRun{}, errInvalidFrame
	}
	protocol, err := decodeString(fields["protocol"])
	if err != nil || protocol != "visor.exec.v1" {
		return execRun{}, errInvalidFrame
	}
	commandID, err := decodeReference(fields["commandId"])
	if err != nil {
		return execRun{}, err
	}
	leaseID, err := decodeReference(fields["leaseId"])
	if err != nil {
		return execRun{}, err
	}
	epoch, err := decodeEpoch(fields["epoch"])
	if err != nil {
		return execRun{}, err
	}
	argv, err := decodeArgv(fields["argv"])
	if err != nil {
		return execRun{}, err
	}
	timeoutMs, err := decodeEpoch(fields["timeoutMs"])
	if err != nil || timeoutMs == 0 || timeoutMs > maximumRunTimeoutMs {
		return execRun{}, errInvalidFrame
	}
	maxOutputBytes, err := decodeEpoch(fields["maxOutputBytes"])
	if err != nil || maxOutputBytes == 0 || maxOutputBytes > maximumRunOutputBytes {
		return execRun{}, errInvalidFrame
	}
	return execRun{
		Protocol:       protocol,
		CommandID:      commandID,
		LeaseID:        leaseID,
		Epoch:          epoch,
		Argv:           argv,
		TimeoutMs:      timeoutMs,
		MaxOutputBytes: maxOutputBytes,
	}, nil
}

func decodeArgv(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, errInvalidFrame
	}
	var argv []string
	if err := json.Unmarshal(raw, &argv); err != nil {
		return nil, errInvalidFrame
	}
	if len(argv) == 0 || len(argv) > maximumRunArguments {
		return nil, errInvalidFrame
	}
	for index, argument := range argv {
		if len(argument) > maximumRunArgumentBytes {
			return nil, errInvalidFrame
		}
		if index == 0 && argument == "" {
			return nil, errInvalidFrame
		}
		for _, character := range argument {
			if character == 0 {
				return nil, errInvalidFrame
			}
		}
	}
	return argv, nil
}

func (server *Server) executeRunCommand(parent context.Context, request execRun, maxFrameBytes uint32) (execRunResponse, error) {
	authorized, err := server.authorize(execCommand{
		Protocol:  "visor.command.v1",
		CommandID: request.CommandID,
		LeaseID:   request.LeaseID,
		Epoch:     request.Epoch,
	})
	if err != nil {
		return execRunResponse{}, err
	}
	outputLimit := int(request.MaxOutputBytes)
	if uint64(base64.StdEncoding.EncodedLen(outputLimit)*2+runResponseOverhead) > uint64(maxFrameBytes) {
		return execRunResponse{}, errFrameTooLarge
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(request.TimeoutMs)*time.Millisecond)
	defer cancel()
	command := exec.CommandContext(ctx, request.Argv[0], request.Argv[1:]...)
	command.Env = execRunEnvironment
	command.Dir = "/"
	stdout := &boundedBuffer{limit: outputLimit}
	stderr := &boundedBuffer{limit: outputLimit}
	command.Stdout = stdout
	command.Stderr = stderr
	command.WaitDelay = time.Second
	runErr := command.Run()
	disposition := "completed"
	exitCode := 0
	if runErr != nil {
		var exitError *exec.ExitError
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			disposition = "timed_out"
			exitCode = -1
		case errors.As(runErr, &exitError):
			exitCode = exitError.ExitCode()
			if exitCode < 0 {
				exitCode = -1
			}
		default:
			return execRunResponse{}, errRunRefused
		}
	}
	return execRunResponse{
		Protocol:    "visor.exec-response.v1",
		CommandID:   authorized.CommandID,
		LeaseID:     authorized.LeaseID,
		Epoch:       authorized.Epoch,
		Disposition: disposition,
		ExitCode:    exitCode,
		Stdout:      base64.StdEncoding.EncodeToString(stdout.buffer.Bytes()),
		Stderr:      base64.StdEncoding.EncodeToString(stderr.buffer.Bytes()),
		Truncated:   stdout.truncated || stderr.truncated,
	}, nil
}
