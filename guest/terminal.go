package visor

import (
	"encoding/json"
	"math"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const processTerminalCapability = "visor.process-tty.v1"

const maximumTerminalNameBytes = 64

type ProcessTerminal struct {
	Columns uint16 `json:"columns"`
	Rows    uint16 `json:"rows"`
	Term    string `json:"term,omitempty"`
}

type terminalWindow struct {
	rows    uint16
	columns uint16
	xPixels uint16
	yPixels uint16
}

type terminalInput struct {
	file *os.File
}

func (input terminalInput) Write(source []byte) (int, error) {
	return input.file.Write(source)
}

func (input terminalInput) Close() error {
	return nil
}

func decodeProcessTerminal(raw json.RawMessage) (ProcessTerminal, error) {
	fields, err := decodeStrictObject(raw)
	if err != nil {
		return ProcessTerminal{}, errInvalidFrame
	}
	keys := []string{"columns", "rows"}
	if _, present := fields["term"]; present {
		keys = append(keys, "term")
	}
	if !exactKeys(fields, keys...) {
		return ProcessTerminal{}, errInvalidFrame
	}
	columns, err := decodeTerminalSide(fields["columns"])
	if err != nil {
		return ProcessTerminal{}, err
	}
	rows, err := decodeTerminalSide(fields["rows"])
	if err != nil {
		return ProcessTerminal{}, err
	}
	terminal := ProcessTerminal{Columns: columns, Rows: rows}
	if raw, present := fields["term"]; present {
		name, err := decodeString(raw)
		if err != nil || !validTerminalName(name) {
			return ProcessTerminal{}, errInvalidFrame
		}
		terminal.Term = name
	}
	return terminal, nil
}

func decodeTerminalSide(raw json.RawMessage) (uint16, error) {
	var value uint64
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil || value == 0 || value > math.MaxUint16 {
		return 0, errInvalidFrame
	}
	return uint16(value), nil
}

func validTerminalName(name string) bool {
	if name == "" || len(name) > maximumTerminalNameBytes {
		return false
	}
	for _, character := range []byte(name) {
		switch {
		case character >= 'a' && character <= 'z', character >= 'A' && character <= 'Z', character >= '0' && character <= '9':
		case character == '-' || character == '.' || character == '_' || character == '+':
		default:
			return false
		}
	}
	return true
}

func terminalControl(file *os.File, request uintptr, argument unsafe.Pointer) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	if err := raw.Control(func(descriptor uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, descriptor, request, uintptr(argument))
	}); err != nil {
		return err
	}
	runtime.KeepAlive(argument)
	if errno != 0 {
		return errno
	}
	return nil
}

func resizeTerminal(file *os.File, columns uint16, rows uint16) error {
	window := terminalWindow{rows: rows, columns: columns}
	return terminalControl(file, syscall.TIOCSWINSZ, unsafe.Pointer(&window))
}

func openProcessTerminal(terminal ProcessTerminal) (*processOutputPipes, error) {
	controller, follower, err := openPseudoTerminal()
	if err != nil {
		return nil, err
	}
	if err := resizeTerminal(controller, terminal.Columns, terminal.Rows); err != nil {
		_ = controller.Close()
		_ = follower.Close()
		return nil, err
	}
	stderrRead, stderrWrite, err := os.Pipe()
	if err != nil {
		_ = controller.Close()
		_ = follower.Close()
		return nil, err
	}
	return &processOutputPipes{stdoutRead: controller, stdoutWrite: follower, stderrRead: stderrRead, stderrWrite: stderrWrite}, nil
}

func (process *Process) resizeTerminal(columns uint16, rows uint16) error {
	if process.terminal == nil {
		return errProcessRefused
	}
	select {
	case <-process.done:
		return errProcessRefused
	default:
	}
	if resizeTerminal(process.terminal, columns, rows) != nil {
		return errProcessRefused
	}
	return nil
}
