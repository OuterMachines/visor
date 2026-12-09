package visor

import (
	"context"
	"encoding/json"
	"os"
)

type Extension struct {
	Name         string
	Usage        string
	Actions      map[string]Action
	Spawn        SpawnHook
	Subcommands  map[string]func(arguments []string) int
	Tool         func(name string, arguments []string) (int, bool)
	Guest        func(server *Server) LinkHooks
	FailureCodes []ErrorCode
	Names        Names
}

type Action struct {
	Fenced bool
	Run    func(server *Server)
}

type ErrorCode struct {
	Err  error
	Code string
}

type SpawnHook interface {
	Claim(fields map[string]json.RawMessage) (keys []string, launches bool, err error)
	Decode(payload []byte, request *ProcessRequest) bool
	Await(server *Server, request *ProcessRequest) error
	Prepare(request *ProcessRequest, egressEnvironment []string) (Prepared, error)
	Launch(running func(processID string) *Process, request *ProcessRequest, egressEnvironment []string) (*Launch, error)
}

type Prepared struct {
	Environment []string
	ExtraFiles  []*os.File
	Data        any
	Started     func(process *Process)
	Exited      func(exitCode int, exitSignal string)
	Abort       func()
}

type Launch struct {
	PID         int
	Group       ProcessGroup
	KeepsJobs   bool
	Stdin       *os.File
	StdoutRead  *os.File
	StdoutWrite *os.File
	StderrRead  *os.File
	StderrWrite *os.File
	Control     *os.File
	Wait        func(ctx context.Context) (exitCode int, exitSignal string)
}

type LinkHooks struct {
	Hello        func() map[string]any
	Resume       func(fields map[string]any)
	Capabilities []string
	Welcomed     func(fields map[string]json.RawMessage)
	Answer       func(kind string, fields map[string]json.RawMessage) (bool, error)
	Retry        func(err error) (bool, error)
	Control      func(kind string, fields map[string]json.RawMessage, send func(any) error)
	Connected    func(connected bool)
}

var failureCodes []ErrorCode

func (extension *Extension) action(name string) (Action, bool) {
	if extension == nil || coreAction(name) {
		return Action{}, false
	}
	action, registered := extension.Actions[name]
	return action, registered
}

func (extension *Extension) spawnHook() SpawnHook {
	if extension == nil {
		return nil
	}
	return extension.Spawn
}

func (extension *Extension) name() string {
	if extension == nil || extension.Name == "" {
		return defaultName
	}
	return extension.Name
}

func (prepared Prepared) abort() {
	if prepared.Abort != nil {
		prepared.Abort()
	}
}

func closeFiles(files []*os.File) {
	for _, file := range files {
		if file != nil {
			_ = file.Close()
		}
	}
}
