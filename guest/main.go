package visor

import (
	"fmt"
	"os"
	"path/filepath"
)

const defaultName = "visor-agent"

const defaultUsage = "usage: visor-agent --state-path <absolute-path> --max-frame-bytes <bytes> [--attached-root <absolute-path>] (in a VM whose host names its dial port)\n       visor-agent read-only -- <absolute-executable> [arguments]..."

func Main(arguments []string, extension *Extension) int {
	usage := defaultUsage
	useNames(extension)
	if extension != nil {
		failureCodes = extension.FailureCodes
		if extension.Usage != "" {
			usage = extension.Usage
		}
		if extension.Tool != nil && len(arguments) > 0 {
			if code, ran := extension.Tool(filepath.Base(arguments[0]), arguments[1:]); ran {
				return code
			}
		}
	}
	if len(arguments) == 2 && arguments[1] == "--help" {
		fmt.Fprintln(os.Stdout, usage)
		return 0
	}
	if len(arguments) > 1 && arguments[1] == "read-only" {
		return runReadOnly(arguments[2:], usage)
	}
	if len(arguments) > 1 && extension != nil {
		if run, registered := extension.Subcommands[arguments[1]]; registered {
			return run(arguments[2:])
		}
	}
	if err := runVsock(arguments, extension); err != nil {
		fmt.Fprintf(os.Stderr, "%s:%s\n", agentNames.Log, failureCode(err))
		return 1
	}
	return 0
}
