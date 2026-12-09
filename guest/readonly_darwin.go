package visor

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const readOnlySandboxExecutable = "/usr/bin/sandbox-exec"

const readOnlySandboxProfile = `(version 1) (deny default) (allow sysctl-read) (deny process-info-pidinfo process-info-pidfdinfo process-info-pidfileportinfo process-info-rusage process-info-ledger) (allow process-info-pidinfo process-info-pidfdinfo process-info-pidfileportinfo process-info-rusage process-info-ledger (target same-sandbox)) (allow process-info-pidinfo (require-all (signing-identifier "com.apple.nohup") (process-attribute is-platform-binary))) (deny sysctl-read (sysctl-name-prefix "kern.proc.") (sysctl-name-regex #"^kern\.procargs")) (allow process-exec (subpath "/")) (allow file-map-executable (subpath "/") (literal "/")) (allow process-fork) (allow signal (target same-sandbox)) (allow network*) (deny file-write*) (allow file-write* (literal "/dev/null")) (allow file-read* (subpath "/") (literal "/") (literal "/dev/null")) (allow file-read-metadata (literal "/")) (allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo")) (allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2))) (allow mach-lookup (global-name "com.apple.bsd.dirhelper") (global-name "com.apple.system.opendirectoryd.membership") (global-name "com.apple.SecurityServer") (global-name "com.apple.networkd") (global-name "com.apple.ocspd") (global-name "com.apple.trustd.agent") (global-name "com.apple.TrustEvaluationAgent") (global-name "com.apple.SystemConfiguration.DNSConfiguration") (global-name "com.apple.SystemConfiguration.configd"))`

func runReadOnly(arguments []string, usage string) int {
	if len(arguments) < 2 || arguments[0] != "--" || !filepath.IsAbs(arguments[1]) {
		fmt.Fprintln(os.Stderr, usage)
		return readOnlyRefusedCode
	}
	err := syscall.Exec(
		readOnlySandboxExecutable,
		append([]string{readOnlySandboxExecutable, "-p", readOnlySandboxProfile}, arguments[1:]...),
		os.Environ(),
	)
	return readOnlyRefused(fmt.Sprintf("the sandbox could not start: %v", err))
}
