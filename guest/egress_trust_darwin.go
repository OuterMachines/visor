package visor

import "os/exec"

const (
	defaultEgressAnchor            = ""
	execEgressSystemBundlePath     = "/etc/ssl/cert.pem"
	execEgressSystemBundleReadOnly = true
)

func prepareEgressServiceAddress(address string) error {
	return exec.Command("/sbin/ifconfig", "lo0", "alias", address, "up").Run()
}
