package visor

const (
	defaultEgressAnchor            = "/usr/local/share/ca-certificates/visor-egress.crt"
	execEgressSystemBundlePath     = "/etc/ssl/certs/ca-certificates.crt"
	execEgressSystemBundleReadOnly = false
)

func prepareEgressServiceAddress(string) error {
	return nil
}
