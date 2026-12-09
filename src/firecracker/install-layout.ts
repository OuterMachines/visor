export interface FirecrackerInstallLayout {
  readonly releasesRoot: string
  readonly configRoot: string
  readonly stateRoot: string
  readonly runRoot: string
  readonly serviceName: string
  readonly serviceDescription: string
  readonly callerRecordFile: string
  readonly releaseAddressSchema: string
  readonly rootfsArtifactRef: string
  readonly readOnlyDiskFolder: string
  readonly namespacePrefix: string
  readonly setupUplink: {
    readonly hostInterfacePrefix: string
    readonly namespaceTable: string
    readonly hostTablePrefix: string
    readonly ruleCommentPrefix: string
    readonly addressBlock: number
  }
}

export const VISOR_FIRECRACKER_INSTALL_LAYOUT: FirecrackerInstallLayout = {
  releasesRoot: "/opt/visor/releases",
  configRoot: "/etc/visor",
  stateRoot: "/var/lib/visor",
  runRoot: "/run/visor",
  serviceName: "visor-broker.service",
  serviceDescription: "visor's Firecracker broker",
  callerRecordFile: "caller.json",
  releaseAddressSchema: "visor.firecracker-release-address.v1",
  rootfsArtifactRef: "visor-firecracker-ubuntu-rootfs",
  readOnlyDiskFolder: "drives",
  namespacePrefix: "visor-cell_3a",
  setupUplink: {
    hostInterfacePrefix: "vstu",
    namespaceTable: "visor_setup_uplink",
    hostTablePrefix: "visor_uplink_",
    ruleCommentPrefix: "visor-uplink-",
    addressBlock: 48,
  },
}

export const VISOR_FIRECRACKER_REQUEST_OPTIONS = {
  request: "/etc/visor/install-request.json",
  jailerUidBase: "950000",
  jailerGidBase: "950000",
  cgroupRoot: "/sys/fs/cgroup/visor",
  stateRoot: "/var/lib/visor/state",
}

export const firecrackerInstallPaths = (layout: FirecrackerInstallLayout) => ({
  socketPath: `${layout.runRoot}/broker.sock`,
  credentialPath: `${layout.stateRoot}/gateway.credential`,
  configPath: `${layout.configRoot}/broker.json`,
  locatorPath: `${layout.configRoot}/locator.json`,
  callerRecordPath: `${layout.configRoot}/${layout.callerRecordFile}`,
  servicePath: `/etc/systemd/system/${layout.serviceName}`,
  lockPath: `${layout.stateRoot}/install.lock`,
})
