export type AppleMacosTemplateGuestNames = {
  readonly kernelArgumentPrefix: string
  readonly bootShareTag: string
  readonly programFolder: string
  readonly stateFolder: string
  readonly attachedRoot: string
  readonly attachedVolumeName: string
  readonly attachedAgentPath: string
  readonly ownedMarker: string
  readonly agentLabel: string
  readonly agentLog: string
  readonly desktopRunnerName: string
  readonly attachedDiskMissingMessage: string
}

export const appleMacosTemplateGuestNamesArguments = (
  names: AppleMacosTemplateGuestNames,
): ReadonlyArray<string> => ["--guest-names", JSON.stringify(names)]
