export type ExecServerStart = {
  readonly execServerUpgrade?: { readonly from: string; readonly to: string }
  readonly execServerUpgradeFailure?: string
}

export type ExecServerContact = {
  readonly runsPinned: boolean
  readonly start: ExecServerStart
}
