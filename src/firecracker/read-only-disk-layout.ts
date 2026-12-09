import type { Path } from "effect"

export const firecrackerReadOnlyDiskRoot = (
  path: Path.Path,
  host: { readonly jailRootBase: string; readonly readOnlyDiskFolder: string },
) => path.join(path.dirname(host.jailRootBase), host.readOnlyDiskFolder)
