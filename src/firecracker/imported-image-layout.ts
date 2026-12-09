import type { Path } from "effect"

const IMPORTED_IMAGE_DIRECTORY = "images"

export const IMPORTED_IMAGE_DISK = "disk.ext4"

export const firecrackerImportedImageRoot = (
  path: Path.Path,
  jailRootBase: string,
) => path.join(path.dirname(jailRootBase), IMPORTED_IMAGE_DIRECTORY)

export const firecrackerImportedImageDisk = (
  path: Path.Path,
  root: string,
  diskPath: string,
) =>
  path.basename(diskPath) === IMPORTED_IMAGE_DISK &&
  path.dirname(path.dirname(path.dirname(diskPath))) === root
