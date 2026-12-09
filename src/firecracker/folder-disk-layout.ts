import type { Path } from "effect"

const FIRECRACKER_FOLDER_IMAGE_DIRECTORY = "folder-images"

export const FIRECRACKER_FOLDER_SLOTS = 4
export const FIRECRACKER_FOLDER_PLACEHOLDER_BYTES = 1_048_576
export const FIRECRACKER_FOLDER_DISK_BYTES = 68_719_476_736

export const firecrackerFolderSlotNumbers = Array.from(
  { length: FIRECRACKER_FOLDER_SLOTS },
  (_, index) => index + 1,
)

export const firecrackerFolderSlotDrive = (slot: number) => `folder_${slot}`

export const firecrackerFolderSlotJailPath = (slot: number) =>
  `/folder_${slot}.ext4`

export const firecrackerFolderImageRoot = (
  path: Path.Path,
  jailRootBase: string,
) => path.join(path.dirname(jailRootBase), FIRECRACKER_FOLDER_IMAGE_DIRECTORY)
