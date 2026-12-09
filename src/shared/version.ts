import manifest from "#visor/manifest" with { type: "json" }

declare const VISOR_RELEASE_VERSION: string | undefined

export const VISOR_VERSION =
  typeof VISOR_RELEASE_VERSION === "string"
    ? VISOR_RELEASE_VERSION
    : manifest.version
