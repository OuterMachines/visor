// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "VisorApple",
  platforms: [.macOS(.v14)],
  products: [
    .executable(
      name: "visor-apple-helper",
      targets: ["VisorAppleHelper"]
    ),
    .library(
      name: "VisorAppleCore",
      targets: ["VisorAppleCore"]
    ),
    .executable(
      name: "visor-macos-template-builder",
      targets: ["VisorMacTemplateBuilder"]
    ),
  ],
  targets: [
    .target(
      name: "VisorAppleCore",
      path: "Sources/VisorAppleCore",
      linkerSettings: [
        .linkedFramework("CryptoKit"),
        .linkedFramework("IOKit"),
        .linkedFramework("Security"),
        .linkedFramework("Virtualization"),
      ]
    ),
    .executableTarget(
      name: "VisorAppleHelper",
      dependencies: ["VisorAppleCore"],
      path: "Sources/visor-apple-helper"
    ),
    .executableTarget(
      name: "VisorMacTemplateBuilder",
      dependencies: ["VisorAppleCore"],
      path: "Sources/VisorMacTemplateBuilder"
    ),
  ]
)
