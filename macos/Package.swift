// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "FloydNetVPN",
    platforms: [.macOS("26.0")],
    targets: [
        .target(name: "FNVPNCore", path: "Sources/FNVPNCore"),
        .executableTarget(
            name: "FloydNetVPN",
            dependencies: ["FNVPNCore"],
            path: "Sources/FloydNetVPN",
            linkerSettings: [.linkedFramework("Security"), .linkedFramework("CoreImage")]
        ),
        .executableTarget(
            name: "fnvpn-helper",
            dependencies: ["FNVPNCore"],
            path: "Sources/fnvpn-helper"
        ),
    ]
)
