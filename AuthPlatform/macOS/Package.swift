// swift-tools-version: 6.2
import PackageDescription
let package = Package(
    name: "AuthPlatformMac",
    platforms: [.macOS(.v14)],
    products: [.executable(name: "AuthPlatformMac", targets: ["AuthPlatformMac"])],
    targets: [
        .executableTarget(name: "AuthPlatformMac", path: "Sources/AuthPlatformMac"),
        .testTarget(name: "AuthPlatformMacTests", dependencies: ["AuthPlatformMac"], path: "Tests/AuthPlatformMacTests")
    ]
)
