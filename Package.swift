// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "secure-enclave-ssh-key",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "se-ssh-key", targets: ["se-ssh-key"]),
        .library(name: "SESSHCore", targets: ["SESSHCore"])
    ],
    targets: [
        .target(
            name: "SESSHCore",
            dependencies: []
        ),
        .executableTarget(
            name: "se-ssh-key",
            dependencies: ["SESSHCore"]
        ),
        .testTarget(
            name: "SESSHCoreTests",
            dependencies: ["SESSHCore"]
        )
    ]
)
