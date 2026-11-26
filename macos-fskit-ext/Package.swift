// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "TarFSMacExtension",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "TarFSMacExtension",
            targets: ["TarFSMacExtension"]
        ),
        .executable(
            name: "TarFSApp",
            targets: ["TarFSApp"]
        ),
        .executable(
            name: "TarFSMacExtensionTests",
            targets: ["TarFSMacExtensionTests"]
        ),
        .executable(
            name: "TarFSAppTests",
            targets: ["TarFSAppTests"]
        )
    ],
    targets: [
        .target(
            name: "TarFSMacExtension",
            path: "Sources/TarFSMacExtension"
        ),
        .target(
            name: "TarFSAppCore",
            dependencies: ["TarFSMacExtension"],
            path: "Sources/TarFSAppCore"
        ),
        .executableTarget(
            name: "TarFSApp",
            dependencies: ["TarFSMacExtension", "TarFSAppCore"],
            path: "Sources/TarFSApp"
        ),
        .executableTarget(
            name: "TarFSMacExtensionTests",
            dependencies: ["TarFSMacExtension"],
            path: "Tests/TarFSMacExtensionTests"
        ),
        .executableTarget(
            name: "TarFSAppTests",
            dependencies: ["TarFSMacExtension", "TarFSAppCore"],
            path: "Tests/TarFSAppTests"
        )
    ]
)
