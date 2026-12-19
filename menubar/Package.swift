// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SakshinBar",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(name: "SakshinBar", path: "Sources/SakshinBar")
    ]
)
