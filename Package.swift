// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SigningLabCore",
    platforms: [.macOS(.v13)],
    dependencies: [
        .package(url: "https://github.com/weichsel/ZIPFoundation.git", exact: "0.9.20")
    ],
    targets: [
        .target(name: "SigningLabCore", dependencies: [.product(name: "ZIPFoundation", package: "ZIPFoundation")], path: "SigningLab", exclude: ["SigningLabApp.swift"]),
        .testTarget(name: "SigningLabCoreTests", dependencies: ["SigningLabCore", .product(name: "ZIPFoundation", package: "ZIPFoundation")], path: "NativeTests")
    ]
)
