// swift-tools-version:5.7
import PackageDescription

let package = Package(
    name: "LicenseRail",
    platforms: [.macOS(.v12), .iOS(.v15)],
    products: [.library(name: "LicenseRail", targets: ["LicenseRail"])],
    dependencies: [
        // Used on Linux only (the targets' condition below): Apple platforms use CryptoKit. Platforms with neither still build and
        // fail closed (Sources/LicenseRail/Signing.swift).
        .package(url: "https://github.com/apple/swift-crypto.git", "2.0.0"..<"4.0.0"),
    ],
    targets: [
        .target(name: "LicenseRail", dependencies: [
            .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
        ]),
        .testTarget(name: "LicenseRailTests", dependencies: [
            "LicenseRail",
            .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
        ]),
    ]
)
