// swift-tools-version:5.7
import PackageDescription

let package = Package(
    name: "LicenseRail",
    platforms: [.macOS(.v12), .iOS(.v15)],
    products: [.library(name: "LicenseRail", targets: ["LicenseRail"])],
    dependencies: [
        // Linux only (Apple platforms use CryptoKit): swift-crypto has the same API.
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
