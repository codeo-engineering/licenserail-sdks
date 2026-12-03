// swift-tools-version: 5.9
// An App Playground: open this folder in Xcode (File > Open) and run it on an iPhone or iPad.
import PackageDescription
import AppleProductTypes

let package = Package(
    name: "LicenseRail Test",
    platforms: [.iOS("16.0")],
    products: [
        .iOSApplication(
            name: "LicenseRail Test",
            targets: ["AppModule"],
            bundleIdentifier: "com.codeo.licenserail.devicetest",
            teamIdentifier: "",
            displayVersion: "1.0",
            bundleVersion: "1",
            appIcon: .placeholder(icon: .leaf),
            accentColor: .presetColor(.blue),
            supportedDeviceFamilies: [.pad, .phone],
            supportedInterfaceOrientations: [.portrait, .landscapeLeft, .landscapeRight]
        )
    ],
    dependencies: [
        .package(url: "https://github.com/codeo-engineering/licenserail-swift", from: "0.1.6")
    ],
    targets: [
        .executableTarget(
            name: "AppModule",
            dependencies: [.product(name: "LicenseRail", package: "licenserail-swift")],
            path: "."
        )
    ]
)
