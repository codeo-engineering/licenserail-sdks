# iOS device test

A small app that runs the Swift SDK on a real iPhone or iPad (YouTrack 26007-157): activate, verify offline, refresh, check,
work in airplane mode, survive a restart, deactivate. It uses the published package (`licenserail-swift`) and a Test license, so
nothing is charged.

## Before you start

- A Mac with Xcode 15 or newer, an iPhone or iPad on iOS 16 or newer, and a USB cable.
- In the dashboard, switch to **Test** and create a product and a license (or use existing ones). Copy the license key (`TEST-...`).
- Open **Developers** in the dashboard (still in Test). Copy the organization ID (`ten_...`), the product code and the public key.

## Run it

1. Copy the `LicenseRailTest.swiftpm` folder to the Mac.
2. Fill in `Config.swift` with the values above. The license key is optional there; you can also type it in the app.
3. In Xcode: **File > Open**, choose the `LicenseRailTest.swiftpm` folder. Xcode downloads the package.
4. Connect the device. On the device, allow the Mac when it asks ("Trust This Computer").
5. In Xcode choose the device at the top, then the project's **Signing & Capabilities**: pick your Apple ID as the team
   (a free Apple ID works). If the bundle identifier is taken, change it (for example add your initials).
6. Press **Run** (⌘R). The first time, the device asks you to trust the developer: **Settings > General > VPN & Device
   Management**, tap your Apple ID, **Trust**. Then run again.
7. On the device, Developer Mode may need to be turned on: **Settings > Privacy & Security > Developer Mode**, then restart.

## The test

1. Enter the key and tap **Run all steps**. Every line should be green:
   client created, device identified (os `ios`), activated, offline verification valid, online refresh, `check()` valid.
2. Turn on airplane mode and tap **Check**: still valid (the stored token works offline).
3. Close the app fully (swipe it away), open it again and tap **Check**: still valid (the license survived the restart).
4. Turn airplane mode off and tap **Deactivate**: success, then status `missing`.
5. In the dashboard, the license's device appeared after step 1 and disappeared after step 4.

Send a screenshot of the results; a red line has the server's message and error code next to it.
