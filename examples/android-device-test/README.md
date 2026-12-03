# Android device test

Runs the Java SDK on Android (YouTrack 26007-157) the same way `ios-device-test` runs the Swift SDK: activate, verify offline,
refresh, check, survive a restart, work without a network, deactivate. Use a Test license, so nothing is charged.

1. Build the SDK jar (`mvn -DskipTests package` in `sdks/java`) and copy it to `app/libs/licenserail.jar`.
2. Fill in `Config.java` from the dashboard's Developers page (Test): organization ID, product code, public key, license key.
3. Put the project on a path without non-ASCII characters (aapt2 and the emulator fail on them), add `local.properties` with
   `sdk.dir=...`, then `gradle assembleDebug` (Gradle 8.14, JDK 17+).
4. Install the APK on a device or an emulator (API 26+) and pick the step with an intent extra; every line also goes to logcat
   (tag `LRTEST`) as PASS, FAIL or INFO:
   `adb shell am start -S -n com.codeo.lrtest/.MainActivity --es step all` (then `check`, and `deactivate`).

Result on 2026-12-03 (Android 14 emulator, SDK 0.1.7): all steps passed, including a check with Wi-Fi and mobile data off.
