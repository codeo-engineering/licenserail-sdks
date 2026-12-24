# LicenseRail (Java / Kotlin / Android)

Client SDK for [LicenseRail](https://licenserail.com) licensing. MIT.

```kotlin
implementation("com.licenserail:licenserail:0.1.10")
```

```java
import com.licenserail.LicenseClient;
import com.licenserail.LicenseOptions;

LicenseClient client = new LicenseClient(LicenseOptions.builder()
    .serverUrl("https://api.licenserail.com").vendor("ten_6f1a7e2c3b4d4e5f8a9b0c1d2e3f4a5b").product("my-app").publicKeyPem(publicKey).appVersion("1.0.0").build());
var result = client.check();                // offline check, refreshed online when due
if (!result.isValid()) System.out.println(client.activate(licenseKey).message());
boolean canExport = client.license() != null && client.license().hasFeature("export");
```

- `check()` on every start: offline verification; online refresh when the token is due, or when only the server can clear the
  state (expired, suspended, offline too long, clock problems).
- `activate(key)` on the license screen; floating licenses are checked out and kept alive automatically where the platform allows.
- `deactivate()` frees the seat (needs internet).
- `startTrial()` starts (or gets back) this device's keyless trial; set `.keyId(...)` (the environment's public key id). The trial
  token is stored and checked like a license: `license().isTrial()` (the token says `trial: true`), valid until `expiresAt`, never
  refreshed. A keyed license of kind `trial` is an ordinary license: it refreshes and `deactivate()` frees its seat on the server.
- Floating: `borrow(hours)` keeps the seat for offline use (`license().borrowedUntil()`); `returnBorrow()` (the same as releasing
  the seat with `deactivate()`) returns it early.
- Use counts: `consume(count)` returns `UseResult(uses, maxUses)`; `use_limit_reached` once they're used up. Without a license
  `consume` and `borrow` return `no_license`; `consume(count < 1)`, `borrow(hours < 1)` and both during a keyless trial return
  `bad_request` without a request. `refresh()` leaves a keyless trial as it is.
- Offline the token's `matching` (strict/loose) and `maxAppVersion` are applied (a newer `appVersion` gives
  `Status.AppVersionNotAllowed`; `check()` then refreshes online at once, so an updated app gets its new cap). `license().isExpired()` (expired but kept working), `isInGrace()`/`graceUntil()`, `maxUses()`/`uses()`
  and `isOverage()` tell the app what to show. `license().licenseExpiresAt()` is the license's own expiry for display (null =
  perpetual); `expiresAt()` is what the offline check enforces (the end of grace; null when the license keeps working).
- Virtual machines and containers are detected (best effort, no admin rights; hypervisor names only, not cloud vendors; WSL is not
  virtual, but a container on a WSL2 host such as Docker Desktop is; once per process on a background thread, never at startup or in the constructor: started the first time an activation,
  checkout or trial needs it, which then waits at most about 5 s without blocking other calls, or earlier by
  `client.warmUpVirtualMachineDetection()`, which returns at once; PowerShell killed after 5 s) and sent as `virtualMachine` with activations, checkouts and trials (`client.virtualMachine()`);
  `.virtualMachine(true|false)` overrides it, `.detectVirtualMachine(false)` turns it off. `VirtualMachines.tryDetect()` returns
  `Optional<Boolean>` (empty = unknown); `VirtualMachines.detect()` never returns null (false when unknown). Every call sends the
  device clock as `clientTime`.
- Privacy options: `.sendMachineName(false)` sends no device name (host name or Android model) unless you set `.machineName(...)`
  (`activate()` and `startTrial()` take no name of their own; the dashboard shows a new device as "Unknown", a device already
  registered keeps the name it had); `.includeDiskId(false)` / `.includeBoardId(false)` don't collect that identifier and send
  "none" instead. Decide before you ship: turning the board ID off on a device that is already activated (or turning either one
  off under the strict matching strategy) makes it stop matching (`wrong_machine`); deactivate first, then activate again. With
  the disk ID off and no board ID (the board ID off too, or one the device can't read, e.g. Linux without root), the device is
  identified only by machine ID and host name; if either is missing, activation fails with `device_not_identified`. No effect with
  a custom `fingerprint`.
- New in this version: `Licensing.Status.AppVersionNotAllowed`; an exhaustive `switch` over `Status` needs a case for it. The
  0.1.3 `LicenseOptions` constructor (10 parameters) still works; prefer `LicenseOptions.builder()`.
- Server refusals come back as `errorCode` (constants in `ErrorCodes`, e.g. `device_banned`, `license_locked`, `clock_offset`,
  `app_version_not_allowed`, `location_not_allowed`, `seat_cooling_down`, `deactivation_limit_reached`, `virtual_machine_not_allowed`,
  `ip_blocked`); they keep the local license. `lastErrorCode()` holds the last refused refresh (`network` when
  the server couldn't be reached, null after a successful refresh). `check()` writes a test-license warning to `System.err` once
  per process; `.suppressTestLicenseWarning(true)` turns it off. `message()` is the server's text,
  or `ErrorCodes.message(code)` (the same English fallback in every LicenseRail SDK) when it sent none. On a 429
  `retryAfterSeconds()` holds the server's Retry-After (null otherwise). Record patterns that deconstruct `ActivationResult` or
  `UseResult` need the new last component; the old constructors still work.
- On `license_not_found`, `license_revoked`, `activation_revoked`, `wrong_machine` and `invalid_token` the
  local license is removed; other errors (network, `402`) keep it.
- `license_expired` keeps the local license: the server doesn't deactivate the device, it only refuses the refresh. The status
  is `Licensing.Status.Expired` (not valid), and `check()` refreshes again, at most once an hour (`EXPIRED_RETRY`; `refresh()` and
  `activate()` always ask), so a renewal is picked up without the key.
- Get the public key with `licenserail public-key --pem` or `licenserail init java`.

## Android

Version 0.1.7 or newer (earlier versions used `java.net.http`, which Android doesn't have). Android 8.0 (API 26) or newer and
Android Gradle Plugin 8 or newer.

```kotlin
val client = LicenseClient(LicenseOptions.builder()
    .serverUrl("https://api.licenserail.com").vendor("ten_...").product("my-app").publicKeyPem(publicKey)
    .appVersion(BuildConfig.VERSION_NAME)
    .storageDir(context.filesDir.toPath())   // required on Android
    .build())
lifecycleScope.launch(Dispatchers.IO) { val result = client.check() }   // network calls: never on the main thread
```

- `storageDir` is required: the client refuses to start without it.
- The device is a random install id kept in `storageDir` plus the device model (`Build.MODEL`), as iOS uses
  `identifierForVendor`. Android gives apps no hardware ids. Reinstalling the app or clearing its data makes a new install id,
  which needs a new activation; `deactivate()` before uninstalling frees the seat. Pass `.fingerprint(...)` to use your own id.
- The app needs `<uses-permission android:name="android.permission.INTERNET" />`.
- Virtual machines: the Android emulator is detected from the CPU's hypervisor flag where it has one.

Source: [licenserail-sdks](https://github.com/codeo-engineering/licenserail-sdks) (`java/`). Tests (shared vectors in `../test-vectors`, plus `RulesTests` against a local HTTP server): `mvn test`.
