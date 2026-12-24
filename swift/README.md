# LicenseRail (Swift: macOS, iOS)

Client SDK for [LicenseRail](https://licenserail.com) licensing. MIT.

```swift
.package(url: "https://github.com/codeo-engineering/licenserail-swift", from: "0.1.10")
// and in your target's dependencies:
.product(name: "LicenseRail", package: "licenserail-swift")
```

```swift
import Foundation
import LicenseRail

let client = try LicenseClient(options: .init(serverURL: URL(string: "https://api.licenserail.com")!, vendor: "ten_6f1a7e2c3b4d4e5f8a9b0c1d2e3f4a5b", product: "my-app",
                                              appVersion: "1.0.0", publicKeyPEM: publicKey))
let result = await client.check()           // offline check, refreshed online when due
if !result.isValid { print(await client.activate(licenseKey: key).message) }
let canExport = client.license?.hasFeature("export") == true
```

- `check()` on every start: offline verification; online refresh when the token is due, or when only the server can clear the
  state (expired, suspended, offline too long, clock problems).
- `activate(key)` on the license screen; floating licenses are checked out and kept alive automatically where the platform allows.
- `deactivate()` frees the seat (needs internet).
- `startTrial()` starts (or gets back) this device's keyless trial; set `keyId:` (the environment's public key id). The trial token is
  stored and checked like a license: `license?.isTrial` (the token says `trial: true`), valid until `expiresAt`, never refreshed. A
  keyed license of kind `trial` is an ordinary license: it refreshes and `deactivate()` frees its seat on the server.
- Floating: `borrow(hours:)` keeps the seat for offline use (`license?.borrowedUntil`); `returnBorrow()` (the same as releasing the
  seat with `deactivate()`) returns it early.
- Use counts: `consume(count:)` returns a `UseResult` (`uses`, `maxUses`); `use_limit_reached` once they're used up. Without a
  license `consume` and `borrow` return `no_license`; `consume(count: < 1)`, `borrow(hours: < 1)` and both during a keyless trial
  return `bad_request` without a request. `refresh()` leaves a keyless trial as it is.
- Offline the token's `matching` (strict/loose) and `maxAppVersion` are applied (a newer `appVersion` gives `.appVersionNotAllowed`).
  `isExpired` (expired but kept working), `isInGrace`/`graceUntil`, `maxUses`/`uses` and `isOverage` tell the app what to show.
  `licenseExpiresAt` is the license's own expiry for display (nil = perpetual); `expiresAt` is what the offline check enforces (the
  end of grace; nil when the license keeps working).
- Linux builds too: CryptoKit on Apple platforms, [swift-crypto](https://github.com/apple/swift-crypto) (same API) on Linux only
  (Apple builds don't link it). Platforms with neither (Windows, Android) compile but fail closed: `LicenseClient.init` throws
  `LicenseRailError.signingUnavailable`, since signatures can't be checked there.
- Virtual machines (macOS `kern.hv_vmm_present`; on iOS the simulator; on Linux hypervisor names in DMI, the cpuinfo hypervisor
  flag and containers; WSL itself is not virtual, a container on it is) are detected once per process, without child processes, and sent as `virtualMachine` with activations,
  checkouts and trials (`client.virtualMachine`); `virtualMachine: true|false` overrides it, `detectVirtualMachine: false` turns it off.
  Detection never runs at app start or in `init`: the first activation, checkout or trial starts it off the caller's thread and
  waits at most 5 seconds; `client.warmUpVirtualMachineDetection()` starts it earlier in the background (e.g. when the license
  screen opens). `check()` refreshes online at once when the offline check gives `.appVersionNotAllowed` (an app updated past a
  maintain license's cap gets the new one).
- Privacy options: `sendMachineName: false` sends no device name unless you pass `machineName:` (the dashboard shows a new device
  as "Unknown", a device already registered keeps the name it had); `includeDiskId: false` / `includeBoardId: false` don't read
  that identifier and send "none" instead. Decide before you ship: turning the board ID off on a device that is already activated
  (or turning either one off under the strict matching strategy) makes it stop matching (`wrong_machine`); deactivate first, then
  activate again. With the disk ID off and no board ID (the board ID off too, or one the device can't read, e.g. Linux without
  root), the device is identified only by machine ID and host name; if either is missing, activation fails with
  `device_not_identified`. No effect with a custom `fingerprint` (iOS never reads them).
  Every call sends the device clock as `clientTime`.
- New in this version: `LicenseStatus.appVersionNotAllowed`; an exhaustive `switch` over `LicenseStatus` needs a case for it.
- Server refusals come back as `errorCode` (`device_banned`, `license_locked`, `clock_offset`, `app_version_not_allowed`,
  `location_not_allowed`, `seat_cooling_down`, `deactivation_limit_reached`, `virtual_machine_not_allowed`, `ip_blocked`...); they keep
  the local license. `lastErrorCode` holds why the last refresh failed, also the one `check()` makes: `network` when the server
  couldn't be reached, else the server's code; nil after a successful refresh. `transport:` replaces URLSession.
- A test license makes `check()` write a warning to stderr, once per process; `suppressTestLicenseWarning: true` turns it off.
- macOS fingerprint: the disk component is the system volume's UUID (`diskutil info /`), as in the Go and .NET SDKs; it was
  empty before (an empty component never counted toward a match, so registered Macs keep matching).
- On `license_not_found`, `license_revoked`, `activation_revoked`, `wrong_machine` and `invalid_token` the
  local license is removed; other errors (network, `402`) keep it.
- `license_expired` keeps the local license: the server doesn't deactivate the device, it only refuses the refresh. The status
  is `.expired` (not valid), and `check()` refreshes again, at most once an hour (`LicenseClient.expiredRetry`; `refresh()` and
  `activate()` always ask), so a renewal is picked up without the key.
- Get the public key with `licenserail public-key --pem` or `licenserail init swift`.

Developed in [licenserail-sdks](https://github.com/codeo-engineering/licenserail-sdks) (`swift/`); this code is copied from there on every release, send changes there.
