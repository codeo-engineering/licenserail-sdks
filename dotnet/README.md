# LicenseRail (.NET)

Client SDK for [LicenseRail](https://licenserail.com) licensing. MIT.

```sh
dotnet add package LicenseRail
```

```csharp
using LicenseRail;

using var client = new LicenseClient(new LicenseClientOptions
{
    ServerUrl = new Uri("https://api.licenserail.com"),
    Vendor = "ten_6f1a7e2c3b4d4e5f8a9b0c1d2e3f4a5b",
    Product = "my-app",
    AppVersion = "1.0.0",
    PublicKeyPem = File.ReadAllText("public-key.pem"),
    KeyId = keyId,                                   // only for StartTrialAsync
});

LicenseState state = await client.CheckAsync();       // offline check, refreshed online when due
if (!state.IsValid)
{
    ActivationResult r = await client.ActivateAsync(licenseKey);
    Console.WriteLine(r.Message);
}
bool canExport = client.Current.License?.HasFeature("export") == true;
// await client.DeactivateAsync();  frees the seat
```

- `check()` on every start: offline verification; online refresh when the token is due, or when only the server can clear the
  state (expired, suspended, offline too long, clock problems).
- `activate(key)` on the license screen; floating licenses are checked out and kept alive automatically where the platform allows.
- `deactivate()` frees the seat (needs internet).
- `StartTrialAsync()` starts this device's keyless trial (needs `KeyId`, the environment's public signing key id) or gets the
  running one back. The trial token is stored and checked like a license (`License.IsTrial`, true only when the token says
  `trial: true`); it is never refreshed. A keyed license of kind `trial` is an ordinary license: it refreshes and deactivates.
- `BorrowAsync(hours)` keeps a checked-out floating seat for offline use (up to the license's limit). Without a license it
  returns `no_license`, for a license that isn't a checked-out floating one `borrow_not_allowed`, both without a request.
- `ReturnBorrowAsync()` releases the seat of a floating license early. On a node-locked license or a keyless trial it returns
  `borrow_not_allowed` without a request, so it never uses up a deactivation.
- `ConsumeAsync(count = 1)` counts uses of a license with a use limit: `UseResult(Success, Uses, MaxUses, ErrorCode, Message)`,
  `ErrorCode = "use_limit_reached"` when they are used up. A count below 1 gives `bad_request` and no license `no_license`,
  without a request. Refresh, borrow and consume remove the local license only on the revoking codes below or `lease_expired`;
  any other refusal keeps it.
- Keyless trials (`trial: true`) are never sent to the server: `RefreshAsync()` leaves the trial as it is, and
  `ConsumeAsync()` / `BorrowAsync()` return `bad_request` without a request.
- `IsVirtualMachineAsync()` / `IsVirtualMachine()` (and `VirtualMachines.DetectAsync()` / `Detect()`): best-effort VM/container
  detection without admin rights, with the same narrow rules in every LicenseRail SDK: hypervisor names (VMware, VirtualBox,
  QEMU, KVM, Xen, Parallels, ..., and a Microsoft "Virtual Machine") in Win32_ComputerSystem or Linux DMI, the Linux
  `hypervisor` CPU flag, containers, macOS `kern.hv_vmm_present`. Cloud vendor names, Hyper-V/VBS hosts and WSL are not
  virtual, but a container is, also on a WSL kernel (Docker Desktop). The probe runs once per process on a thread-pool thread, without a console window, and is killed after 5 seconds
  (then `virtualMachine` is not sent). It never runs at app start or in the constructor: it starts the first time an activation,
  floating checkout or trial needs it (those wait for it, at most about 5 seconds), or earlier when the app calls
  `WarmUpVirtualMachineDetection()` (returns at once). Sent with activations, floating checkouts and trials; override with
  `VirtualMachine = true/false`, or `DetectVirtualMachine = false` to not send it.
- Privacy options (all default `true`): `SendMachineName = false` sends no device name unless you pass one (`MachineName` or the
  `machineName` argument of `ActivateAsync`; the dashboard shows a new device as "Unknown", a device already registered keeps the
  name it had); `IncludeDiskId = false` / `IncludeBoardId = false` don't collect the disk / board identifier and send `"none"` for
  that part. Decide before you ship: turning the board ID off on a device that is already activated (or turning either one off
  under the strict matching strategy) makes it stop matching (`wrong_machine`); deactivate first, then activate again. With the
  disk ID off and no board ID (the board ID off too, or one the device can't read, e.g. Linux without root), the device is
  identified only by machine ID and host name; if either is missing, activation fails with `device_not_identified`. No effect
  when you supply your own fingerprint.
- Every request carries the device clock (`clientTime`); the server answers `clock_offset` when it is far off.
- `LastErrorCode`: why the last refresh failed, also the one `CheckAsync()` makes (the server's code, or `network` when the
  server couldn't be reached); null after a successful refresh. The check result itself is unchanged.
- A test license writes "[licenserail] Test license: not for production use." to stderr once per process;
  `SuppressTestLicenseWarning = true` turns it off.
- Offline checks apply the token's `matching` (`default`, `strict`, `loose`) and `maxAppVersion`
  (`LicenseStatus.AppVersionNotAllowed` when `AppVersion` is newer; versions compare like the server,
  `test-vectors/versions.json`). `License` also shows `IsExpired` (expired, but its strategy
  keeps it working), `IsInGrace` / `GraceUntil`, `BorrowedUntil`, `MaxUses` / `Uses`, `IsOverage` and `Matching`.
- `License.LicenseExpiresAt` is the license's own expiry (null = perpetual), for showing to the user; it is never enforced.
  `ExpiresAt` is what the offline check enforces: the end of grace, or null when the expiration strategy keeps the license
  working after expiry.
- `ErrorCodes` lists the server's codes, including `DeactivationLimitReached`, `DeviceBanned`, `LicenseLocked`, `ClockOffset`,
  `AppVersionNotAllowed`, `LocationNotAllowed`, `BorrowNotAllowed`, `SeatCoolingDown`, `UseLimitReached`,
  `VirtualMachineNotAllowed`, `IpBlocked`, `HostUserLimitExceeded`, `TrialHostUnverified` and `PortalDisabled`; `ErrorCode`
  and the server's `Message` come back as is. When a refusal has no message, `Message` is the code's English fallback text
  (`ErrorCodes.Messages`, `ErrorCodes.Message(code)`; the same text in every LicenseRail SDK, `test-vectors/error-messages.json`).
  On a 429 (`rate_limited`) `RetryAfterSeconds` holds the server's Retry-After.
- On `license_not_found`, `license_revoked`, `activation_revoked`, `wrong_machine` and `invalid_token` the
  local license is removed; other errors (network, `402`) keep it.
- `license_expired` keeps the local license: the server doesn't deactivate the device, it only refuses the refresh. The state
  is `LicenseStatus.Expired` (not valid), and `CheckAsync()` refreshes again, at most once an hour
  (`LicenseClient.ExpiredRetryInterval`) until a fresh token arrives, so a renewal is picked up without the key.
  `RefreshAsync()` and `ActivateAsync()` are never held back.
- Get the public key with `licenserail public-key --pem` or `licenserail init dotnet`.

## Changes

- 2026-12-01: additions only, existing calls keep working. New: `LicenseStatus.AppVersionNotAllowed` (an added enum value:
  a `switch` over `LicenseStatus` needs a case or a default for it), `ErrorCodes.NoLicense`, `ReturnBorrowAsync()`,
  `IsVirtualMachineAsync()`, `VirtualMachines.DetectAsync()`. Changed behaviour: `License.IsTrial` is true only for keyless
  trials (`trial: true`), borrow and consume without a license return `no_license`, consume removes the license on a revoking
  code, cloud vendor names no longer count as virtual machines, WSL is not virtual, and versions with a part above
  2147483647 or non-ASCII digits compare like the server.

Source: [licenserail-sdks](https://github.com/codeo-engineering/licenserail-sdks) (`dotnet/`). Tests (shared vectors in `../test-vectors`): `dotnet test LicenseRail.slnx`.
