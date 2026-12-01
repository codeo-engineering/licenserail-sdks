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
  running one back. The trial token is stored and checked like a license (`License.IsTrial`); it is never refreshed.
- `BorrowAsync(hours)` keeps a checked-out floating seat for offline use (up to the license's limit); `ReleaseAsync()` returns
  it early.
- `ConsumeAsync(count = 1)` counts uses of a license with a use limit: `UseResult(Success, Uses, MaxUses, ErrorCode, Message)`,
  `ErrorCode = "use_limit_reached"` when they are used up.
- `IsVirtualMachine()` (and `VirtualMachines.Detect()`): best-effort VM/container detection without admin rights (Windows
  Win32_ComputerSystem, Linux DMI, cpuinfo and cgroups, macOS `kern.hv_vmm_present`). Sent as `virtualMachine` with activations,
  floating checkouts and trials; override with `VirtualMachine = true/false`, or `DetectVirtualMachine = false` to not send it.
- Every request carries the device clock (`clientTime`); the server answers `clock_offset` when it is far off.
- Offline checks apply the token's `matching` (`default`, `strict`, `loose`) and `maxAppVersion`
  (`LicenseStatus.AppVersionNotAllowed` when `AppVersion` is newer). `License` also shows `IsExpired` (expired, but its strategy
  keeps it working), `IsInGrace` / `GraceUntil`, `BorrowedUntil`, `MaxUses` / `Uses`, `IsOverage` and `Matching`.
- `ErrorCodes` lists the server's codes, including `DeactivationLimitReached`, `DeviceBanned`, `LicenseLocked`, `ClockOffset`,
  `AppVersionNotAllowed`, `LocationNotAllowed`, `BorrowNotAllowed`, `SeatCoolingDown`, `UseLimitReached`,
  `VirtualMachineNotAllowed` and `IpBlocked`; `ErrorCode` and the server's `Message` come back as is.
- On `license_not_found`, `license_suspended`, `license_revoked`, `license_expired`, `activation_revoked`, `wrong_machine` and
  `invalid_token` the local license is removed; other errors (network, `402`) keep it.
- Get the public key with `licenserail public-key --pem` or `licenserail init dotnet`.

Source: [licenserail-sdks](https://github.com/codeo-engineering/licenserail-sdks) (`dotnet/`). Tests (shared vectors in `../test-vectors`): `dotnet test LicenseRail.slnx`.
