# LicenseRail (TypeScript / Node / Electron)

Client SDK for [LicenseRail](https://licenserail.com) licensing. MIT.

```sh
npm install @codeo-engineering/licenserail
```

```ts
import { LicenseClient } from '@codeo-engineering/licenserail'

const client = new LicenseClient({ serverUrl: 'https://api.licenserail.com', vendor: 'ten_6f1a7e2c3b4d4e5f8a9b0c1d2e3f4a5b', product: 'my-app', publicKeyPem, appVersion: '1.0.0', keyId })
const result = await client.check()         // offline check, refreshed online when due
if (!result.valid) console.log((await client.activate(licenseKey)).message)
const canExport = client.license?.hasFeature('export')
// await client.deactivate()  frees the seat
```

- `check()` on every start: offline verification; online refresh when the token is due, or when only the server can clear the
  state (expired, suspended, offline too long, clock problems).
- `activate(key)` on the license screen; floating licenses are checked out and kept alive automatically where the platform allows.
- `deactivate()` frees the seat (needs internet).
- `startTrial()` starts this device's keyless trial (needs the `keyId` option, the environment's public signing key id) or gets
  the running one back. The trial token is stored and checked like a license (`license.isTrial`, true only when the token says
  `trial: true`); it is never refreshed. A keyed license of kind `trial` is an ordinary license: it refreshes and deactivates.
- `borrow(hours)` keeps a checked-out floating seat for offline use (up to the license's limit). Without a license it returns
  `no_license`, for a license that isn't a checked-out floating one `borrow_not_allowed`, both without a request.
- `returnBorrow()` releases the seat of a floating license early. On a node-locked license or a keyless trial it returns
  `borrow_not_allowed` without a request, so it never uses up a deactivation.
- `consume(count = 1)` counts uses of a license with a use limit: `{ success, uses, maxUses }`, or `errorCode: 'use_limit_reached'`.
  A count below 1 gives `bad_request` and no license `no_license`, without a request. Refresh, borrow and consume remove the
  local license only on the revoking codes below or `lease_expired`; any other refusal keeps it.
- Keyless trials (`trial: true`) are never sent to the server: `refresh()` leaves the trial as it is, and `consume()` /
  `borrow()` return `bad_request` without a request.
- `isVirtualMachineAsync()` (and the exported `detectVirtualMachine()`): best-effort VM/container detection without admin
  rights, with the same narrow rules in every LicenseRail SDK: hypervisor names (VMware, VirtualBox, QEMU, KVM, Xen, Parallels,
  ..., and a Microsoft "Virtual Machine") in Win32_ComputerSystem or Linux DMI, the Linux `hypervisor` CPU flag, containers,
  macOS `kern.hv_vmm_present`. Cloud vendor names, Hyper-V/VBS hosts and WSL are not virtual, but a container is, also on a WSL kernel (Docker Desktop). The probe never blocks: it runs
  once per process as a hidden child process, is killed after 5 seconds (then `virtualMachine` is not sent), and requests await
  the cached answer. Sent with activations, floating checkouts and trials; override with
  `virtualMachine: true | false | () => boolean | Promise<boolean>`, or `detectVirtualMachine: false` to not send it. The
  synchronous `isVirtualMachine()` still works but blocks until the probe ends the first time. The probe never runs at import
  or in the constructor: it starts at the first activate, checkout or trial (which waits for it, at most 5 seconds), or earlier
  in the background when you call `client.warmUpVirtualMachineDetection()` (returns at once; once per process).
- Privacy options: `sendMachineName: false` sends no device name unless you pass one (the `machineName` option, or the name
  argument of `activate()`; the dashboard shows a new device as "Unknown", a device already registered keeps the name it had);
  `includeDiskId: false` / `includeBoardId: false` don't collect that identifier and send "none" instead. Decide before you ship:
  turning the board ID off on a device that is already activated (or turning either one off under the strict matching strategy)
  makes it stop matching (`wrong_machine`); deactivate first, then activate again. With the disk ID off and no board ID (the board
  ID off too, or one the device can't read, e.g. Linux without root), the device is identified only by machine ID and host name;
  if either is missing, activation fails with `device_not_identified`. No effect with a custom `fingerprint`.
- Every request carries the device clock (`clientTime`); the server answers `clock_offset` when it is far off.
- `lastErrorCode`: why the last refresh failed, also the one `check()` makes (the server's code, or `network` when the server
  couldn't be reached); null after a successful refresh. The check result itself is unchanged.
- A test license writes "[licenserail] Test license: not for production use." with `console.warn` (stderr) once per process;
  `suppressTestLicenseWarning: true` turns it off.
- Offline checks apply the token's `matching` (`default`, `strict`, `loose`) and `maxAppVersion` (status
  `AppVersionNotAllowed` when `appVersion` is newer; versions compare like the server, `test-vectors/versions.json`). `license` also shows `isExpired` (expired, but its strategy keeps it
  working), `isInGrace` / `graceUntil`, `borrowedUntil`, `maxUses` / `uses`, `isOverage` and `matching`.
- `license.licenseExpiresAt` is the license's own expiry (null = perpetual), for showing to the user; it is never enforced.
  `expiresAt` is what the offline check enforces: the end of grace, or null when the expiration strategy keeps the license
  working after expiry.
- `ERROR_CODES` lists the server's codes, including `deactivation_limit_reached`, `device_banned`, `license_locked`,
  `clock_offset`, `app_version_not_allowed`, `location_not_allowed`, `borrow_not_allowed`, `seat_cooling_down`,
  `use_limit_reached`, `virtual_machine_not_allowed`, `ip_blocked`, `host_user_limit_exceeded`, `trial_host_unverified` and
  `portal_disabled`; `errorCode` and the server's `message` come back as is. When the server sends no message, `message` is the
  English fallback text from `ERROR_MESSAGES` (the same in every LicenseRail SDK; `errorMessage(code, serverMessage?)` looks it
  up). On `rate_limited` (429) the result has `retryAfterSeconds` when the server sent Retry-After.
- On `license_not_found`, `license_revoked`, `activation_revoked`, `wrong_machine` and `invalid_token` the
  local license is removed; other errors (network, `402`) keep it.
- `license_expired` keeps the local license: the server doesn't deactivate the device, it only refuses the refresh. The
  status is `Expired` (not valid), and `check()` refreshes again, at most once an hour until a fresh token arrives, so a
  renewal is picked up without the key. `refresh()` and `activate()` are never held back.
- Get the public key with `licenserail public-key --pem` or `licenserail init typescript`.

## Changes

- 2026-12-01: additions only, existing calls keep working. New: the `AppVersionNotAllowed` status (an added member of
  `LicenseStatus`: a `Record<LicenseStatus, ...>` or an exhaustive `switch` needs an entry for it), `ERROR_CODES.noLicense`,
  `returnBorrow()`, `isVirtualMachineAsync()`, `detectVirtualMachine()`, `isWsl()`, `linuxIsVirtual()`,
  `parseWindowsComputerSystem()`. Changed behaviour: `license.isTrial` is true only for keyless trials (`trial: true`), borrow
  and consume without a license return `no_license`, consume removes the license on a revoking code, VM detection no longer
  blocks the event loop, cloud vendor names no longer count as virtual machines, WSL is not virtual, and versions with a
  10-digit part up to 2147483647 compare like the server.

Source: [licenserail-sdks](https://github.com/codeo-engineering/licenserail-sdks) (`typescript/`). Tests (shared vectors in `../test-vectors`): `npm test`.
