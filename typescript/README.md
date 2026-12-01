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
  the running one back. The trial token is stored and checked like a license (`license.isTrial`); it is never refreshed.
- `borrow(hours)` keeps a checked-out floating seat for offline use (up to the license's limit); `release()` returns it early.
- `consume(count = 1)` counts uses of a license with a use limit: `{ success, uses, maxUses }`, or `errorCode: 'use_limit_reached'`.
- `isVirtualMachine()` (also exported as a function): best-effort VM/container detection without admin rights (Windows
  Win32_ComputerSystem, Linux DMI, cpuinfo and cgroups, macOS `kern.hv_vmm_present`). Sent as `virtualMachine` with activations,
  floating checkouts and trials; override with `virtualMachine: true | false | () => boolean`, or `detectVirtualMachine: false`
  to not send it.
- Every request carries the device clock (`clientTime`); the server answers `clock_offset` when it is far off.
- Offline checks apply the token's `matching` (`default`, `strict`, `loose`) and `maxAppVersion` (status
  `AppVersionNotAllowed` when `appVersion` is newer). `license` also shows `isExpired` (expired, but its strategy keeps it
  working), `isInGrace` / `graceUntil`, `borrowedUntil`, `maxUses` / `uses`, `isOverage` and `matching`.
- `ERROR_CODES` lists the server's codes, including `deactivation_limit_reached`, `device_banned`, `license_locked`,
  `clock_offset`, `app_version_not_allowed`, `location_not_allowed`, `borrow_not_allowed`, `seat_cooling_down`,
  `use_limit_reached`, `virtual_machine_not_allowed` and `ip_blocked`; `errorCode` and the server's `message` come back as is.
- On `license_not_found`, `license_suspended`, `license_revoked`, `license_expired`, `activation_revoked`, `wrong_machine` and
  `invalid_token` the local license is removed; other errors (network, `402`) keep it.
- Get the public key with `licenserail public-key --pem` or `licenserail init typescript`.

Source: [licenserail-sdks](https://github.com/codeo-engineering/licenserail-sdks) (`typescript/`). Tests (shared vectors in `../test-vectors`): `npm test`.
