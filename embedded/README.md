# @codeo-engineering/licenserail-embedded

The LicenseRail client core for apps that run **inside a host platform**. The server accepts the platform `youtrack` today.
No dependencies and no Node APIs: it needs ES2020 (BigInt) and nothing else, so it also runs where `TextEncoder`,
`atob` and `crypto.subtle` are missing (YouTrack app backends).

- Offline verification of LicenseRail tokens (ECDSA P-256, IEEE P1363) with a bundled verifier, or WebCrypto when the host has it.
  The bundled verifier passes all 262 Project Wycheproof P1363 cases.
- Installation identity: `installationFingerprint(vendor, product, platform, installationId)` licenses one installation of
  the host (for example a YouTrack instance) instead of a computer.
- Request builders and response reading for activation (key in `Authorization: Bearer` or the body), refresh, deactivation,
  floating leases (with borrowing), use counting and keyless trials — no I/O of their own, so callback-style hosts can send them.
- `createLicenseClient(...)`: a ready client for hosts that can await `fetch`.

For YouTrack apps use [`@codeo-engineering/licenserail-youtrack`](../youtrack), which wires this core into app settings, storage, async HTTP
and an admin page.

## Ready client (hosts with fetch)

```js
import { createLicenseClient, installationFingerprint } from '@codeo-engineering/licenserail-embedded'

const client = createLicenseClient({
  apiUrl: 'https://api.licenserail.com',
  publicKeyPem: PUBLIC_KEY_PEM,                 // from the dashboard; not a secret
  product: 'my-app',
  fingerprint: installationFingerprint(VENDOR_ID, 'my-app', 'youtrack', installationId),
  storage: { get: (k) => localStorage.getItem(k), set: (k, v) => localStorage.setItem(k, v), remove: (k) => localStorage.removeItem(k) },
  appVersion: '1.2.0',
})

await client.startTrial(KEY_ID, { instanceId: installationId, baseUrls: ['https://acme.youtrack.cloud'] })
                                                // keyless trial, once per installation; the server confirms the
                                                // instance at its address, so it must be reachable from the internet
await client.activate(licenseKey)               // a license key
const { status, summary } = await client.state()   // offline check: 'Valid', 'Expired', 'OfflineTooLong', ...
await client.refresh()                          // when the token asks for it; keeps the license on network errors
await client.deactivate()                       // release this installation
await client.consume(1)                         // use-limited license: { ok, uses, maxUses } or { ok: false, code }
await client.borrow(24)                         // floating: keep the seat offline for 24 hours; returnBorrow() gives it back
```

`summary` has `isTrial` (keyless trials only: the token says `trial: true`; a keyed license of kind `trial` is an ordinary
license that refreshes and deactivates), `expiresAt` (what the offline check enforces: the end of grace, or null when the
expiration strategy keeps the license working), `licenseExpiresAt` (the license's own expiry for display, null = perpetual;
never enforced), `entitlements`, `metadata`, `maxHostUsers`, `hostUserPolicy`,
`hostUsersOverLimit`, `expired` (expired, but its expiration strategy keeps it working), `inGrace` / `graceUntil`,
`maxAppVersion`, `maxUses` / `uses`, `borrowedUntil`, `overage` and `matching`. Pass `hostUsers: () => count` when the license
is priced per host user. `state()` checks `appVersion` against the license's `maxAppVersion` (status `AppVersionNotAllowed`;
`refresh()` then asks the server at once instead of waiting for `refreshAfter`, so an app updated before the license expires
gets a new cap; a keyless trial is not refreshed) and applies the token's `matching` (installations always match exactly). Every request carries the device clock as
`clientTime`; the server refuses requests when it is far off (`clock_offset`). `consume(count)` and `borrow(hours)` refuse a
count or hours below 1 (`bad_request`) and a missing license (`no_license`) without a request; `borrow` also refuses a license
that isn't a checked-out floating one (`borrow_not_allowed`). Refresh, consume and borrow remove the local license only on a
revoking code or `lease_expired`; any other refusal keeps it. `license_expired` keeps it too (the server doesn't deactivate the
device): `state()` then reports `Expired`, and `refresh()` asks the server again (an `Expired` license doesn't wait for
`refreshAfter`), at most once an hour unless `force` is set, so a renewal is picked up without entering the key. `activate()`
is never held back. A keyless trial (`trial: true`) is never sent to the server:
`refresh()` (even with `force`) returns it as it is, `consume()` and `borrow()` return `bad_request`. `returnBorrow()`
releases the seat of a floating license; on a node-locked license or a keyless trial it returns `borrow_not_allowed` without a
request, so it never uses up a deactivation.

## Core functions (any host)

| Function | Purpose |
|---|---|
| `verifyToken(token, pem)` / `verifyTokenAsync(token, pem)` | Signature check; returns the payload or null |
| `evaluate(payload, product, fingerprint, now, lastSeen, appVersion?)` | Offline status, identical in every LicenseRail SDK (token `matching`, `maxAppVersion`) |
| `fingerprintMatches(registered, presented, strategy?)`, `compareVersions(a, b)`, `isVersion(v)` | Device matching (`default`, `strict`, `loose`) and the server's version rules (`test-vectors/versions.json`) |
| `summarize(payload, hostUsers?)`, `hasFeature(payload, code)` | What to show and which features to unlock |
| `activateRequest`, `refreshRequest`, `deactivateRequest`, `trialRequest`, `borrowRequest`, `consumeRequest` | `{method, url, headers, body}` to send; give `activateRequest` your `publicKeyPem`, so that a license key of the other environment is refused before it uses a seat; `clientTime` defaults to now (`null`, an invalid Date or a string that isn't a date leaves it out) |
| `readResponse(status, body, retryAfter?)` | Token, or an error `{ code, message, revokesLocalLicense, retryLater, retryAfterSeconds? }` (`retryAfter`: the Retry-After header, if the host can read it) |
| `readUseResponse(status, body, retryAfter?)` | The answer to `consumeRequest`: `{ ok: true, uses, maxUses }` or the same error shape |
| `ERROR_MESSAGES`, `errorMessage(code, serverMessage?)` | The English fallback text for every server error code, the same in every LicenseRail SDK (`test-vectors/error-messages.json`); used when a response has no message |
| `refreshDueAt(payload)` | When to refresh (null for trials) |

## Changes

- 2026-12-04: a failed request, or an answer that isn't the license server's, now has the code `network` (was `network_error`
  and `http_<status>`), the same as the other LicenseRail SDKs. A response without a message gets the fallback text for its
  code (`ERROR_MESSAGES`). New: `retryAfterSeconds` on errors when the server sends Retry-After (429); a custom `Transport`
  can return `retryAfter` (the header's value) for it.
- 2026-12-01: additions only, existing calls keep working. New: the `AppVersionNotAllowed` status (an added member of
  `LicenseStatus`: a `Record<LicenseStatus, ...>` or an exhaustive `switch` needs an entry for it), `borrowRequest`,
  `consumeRequest`, `readUseResponse`, and `borrow()`, `returnBorrow()` and `consume()` on the client. Changed behaviour:
  `summary.isTrial` is true only for keyless trials (`trial: true`), an invalid `clientTime` is left out instead of throwing,
  and versions with a 10-digit part up to 2147483647 compare like the server.

Build: `npm run build` writes ES modules to `dist/esm` and CommonJS (for `require()`, e.g. YouTrack apps) to `dist/cjs`.
Tests: `npm test` (shared vectors, Wycheproof, a sandbox without web/Node globals, the client).
