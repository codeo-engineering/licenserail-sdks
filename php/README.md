# LicenseRail (PHP / WordPress)

Client SDK for [LicenseRail](https://licenserail.com) licensing. MIT.

```sh
composer require licenserail/licenserail
```

```php
require __DIR__ . '/vendor/autoload.php';   // Composer; leave out if your app already loads it

use LicenseRail\LicenseClient;

$client = new LicenseClient(['serverUrl' => 'https://api.licenserail.com', 'vendor' => 'ten_6f1a7e2c3b4d4e5f8a9b0c1d2e3f4a5b', 'product' => 'my-plugin', 'publicKeyPem' => $pem]);
$result = $client->check();                 // per site: site host + install id
if (!$result->isValid()) { echo $client->activate($licenseKey)->message; }
$canExport = $client->license()?->hasFeature('export');
```

- `check()` on every start: offline verification; online refresh when the token is due, or when only the server can clear the
  state (expired, suspended, offline too long, clock problems).
- `activate(key)` on the license screen; floating licenses are checked out and kept alive automatically where the platform allows.
- `deactivate()` frees the seat (needs internet).
- Storage: in WordPress the license is kept in the site's options (database), never under `wp-content/uploads`, which web servers
  often serve to anyone; versions up to 0.1.7 stored files there and they are moved on first use. Elsewhere, or with `'storageDir'`,
  files are written to that folder, readable by the site's user only (default: `licenserail-<user id>/<product>` in the system
  temp folder, used only when it is that user's own; the temp folder is often cleared on restart, and on Windows it can be
  shared (IIS), so set `'storageDir'` to a lasting folder only the site's user can read): keep it outside the web root.
- `startTrial()` starts (or gets back) this site's keyless trial; pass `'keyId'` (the environment's public key id). The trial token is
  stored and checked like a license: `license()->isTrial()` (the token says `trial: true`), valid until `expiresAt`, never refreshed.
  A keyed license of kind `trial` is an ordinary license: it refreshes and `deactivate()` frees its seat on the server.
- Floating: `borrow($hours)` keeps the seat for offline use (`license()->borrowedUntil()`); `returnBorrow()` (the same as releasing
  the seat with `deactivate()`) returns it early.
- Use counts: `consume($count)` returns a `UseResult` (`uses`, `maxUses`); `use_limit_reached` once they're used up. Without a license
  `consume()` and `borrow()` return `no_license`; `consume($count < 1)`, `borrow($hours < 1)` and both during a keyless trial return
  `bad_request` without a request. `refresh()` leaves a keyless trial as it is.
- Offline the token's `matching` (strict/loose) and `maxAppVersion` are applied (a newer `appVersion` gives `AppVersionNotAllowed`).
  `license()->isExpired()` (expired but kept working), `isInGrace()`/`graceUntil()`, `maxUses()`/`uses()` and `isOverage()` tell the
  plugin what to show. `license()->licenseExpiresAt()` is the license's own expiry for display (null = perpetual); `expiresAt()` is
  what the offline check enforces (the end of grace; null when the license keeps working).
- **Virtual machine detection is off by default** in this server-side SDK: almost every web host is a virtual machine or a
  container, so a product that refuses virtual machines would refuse nearly every site. `'detectVirtualMachine' => true` turns it
  on: on Linux the server is checked (DMI hypervisor names, the cpuinfo hypervisor flag, container markers; WSL is not virtual, a container on a WSL2 host is) and
  `virtualMachine` is sent with activations, checkouts and trials (`$client->virtualMachine()`). `'virtualMachine' => true|false`
  sends a value of your own. Detection never runs in the constructor: the first activation, checkout or trial runs it (a few file
  reads, no shell command, so there is no warm-up method: nothing would run in the background in PHP). Every call sends the
  server's clock as `clientTime`. `check()` refreshes online at once when the offline check gives `AppVersionNotAllowed`.
- `'sendMachineName' => false` sends no device name unless you pass one to `activate()` / `startTrial()` (the dashboard shows a
  new device as "Unknown", a device already registered keeps the name it had). The site fingerprint (site host + install id)
  never reads disk or board identifiers: they are always sent as "none",
  so there are no disk/board options.
- Server refusals come back as `errorCode` (constants in `ErrorCodes`, e.g. `device_banned`, `license_locked`, `clock_offset`,
  `app_version_not_allowed`, `location_not_allowed`, `seat_cooling_down`, `deactivation_limit_reached`, `virtual_machine_not_allowed`,
  `ip_blocked`); they keep the local license. `$client->lastErrorCode` holds the last refused refresh (`network`
  when the server couldn't be reached, null after a successful refresh). `check()` writes a test-license warning with `error_log`
  once per process; `'suppressTestLicenseWarning' => true` turns it off. `message` is the server's
  text, or `ErrorCodes::messageOr($code, null)` (the same English fallback in every LicenseRail SDK) when it sent none. On a 429
  `retryAfterSeconds` holds the server's Retry-After.
- `'transport' => fn(string $url, string $json, int $timeout): ?array` replaces the HTTP call (`[status, body]` or
  `[status, body, headers]`, null = offline).
- On `license_not_found`, `license_revoked`, `activation_revoked`, `wrong_machine` and `invalid_token` the
  local license is removed; other errors (network, `402`) keep it.
- `license_expired` keeps the local license: the server doesn't deactivate the site, it only refuses the refresh. The status
  is `'Expired'` (not valid), and `check()` refreshes again at most once an hour (the time is stored as `license.expired`, a
  hash of the refused token and the time, so page loads don't wait on the server), so a renewal is picked up without the key.
- Get the public key with `licenserail public-key --pem` or `licenserail init php`.

Developed in [licenserail-sdks](https://github.com/codeo-engineering/licenserail-sdks) (`php/`); this code is copied from there on every release, send changes there. Tests: `composer test`
(shared vectors in `../test-vectors`, plus `tests/rules.php`).
