# @codeo-engineering/licenserail-youtrack

Sell your YouTrack app with LicenseRail license keys: activation per YouTrack instance, keyless trials, per-user limits
and a ready **License** page in the administration menu. Built on [`@codeo-engineering/licenserail-embedded`](../embedded); everything that
ends up in your app is readable JavaScript, as JetBrains Marketplace requires.

Needs YouTrack 2026.2 or later (async HTTP).

## Add it to your app

```sh
npx @codeo-engineering/licenserail-youtrack add ./my-app \
  --vendor ten_... --product my-app --key-id <key id> --public-key public-key.pem
```

Take the values from the LicenseRail dashboard: the organization id from Settings, the key id and public key from API keys.
The command:

- copies `licenserail-core.js`, `licenserail.js`, `licenserail-license.js` and the `widgets/licenserail-license` page,
- writes `licenserail-config.js` (once; none of its values is a secret),
- adds the secret `licenseKey` setting to `settings.json`, the storage fields to `entity-extensions.json`, and the License
  page to `manifest.json` (and raises `minYouTrackVersion` to 2026.2).

Run it again to update the LicenseRail files. For apps built with Vite, pass `--backend src` (the folder that holds your
backend `.js` files).

## Check the license in your handlers

```js
const licenserail = require('./licenserail');

exports.httpHandler = {
  endpoints: [{
    method: 'GET', path: 'summary',
    handle(ctx) {
      const license = licenserail.check(ctx);          // offline: no network call
      if (!license.valid) { ctx.response.statusCode = 402; ctx.response.json({ error: 'license_required' }); return; }
      if (licenserail.hasFeature(ctx, 'advanced-reports')) { /* ... */ }
    },
  }],
  asyncFunctions: licenserail.asyncFunctions,            // lets check() schedule the daily refresh
};
```

`check(ctx)` returns `{ valid, status, summary }`; `summary` has `isTrial` (keyless trials only; a keyed license of kind
`trial` is an ordinary license that refreshes and is released on the server), `expiresAt` (what the offline check enforces:
the end of grace, or null when the expiration strategy keeps the license working), `licenseExpiresAt` (the license's own
expiry for display, null = perpetual; never enforced; `status(ctx)` and the License page show it), `entitlements`, `metadata`,
`maxHostUsers`, `hostUserPolicy`, `hostUsersOverLimit`, `expired` (expired but kept working), `inGrace` / `graceUntil`,
`maxAppVersion`, `maxUses` / `uses`, `borrowedUntil`, `overage` and `matching`. `status` is `AppVersionNotAllowed` when
`appVersion` in `licenserail-config.js` is newer than the license's `maxAppVersion`; `check(ctx)` then schedules a refresh at
once (at most every 5 minutes) instead of waiting a day, so an app updated before the license expires gets a new cap (a keyless
trial is not refreshed). Requests carry the instance's clock
(`clientTime`); the server refuses them when it is far off (`clock_offset`). The License page and its endpoints are for
administrators only and never return the key or the token.

### Use-limited licenses

```js
// in a handler that declares asyncFunctions: licenserail.asyncFunctions
if (!licenserail.consume(ctx, 1)) { /* not sent: no license, or a count below 1 (see status(ctx).lastError) */ }
```

`consume(ctx, count = 1)` counts uses on the license server with async HTTP, like refresh. The answer arrives later:
`status(ctx)` then shows the server's `uses` / `maxUses`, or `lastError` (`use_limit_reached` when they are used up). It
returns false without a request for a count that isn't a whole number of at least 1 (`bad_request`) or when there is no
license (`no_license`), and for a keyless trial (`bad_request`: a trial is never sent to the server; `refresh` skips it too).
Like refresh, only a revoking code (for example `license_revoked`) or `lease_expired` removes the license; other refusals keep
it. `license_expired` keeps it too (the server doesn't deactivate the installation): `check(ctx)` and `status(ctx)` report
`Expired` (not valid, `lastError.code` is `license_expired`), and `check(ctx)` schedules a refresh at most hourly, so a
renewal is picked up without entering the key again.

`returnBorrow(ctx)` releases the seat of a floating license early (async, like deactivate). On a node-locked license or a
keyless trial it sends nothing, stores `borrow_not_allowed` as `lastError` and returns false, so it never uses up a
deactivation. Without a license there is nothing to return: it sends nothing, clears `lastError` and returns true (like the
other SDKs).

## How it works

- **Installation:** the License page reads the instance id (`/api/config` → `uuid`) and the backend licenses that instance.
  The backend can't read the id itself, so activation and trials start once an administrator has opened the page. If the id
  ever changes (a move or a restore), activate again and release the old instance in LicenseRail.
- **License key:** the administrator enters it in the app's settings (a secret setting). YouTrack sends it only as
  `Authorization: Bearer`; scripts never see it.
- **Activation, trial, refresh, release, consume:** async HTTP (`postAsync`); the answer is stored in app storage and the page
  shows the result. The license is refreshed daily; network errors keep it working until its offline period ends.
- **Users:** the instance's user count is sent with activations and refreshes; the license decides (block, warn or report).
- **Trials:** one per YouTrack instance, reinstalls included; no key ships with the app. LicenseRail confirms the instance at its
  address first, so it must be reachable from the internet (self-hosted behind a firewall: give a trial key instead). Needs 0.1.2
  or later for trials started from your own code.

## Changes

- 2026-12-01: additions only, existing apps keep working. New: `consume(ctx, count)` and its async function
  `licenserailUsed`; the `AppVersionNotAllowed` status (when `appVersion` is newer than the license's `maxAppVersion`). Changed
  behaviour: `summary.isTrial` is true only for keyless trials, so a keyed license of kind `trial` is refreshed and released on
  the server; versions compare like the server (a part above 2147483647 counts as 0).

## Marketplace listing

JetBrains asks you to disclose calls to a license server. Suggested text: *"The app contacts LicenseRail
(api.licenserail.com), operated by Codeo Mühendislik ve Bilişim Teknolojileri Sanayi Ticaret Limited Şirketi, to activate and verify its license. It sends the license key,
the app version, the number of users of this YouTrack instance, and a hashed identifier of the instance."* Link your
privacy policy, and use a custom license (EULA) rather than an open-source one; see the end-user license template in the
LicenseRail docs.

## Develop and test

`npm test` builds `dist/app-files` and runs the app files against a fake YouTrack runtime (async HTTP, storage, settings,
permissions), including a run without web or Node globals. `example/` is a minimal app; add LicenseRail to it with the
command above.
