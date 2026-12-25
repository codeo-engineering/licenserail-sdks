# Changelog

One version per working day with changes. All packages share the version; only the packages that changed are published, the
others stay on their last published version. The day's last commit carries the tag `vX.Y.Z` (Go: `go/vX.Y.Z`, CLI: `cli/vX.Y.Z`
when they are released).

## Unreleased

## 1.0.0 — 2026-12-25

All packages are published with this version.

- All SDKs send the app's public key with an activation or checkout, so the server can refuse a license key of the other environment (a Test key in a Live build, or the other way round) with the new code `wrong_environment`, before it uses a seat or is charged. Before, the server registered the device and the SDK then rejected the license with "The server returned an invalid license". No code change is needed, except where an app calls `activateRequest` of the embedded package itself: pass `publicKeyPem`. Apps with earlier versions work as before (YouTrack 26007-353)
- TypeScript: `checkout()` returns `invalid_token` when the license from the server isn't signed with the app's public key (a Test key in a Live build), as `activate()` does. It said "Floating license checked out" though nothing was stored. The other SDKs were right already (YouTrack 26007-353)
- CLI: `billing top-up` points to the dashboard; it could never start a payment (that needs a signed-in Owner) (YouTrack 26007-353)
- CLI: `env show` follows the API key given to `login --token` (YouTrack 26007-353)
- READMEs of C++, Java, PHP and Swift: complete install lines and imports (YouTrack 26007-353)
- Go and C++: a README in each folder (install line and links to the docs), so GitHub and pkg.go.dev show one; the CLI README links the site and the CLI docs (YouTrack 26007-335)

## 0.1.10 — 2026-12-15

Published: npm (`@codeo-engineering/licenserail`, `-embedded`, `-youtrack`), PyPI, NuGet, crates.io, Maven Central, Packagist, Swift (licenserail-swift `0.1.10`), Go (`go/v0.1.10`), C++ (`v0.1.10`) and the CLI release (`cli/v0.1.10`).

- All SDKs: the stored license files (they hold the license key) are readable by this user only: the folder is created 0700 and each file is written 0600 under a new name and moved into place, so a file left with a wider mode, or a link planted under its name, is replaced rather than followed (TypeScript, Python, Go, Rust, Java including the Android install id, .NET, Swift, C++, PHP; YouTrack 26007-312). The CLI writes its config (which holds the token) the same way
- PHP outside WordPress: the default folder is `<temp>/licenserail-<user id>/<product>` instead of one shared by every user, and it is used only when it is this user's own and closed to others (otherwise activation fails with a message asking for `storageDir`; checks don't throw). Files in the old `<temp>/licenserail/<product>` are moved on first use if they are this user's, keeping the install id so the site stays the same device (YouTrack 26007-312)

## 0.1.9 — 2026-12-10

Published: npm (`@codeo-engineering/licenserail`, `-embedded`, `-youtrack`), PyPI, NuGet, crates.io, Maven Central, Packagist, Swift (licenserail-swift `0.1.9`), Go (`go/v0.1.9`), C++ (`v0.1.9`) and the CLI release (`cli/v0.1.9`).

- npm packages are back under `@codeo-engineering/licenserail`, `-embedded` and `-youtrack`, the developer's organization; only 0.1.8 was published as `@codeo-solutions/...`
- Java: the javadoc footer builds on any Windows code page
- All SDKs: an option to send no device name (`sendMachineName`; Go `OmitMachineName`): when off, no name from the computer is sent and a name the app passes is still sent (YouTrack 26007-175). Options to leave the disk and board ids out of the fingerprint (`includeDiskId`, `includeBoardId`; Go `ExcludeDiskID`, `ExcludeBoardID`): the SDK doesn't read them and sends `none` (YouTrack 26007-176); PHP has only the first, as its site fingerprint never reads them. Defaults unchanged. Test vectors: two match cases for a device without disk and board ids. Compatibility: new fields on Rust `Options` (use `..Default::default()` in struct literals), three new components on the Java `LicenseOptions` record (constructors kept), C++ `Options`/`Client` layout changed (rebuild; the C ABI only gains setters), Python `client.machine_name` may be `None`
- Copyright and author: the LICENSE files, package metadata (npm, NuGet, Maven, Composer, PyPI, crates.io), the YouTrack package README and the bundle banner name Codeo Mühendislik ve Bilişim Teknolojileri Sanayi Ticaret Limited Şirketi, the owner of LicenseRail, instead of Codeo Solutions Limited (YouTrack 26007-270)

- CLI: `licenserail login` with an email says that a new address gets an account, what creating one confirms, and links to the Terms and the Privacy Policy (YouTrack 26007-179)
- CLI: `licenserail connector stripe` for the no-code Stripe connector: `status`, `connect` / `replace-key` (separate `--consent`, key from a hidden prompt; a warning when it is passed with `--api-key`), `rotate-webhook`, `settings`, `disconnect`, `prices`, `map` / `unmap`, `events`, `retry` (26007-252, 26007-258)

- CLI: `licenserail import lemonsqueezy` imports license keys, activations, customers and products from Lemon Squeezy through
  the new `/api/v2/imports` (26007-187). A dry run always comes first and its report is shown; `--run` then asks (or takes
  `--yes`) and imports with progress; `--map <variant>=<product id|code|create>` (repeatable) and `--map-file mapping.json`
  choose the products, `--keep-key` keeps the Lemon Squeezy key for live sync. The key comes from `--api-key`,
  `LEMONSQUEEZY_API_KEY` or a prompt that doesn't echo, and is never printed. Also `import confirm <id>`, `import status <id>
  [--wait]`, `import list [--status]`, `import cancel <id>`, `import skipped <id>` (CSV). In Live an agent's confirmation needs
  approval; the CLI prints the exact `import confirm ... --approval apr_...` to repeat (a plain rerun would start a new dry run)

- CLI: `import` review fixes (26007-237). Whether a person can answer is now a real terminal check (`golang.org/x/term`):
  stdin from `/dev/null`/`NUL` used to pass for a terminal. Without a terminal `--run` needs `--yes` and the key prompt says to
  pass `--api-key` or `LEMONSQUEEZY_API_KEY`; a declined or unanswered "Import? [y/N]" now exits 1 (it exited 0). Waiting
  (`--run`, `--wait`) takes `--timeout` (default `30m`, `0` = no limit) and on timeout prints the job id and the
  `import status <id> --wait` that follows it, exiting 1; a 429 (honouring `Retry-After`), 5xx or network error while
  waiting is retried with backoff instead of ending the command. The hidden key prompt now uses `term.ReadPassword`. The
  README leads with the prompt and warns that `--api-key`/`export` leave the key in shell history. Re-review: a 429's
  `Retry-After` is capped at 5 minutes, waiting gives up after at most 20 failed reads in a row (it took 21), and in Git Bash
  (mintty) on Windows the "no terminal" messages suggest `winpty licenserail …` or Windows Terminal/PowerShell

- CLI: a whole-number flag that isn't a number (`--seats abc`, `--lease-minutes 1x`, `--count`, `--trial-days`,
  `--offline-grace-days`) stops the command with an error; it used to be sent as 0, and `--seats 0` now means unlimited
  activations (26007-202); such a flag given without a number (`--seats` at the end, `--seats=`) is refused too instead
  of being ignored (26007-205)

## Repository, 2026-12-09 (no package changes)

- OpenAPI: refreshed from the API (it was from 2026-11-27): adds `delete_trial` (deletes one keyless trial and its device data; agents need approval in Live, 26007-266) and every operation added since (trial extension, email trials, blocked addresses, borrowing and uses, copy to Live, imports, Stripe connector)

## Repository, 2026-12-08 (no package changes)

- OpenAPI: `delete_license` deletes a license and its devices, used or not (API change, Ek A #12)
- SECURITY.md: report vulnerabilities to security@licenserail.com or privately on GitHub (private vulnerability reporting is on); links the full policy
- `.gitignore`: local `*.exe` builds
- CHANGELOG: 0.1.8 lists the registries it is published on (it still said "none yet")

## 0.1.8 — 2026-12-04

Published: npm (`@codeo-solutions/licenserail`, `-embedded`, `-youtrack`), PyPI, NuGet, crates.io, Maven Central (`com.licenserail:licenserail`), Packagist, Swift (licenserail-swift `0.1.8`), Go (`go/v0.1.8`), C++ (`v0.1.8`) and the CLI release (`cli/v0.1.8`); checked on the registries on 2026-12-08.

- PHP (WordPress): the license, its history and the install id are stored in the site's options instead of `wp-content/uploads/licenserail`, which web servers often serve to anyone (exposing the license token); files left there by earlier versions are moved into options and deleted on first use, keeping the same device identity. `storageDir` still stores files where you choose
- Swift and PHP: `startTrial` takes a device name like `activate` does (`startTrial(machineName:)`, `startTrial(?string $machineName)`); the computer's name stays the default
- npm packages move to the Codeo Solutions organization: `@codeo-solutions/licenserail`, `@codeo-solutions/licenserail-embedded`,
  `@codeo-solutions/licenserail-youtrack` (were `@codeo-engineering/...`, which get deprecated after the first release)
- `tools/npm-placeholders`: placeholder packages that hold the unscoped names `licenserail`, `licenserail-embedded` and
  `licenserail-youtrack` (unpublished on 2026-11-26 and free for anyone to take); each only throws an error naming the scoped package
- CLI: global flags work before the command too (`licenserail --json products list`, as the docs show, failed with "unknown
  command"); `--help` anywhere shows the help (`login --help` started a real sign-in)
- CLI security: `keys create --restricted` without `--scope` is refused (it created a full-access key, because no scopes means no
  restriction); `isAgent` is only sent with `--agent`, so keys made from an agent session stay marked as agent keys
- CLI: unknown flags are refused instead of ignored; `--product` takes a code as well as an id; new flags `products --trial-days
  --trials-on-vms`, `licenses update --floating --lease-minutes --clear-expiry`, `activations deactivate --ban`, `events list
  --starting-after`; `test activate` exits 1 when the activation fails; two-step sign-in for scripts (`login --email x --no-wait`,
  then `login --login-id <id> --code <code>`); errors show the message of every body shape (sign-in ProblemDetails, empty 429
  with Retry-After) instead of a bare "HTTP 4xx"; `mcp config --client cursor` prints Cursor's `mcpServers` format
- All SDKs know all 32 server error codes with the same fallback message (`test-vectors/error-messages.json`, checked by every SDK's rules tests): Go, Python and Rust missed 5 codes, Java and PHP had messages for about 15, none had `host_user_limit_exceeded`, `trial_host_unverified` or `portal_disabled`. New `retryAfterSeconds` on 429 in .NET, Go, Python, Java, PHP, TypeScript and embedded (from `Retry-After`); an empty 429 becomes `rate_limited`. embedded and youtrack report `network` instead of `network_error` / `http_<status>`, like the other SDKs. Swift is not compiled on this machine; CI checks it
- All SDKs keep the local license on `license_expired` (it was removed with the revoking codes, so a renewed license needed its key again, although the server keeps the device activated): the status is `Expired` (not valid) and the next check refreshes again, so a renewal is picked up without re-entering the key; consume and borrow keep it too. After a `license_expired` answer the automatic retry runs at most once an hour (check() in .NET, TypeScript, Go, Python, Java, Swift, Rust, C++ and PHP, refresh() in embedded unless forced, check() in youtrack; PHP stores the time as `license.expired` (a hash of the refused token and the time) because every page load is a new process, as WordPress licensing clients such as EDD cache license checks); an explicit refresh or activation is never held back. The other revoking codes and `lease_expired` are unchanged
- All SDKs keep the local license on `license_suspended` too: a suspension is temporary, refresh already kept the server's suspended token, but borrow and consume removed the license, so a resumed license needed its key again
- Device identification parity: Java on Linux falls back to /etc/hostname and HOSTNAME when the host name can't be read (activations failed with `device_not_identified`), and Java, Rust and C++ on Linux and Swift on macOS now send the disk id like Go and .NET (root filesystem UUID via blkid; `diskutil` Volume UUID); Go, Rust, Java and C++ try `%SystemDrive%` on Windows when C: has no serial (machines with Windows on C: keep the same value); only components that were empty change. A container on a WSL2 kernel (Docker Desktop) now counts as a container in all 9 SDKs. The test-license warning goes to stderr (`error_log` in PHP, `warnings.warn` in Python) once per process, with a new switch `SuppressTestLicenseWarning` / `suppressTestLicenseWarning` / `suppress_test_license_warning`. `lastErrorCode` (new in .NET, TypeScript, Python, Go and Rust) is `network` after a check that couldn't reach the server and is cleared by a successful refresh
- Swift on Linux collects a fingerprint (machine-id, DMI product UUID, root volume UUID via blkid, host name: the Go and .NET sources); it sent no ids, so every activation was refused with `device_not_identified`. Swift tests now also run here on Linux in Docker (18/18)
- All SDKs: a `license_expired` refusal is stored next to the license (`license.expired`: sha256 of the token and the time), so a restart keeps the license Expired; it used to be held only in memory, and a new process reported the refused token Valid until refreshAfter. .NET: an app restarted with a floating seat keeps heartbeating (the heartbeat started only in ActivateAsync, so the lease ran out while the app ran)
- CLI: with `--json` errors are JSON on stdout too (`{"error": {code, message, status}}`, exit 1; approvals exit 3), and `env show` prints JSON; `env use live` with a CLI session is refused with the way to Live (it switched, then every command failed with `live_not_allowed`); the two-step login no longer prints "Signed in as  "
- All SDKs: a suspension (a signed token marked suspended) sets the last error code to `license_suspended` and the last server message to the suspension text, so the app can say why (both were empty); a good refresh clears both (the old message stayed)

## 0.1.7 — 2026-12-03

Published: none yet.

- Java: works on Android (8.0 / API 26 and newer). It used `java.net.http` (absent on Android, so the client failed when it was
  created), the JDK-only `SHA256withECDSAinP1363Format` (every token would have been invalid) and Java 9-17 library calls
  Android lacks (`HexFormat`, `List.of`, `String.strip`, `Files.readString`...). Requests now use `HttpURLConnection`; signatures
  are verified as DER with `SHA256withECDSA`; behaviour on the desktop is unchanged (all vectors and rule checks pass)
- Java on Android: `storageDir` is required; the device is a random install id kept there plus `Build.MODEL` (like iOS
  `identifierForVendor`), with os `android`; the machine name is the device model
- Java: the build checks the code against the Android 8.0 API (animal-sniffer), so a JDK-only call fails the build (run on the
  previous version, it lists exactly the calls fixed here)
- Test vectors: tokens in a later format (a format prefix, an extra signature part) must be refused
- `examples/ios-device-test`: an App Playground that runs the Swift SDK on a real iPhone or iPad (activate, offline, refresh,
  restart, deactivate), for the device test

## Repository, 2026-12-02 (no package changes)

- Swift and PHP published as 0.1.6 through the mirror repositories `licenserail-swift` and `licenserail-php`; PHP is on Packagist
- Release workflow: a release reuses this commit's earlier successful SDK tests (push CI or an earlier release) and end-to-end run
  instead of repeating them; publishing jobs run when those passed or were reused, never after a failure
- Release workflow: after a PHP release it asks Packagist to update `licenserail/licenserail` (secrets `PACKAGIST_USERNAME`,
  `PACKAGIST_TOKEN`; skipped with a warning until they exist)
- CLI: `--customer` is optional on `licenses create`

## 0.1.6 — 2026-12-01

Published: see below.

- Swift: the U+FEFF version case is tested directly (Darwin's JSON parser drops a leading U+FEFF), so the macOS CI passes
- Release: npm packages publish with trusted publishing (no token); `npm-all` publishes the three after one test run

## 0.1.5 — 2026-12-01

Published: none yet.

- Management clients: start and check trials for verified emails (`CreateEmailTrialAsync` / `CheckEmailTrialAsync` in .NET,
  `createEmailTrial` / `checkEmailTrial` in TypeScript, `create_email_trial` / `check_email_trial` in Python)

## 0.1.4 — 2026-12-01

Published: none yet.

License rules in every SDK (.NET, TypeScript, embedded, YouTrack, Python, Go, Rust, Java, C++, Swift, PHP):
- Virtual machine and container detection as in the spec (whole-word hypervisor names, Linux hypervisor flag and container markers, WSL is not virtual; once per process, 5 s timeout, no console window; PHP off by default), sent as `virtualMachine`
- `clientTime` with activate, refresh, checkout, heartbeat, trial and borrow
- Keyless `startTrial` in the desktop SDKs (keyless only when the token says `trial: true`; keyed licenses of kind "trial" refresh and deactivate normally)
- Offline: the token's `matching` (test-vectors/match-strategies.json) and `maxAppVersion` (test-vectors/versions.json, new status `AppVersionNotAllowed`); `expired`, grace, borrowed, uses and overage exposed
- `borrow(hours)`, `returnBorrow()` (floating licenses only; never uses up a move), `consume(count)`; new error codes incl. `no_license`;
  YouTrack `consume(ctx, count)` and `returnBorrow(ctx)`; keyless trials are never sent to refresh, consume or borrow
- `licenseExpiresAt` (the license's own expiry, for display); `expiresAt` stays what the offline check enforces
- refresh, consume and borrow remove the local license on the same codes (revoking codes and `lease_expired`)
- Java `VirtualMachines.tryDetect()` (Optional), C++ `is_virtual_machine()`; Swift builds on Linux with swift-crypto (Linux-only dependency)
- The virtual machine probe never runs at app start: it starts at the first activate, checkout or trial (at most 5 s) or when the app
  calls `warmUpVirtualMachineDetection()` (each language's naming); the app refreshes online at once when the offline check says
  `AppVersionNotAllowed`
- CI builds Swift on Linux and the C++ SDK with MSVC on Windows
- CI runs the C++ and PHP rule tests; the YouTrack build works on any path

Breaking for code that relies on exhaustive status switches (new `AppVersionNotAllowed`), Rust `Options` struct literals (use
`..Options::default()`) and `Payload` struct literals (new public fields), Java `VirtualMachines.detect()` returning false instead of
null when unknown, the TypeScript sync `isVirtualMachine()` returning false while the async probe runs, `isTrial` now true only for
keyless trials, C++ `detect_virtual_machine()` / Swift `VirtualMachine.detect()` now return an optional, and the C++ ABI
of prebuilt shared libraries (`Options`, `Payload`; the C interface is unchanged apart from additions such as `licenserail_refresh`,
`licenserail_return_borrow`, `licenserail_license_expires_at`).

## 0.1.3 — 2026-11-30

Published: none yet (the CLI change ships with the next CLI release).

- CLI: `keys delete <id>` (`keys revoke` still works); `keys list` shows last use instead of the revoked date, since deleted keys are no longer listed.

## 0.1.2 — 2026-11-27

Published: `@codeo-engineering/licenserail-youtrack`.

- licenserail-youtrack: the License page also stores the instance's address, so `startTrial(ctx)` called from the app's own code
  sends it (0.1.1 sent no address there and the trial was refused).
- OpenAPI: the trial request's `host` field and the `trial_host_unverified` error.
- READMEs: trials need an instance reachable from the internet.

## 0.1.1 — 2026-11-27

Published: `@codeo-engineering/licenserail-embedded`, `@codeo-engineering/licenserail-youtrack`.

- Keyless trials from apps inside a host send the installation (`host: {instanceId, baseUrls}`); `startTrial(keyId, host)` in
  licenserail-embedded. The API now starts a YouTrack trial only for an instance that confirms its id at its address, so
  YouTrack apps need this version for trials (license keys work with 0.1.0 too).
- licenserail-youtrack: the license page passes the instance's address; the trial card says the instance must be reachable from
  the internet.

## 0.1.0 — 2026-11-26

First release: npm (`@codeo-engineering/licenserail`, `-embedded`, `-youtrack`), PyPI, crates.io, NuGet, Maven Central, Go
(`go/v0.1.0`), C++ (`v0.1.0`). The CLI release is a draft. Built from 2026-11-19:

- SDKs for .NET, TypeScript, Python, Go, Rust, Java, Swift, C++ (with a C ABI) and PHP on shared test vectors; the licenserail CLI.
- licenserail-embedded (client core for apps inside a host platform) and licenserail-youtrack.
- Devices that can't be identified get a clear error and take no seat.
- Release workflow started by hand, end-to-end tests against a real API, NuGet trusted publishing.
