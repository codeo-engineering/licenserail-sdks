# Changelog

One version per working day with changes. All packages share the version; only the packages that changed are published, the
others stay on their last published version. The day's last commit carries the tag `vX.Y.Z` (Go: `go/vX.Y.Z`, CLI: `cli/vX.Y.Z`
when they are released).

## 0.1.4 — 2026-12-01

Published: none yet.

License rules in every SDK (.NET, TypeScript, embedded, YouTrack, Python, Go, Rust, Java, C++, Swift, PHP):
- Virtual machine and container detection as in the spec (whole-word hypervisor names, Linux hypervisor flag and container markers, WSL is not virtual; once per process, 5 s timeout, no console window; PHP off by default), sent as `virtualMachine`
- `clientTime` with activate, refresh, checkout, heartbeat, trial and borrow
- Keyless `startTrial` in the desktop SDKs (keyless only when the token says `trial: true`; keyed licenses of kind "trial" refresh and deactivate normally)
- Offline: the token's `matching` (test-vectors/match-strategies.json) and `maxAppVersion` (test-vectors/versions.json, new status `AppVersionNotAllowed`); `expired`, grace, borrowed, uses and overage exposed
- `borrow(hours)`, `returnBorrow()`, `consume(count)`; new error codes incl. `no_license`; YouTrack `consume(ctx, count)`
- CI runs the C++ and PHP rule tests; the YouTrack build works on any path

Breaking for code that relies on exhaustive status switches (new `AppVersionNotAllowed`), Rust `Options` struct literals (use
`..Options::default()`), C++ `detect_virtual_machine()` / Swift `VirtualMachine.detect()` now return an optional, and the C++ ABI
of prebuilt shared libraries (the C interface is unchanged apart from additions).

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
