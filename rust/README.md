# LicenseRail (Rust)

Client SDK for [LicenseRail](https://licenserail.com) licensing. MIT.

```sh
cargo add licenserail
```

```rust,ignore
use licenserail::{LicenseClient, Options};

let mut client = LicenseClient::new(Options {
    server_url: "https://api.licenserail.com".into(),
    vendor: "ten_6f1a7e2c3b4d4e5f8a9b0c1d2e3f4a5b".into(),
    product: "my-app".into(),
    public_key_pem: PUBLIC_KEY.into(),
    ..Options::default()
})?;
if !client.check().is_valid() {
    println!("{}", client.activate(&license_key, None).message);
}
let can_export = client.license().map_or(false, |l| l.has_feature("export"));
```

- `check()` on every start: offline verification; online refresh when the token is due, or when only the server can clear the
  state (expired, suspended, offline too long, clock problems).
- `activate(key)` on the license screen; floating licenses are checked out and kept alive automatically where the platform allows.
- `deactivate()` frees the seat (needs internet).
- Build `Options` with `..Options::default()` (or `..Default::default()`) after the fields you set: new options are added in
  minor versions, and a literal that lists every field stops compiling when one is.
- `start_trial(None)`: keyless trial for this device (`POST /api/client/v2/trial`; set `key_id`, the environment's public signing
  key id). The trial token is stored and checked like a license (`is_trial()`, the token's `trial: true`) and is never
  refreshed. A keyed license of kind "trial" is an ordinary license: it refreshes and deactivates on the server.
- `borrow(hours)`: floating, keeps the seat for offline use (`borrowed_until`); `return_borrow()` gives it back early. Checked
  locally first: no license gives `no_license`, a license that isn't floating `borrow_not_allowed`, 0 hours `bad_request` (the
  server enforces the license's maximum).
- `consume(count)`: use counting; returns `UseResult { uses, max_uses, .. }`, error code `use_limit_reached` when used up; a
  count of 0 gives `bad_request` without a request.
- Offline rules from the token: `matching` (`strict` / `loose` / default device matching), `max_app_version` (a newer
  `app_version` gives `Status::AppVersionNotAllowed`), `is_expired()` (expired but kept working by its strategy), `in_grace()` /
  `grace_until`, `max_uses` / `uses`, `has_overage()`.
- `Status` has a new variant, `Status::AppVersionNotAllowed` (the app is newer than the license's `maxAppVersion`); a `match`
  on `Status` without a `_` arm needs it added.
- Virtual machines and containers are detected (Windows `Win32_ComputerSystem`, Linux DMI / cpuinfo / cgroup, macOS
  `kern.hv_vmm_present`; `detect_virtual_machine()`) and sent as `virtualMachine` with activations, checkouts and trials.
  Override with `virtual_machine: Some(true|false)`, or set `detect_virtual_machine: false` to send nothing. Hypervisor names
  only (cloud vendor names are not on the list), WSL is not virtual, and the probe runs once per process without a console
  window and with a 5-second timeout (the process is killed); when it can't tell, nothing is sent.
- Activate, refresh, heartbeat, trial and borrow send `clientTime` (UTC); a wrong device clock gives `clock_offset`.
- Error codes are in `error_code`; `error_message(code, None)` / `ERROR_MESSAGES` have fallback texts (for example
  `deactivation_limit_reached`, `device_banned`, `license_locked`, `seat_cooling_down`, `virtual_machine_not_allowed`).
- On `license_not_found`, `license_suspended`, `license_revoked`, `license_expired`, `activation_revoked`, `wrong_machine` and
  `invalid_token` the local license is removed (in `consume` and `borrow` too); other errors (network, `402`,
  `use_limit_reached`, `borrow_not_allowed`) keep it.
- Get the public key with `licenserail public-key --pem` or `licenserail init rust`.

Source: [licenserail-sdks](https://github.com/codeo-engineering/licenserail-sdks) (`rust/`). Tests (shared vectors in `../test-vectors`): `cargo test`.
