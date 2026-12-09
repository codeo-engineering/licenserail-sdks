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
  state (expired, suspended, offline too long, clock problems). `last_error_code()` says why the last refresh (also the one
  inside `check()`) failed: `network` when the server couldn't be reached, otherwise the server's code; None after a success.
  The `check()` result itself is the local one either way.
- A test license prints `[licenserail] Test license: not for production use.` on stderr, once per process; set
  `suppress_test_license_warning: true` to turn it off.
- `activate(key)` on the license screen; floating licenses are checked out and kept alive automatically where the platform allows.
- `deactivate()` frees the seat (needs internet).
- Build `Options` with `..Options::default()` (or `..Default::default()`) after the fields you set: new options are added in
  minor versions, and a literal that lists every field stops compiling when one is.
- `start_trial(None)`: keyless trial for this device (`POST /api/client/v2/trial`; set `key_id`, the environment's public signing
  key id). The trial token is stored and checked like a license (`is_trial()`, the token's `trial: true`) and is never
  refreshed: `refresh()` leaves it as it is, and `consume()` / `borrow()` give `bad_request` without a request. A keyed
  license of kind "trial" is an ordinary license: it refreshes and deactivates on the server.
- `borrow(hours)`: floating, keeps the seat for offline use (`borrowed_until`). Checked locally first: no license gives
  `no_license`, a keyless trial or 0 hours `bad_request`, a license that isn't floating `borrow_not_allowed` (the server
  enforces the license's maximum).
- `return_borrow()` releases a floating license's seat early. With no license it succeeds; a node-locked license, a keyless
  trial or a token that doesn't verify gives `borrow_not_allowed` without a request (so it never uses up a move).
- `refresh()`, `consume()` and `borrow()` share one rule for removing the local license: a revoking code (below) or
  `lease_expired`.
- `consume(count)`: use counting; returns `UseResult { uses, max_uses, .. }`, error code `use_limit_reached` when used up; a
  count of 0 gives `bad_request` without a request.
- Offline rules from the token: `matching` (`strict` / `loose` / default device matching), `max_app_version` (a newer
  `app_version` gives `Status::AppVersionNotAllowed`), `is_expired()` (expired but kept working by its strategy), `in_grace()` /
  `grace_until`, `max_uses` / `uses`, `has_overage()`. `expires_at` is what the offline check enforces (the end of grace;
  None when the strategy keeps the license working); show `license_expires_at`, the license's own expiry (None: perpetual,
  never enforced).
- `Status` has a new variant, `Status::AppVersionNotAllowed` (the app is newer than the license's `maxAppVersion`); a `match`
  on `Status` without a `_` arm needs it added.
- Virtual machines and containers are detected (Windows `Win32_ComputerSystem`, Linux DMI / cpuinfo / cgroup, macOS
  `kern.hv_vmm_present`; `detect_virtual_machine()`) and sent as `virtualMachine` with activations, checkouts and trials.
  Override with `virtual_machine: Some(true|false)`, or set `detect_virtual_machine: false` to send nothing. Hypervisor names
  only (cloud vendor names are not on the list), WSL is not virtual (a container on a WSL2 host, such as Docker Desktop, is),
  and the probe runs once per process without a console
  window and with a 5-second timeout (the process is killed), on a background thread. It never starts when the client is
  created: it starts at the first activation, checkout or trial (which wait for it at most until that timeout), or earlier
  when you call `client.warm_up_virtual_machine_detection()` (returns at once; call it when the app is about to ask for a key
  or start a trial). When it can't tell, nothing is sent.
- Privacy options (all default `true`): `send_machine_name: false` sends no device name unless the app passes one (to
  `activate` / `start_trial` or as `machine_name`; the dashboard shows a new device as "Unknown", a device already registered
  keeps the name it had); `include_disk_id: false` / `include_board_id: false` don't collect that identifier and send "none"
  instead (no effect with a custom `fingerprint`). Decide before you ship: turning the board id off on a device that is already
  activated (or turning either one off under the strict matching strategy) makes it stop matching (`wrong_machine`); deactivate
  first, then activate again. With the disk id off and no board id (the board id off too, or one the device can't read, e.g.
  Linux without root), the device is identified only by machine id and host name; if either is missing, activation fails with
  `device_not_identified`.
- Device fingerprint, as in the other SDKs: the Linux disk id is the root filesystem's UUID (`blkid`); on Windows the disk id
  is the serial of `C:`, or of `%SystemDrive%` when `C:` has none.
- Activate, refresh, heartbeat, trial and borrow send `clientTime` (UTC); a wrong device clock gives `clock_offset`.
- Error codes are in `error_code`; `error_message(code, None)` / `ERROR_MESSAGES` have fallback texts (for example
  `deactivation_limit_reached`, `device_banned`, `license_locked`, `seat_cooling_down`, `virtual_machine_not_allowed`).
- On `license_not_found`, `license_revoked`, `activation_revoked`, `wrong_machine` and `invalid_token` the
  local license is removed (in `consume` and `borrow` too); other errors (network, `402`, `use_limit_reached`,
  `borrow_not_allowed`) keep it.
- `license_expired` keeps the local license: the server doesn't deactivate the device, it only refuses the refresh. The status
  is `Status::Expired` (not valid), and `check()` refreshes again, so a renewal is picked up without the key. For the same
  token `check()` asks at most once an hour (`EXPIRED_RETRY`, in memory only); an explicit `refresh()` always asks.
- Get the public key with `licenserail public-key --pem` or `licenserail init rust`.

Source: [licenserail-sdks](https://github.com/codeo-engineering/licenserail-sdks) (`rust/`). Tests (shared vectors in `../test-vectors`): `cargo test`.
