# licenserail (Python)

```
pip install licenserail
```

```python
from licenserail import LicenseClient

client = LicenseClient(server_url="https://api.licenserail.com", vendor="ten_6f1a7e2c3b4d4e5f8a9b0c1d2e3f4a5b", product="my-app", public_key_pem=PUBLIC_KEY,
                       app_version="2.1.0", key_id="kid_...")  # key_id only for keyless trials
result = client.check()           # offline check, refreshed online when due
if not result.valid:
    client.activate(license_key)  # or client.start_trial() for a keyless trial
if client.license and client.license.has_feature("export"):
    ...
```

- `check()` on every start; `activate(key)` / `deactivate()`; floating licenses are checked out and kept alive with heartbeats.
- `start_trial()`: keyless trial for this device (`POST /api/client/v2/trial`, needs `key_id`, the environment's public signing key
  id). The trial token is stored and checked like a license (`license.is_trial`, the token's `trial: true`) and is never
  refreshed. A keyed license of kind "trial" is an ordinary license: it refreshes and deactivates on the server. The trial
  token is never sent to the server: `refresh()` leaves the trial as it is, `consume()` and `borrow()` return `bad_request`.
- `borrow(hours)`: floating, keeps the seat for offline use (`license.borrowed_until`); `return_borrow()` gives it back early.
  Checked locally first: no license gives `no_license`, a keyless trial or hours below 1 `bad_request`, a license that isn't
  floating `borrow_not_allowed` (the server enforces the license's maximum).
- `return_borrow()` releases the seat of a floating license; on a node-locked license or a keyless trial it returns
  `borrow_not_allowed` without a request (it can never use up a deactivation); with no license it succeeds.
- `consume(count=1)`: use counting; returns `UseResult(uses, max_uses)`, `error_code == "use_limit_reached"` when used up; a count
  below 1 gives `bad_request` without a request.
- `refresh()`, `consume()` and `borrow()` share one rule for removing the local license: a revoking code or `lease_expired`.
  `license_expired` keeps it: the server doesn't deactivate the device, it only refuses the refresh. The status is `Expired`
  (not valid), and `check()` refreshes again (at most once an hour after a `license_expired` answer; `refresh()` always asks), so
  a renewal is picked up without the key.
- Dates: `license.expires_at` is what the offline check enforces (the end of grace with grace days; None when the expiration
  strategy keeps the license working); `license.license_expires_at` is the license's own expiry for showing to the user (None =
  perpetual), never enforced.
- Offline rules from the token: `matching` (`strict` / `loose` / default device matching), `maxAppVersion` (a newer `app_version`
  gives status `AppVersionNotAllowed`), `license.expired` (expired but kept working by its strategy), `license.in_grace` /
  `grace_until`, `max_uses` / `uses`, `overage`.
- Virtual machines and containers are detected (Windows `Win32_ComputerSystem`, Linux DMI / cpuinfo / cgroup, macOS
  `kern.hv_vmm_present`; `detect_virtual_machine()`) and sent as `virtualMachine` with activations, checkouts and trials.
  Hypervisor names only (cloud vendor names are not on the list), WSL is not virtual (a container is, also on a WSL kernel), and the probe runs once per process on a
  background thread, without a console window and with a 5-second timeout. It never starts when the client is created: it starts
  at the first activation, checkout or trial (which wait for it at most 5 seconds), or earlier when you call
  `client.warm_up_virtual_machine_detection()` (returns at once; call it when the app is about to ask for a key or start a trial).
  When it can't tell, nothing is sent.
  Override with `virtual_machine=True|False`, or pass `detect_virtual_machine=False` to send nothing.
- Privacy options (all default `True`): `send_machine_name=False` sends no device name unless you pass `machine_name` (the
  dashboard shows a new device as "Unknown", a device already registered keeps the name it had); `include_disk_id=False` /
  `include_board_id=False` don't collect the disk / board identifier and send `"none"` for that part. Decide before you ship:
  turning the board ID off on a device that is already activated (or turning either one off under the strict matching strategy)
  makes it stop matching (`wrong_machine`); deactivate first, then activate again. With the disk ID off and no board ID (the board
  ID off too, or one the device can't read, e.g. Linux without root), the device is identified only by machine ID and host name;
  if either is missing, activation fails with `device_not_identified`. No effect with a custom `fingerprint=`.
- Every activate, refresh, heartbeat, trial and borrow sends `clientTime` (UTC); a wrong device clock gives `clock_offset`.
- `last_error_code`: why the last refresh failed, also the one `check()` makes (the server's code, or `"network"` when the
  server couldn't be reached); `None` after a successful refresh. The check result itself is unchanged.
- A test license gives one `warnings.warn` per process; `suppress_test_license_warning=True` turns it off.
- Error codes are in `ActivationResult.error_code`; `error_message(code)` / `ERROR_MESSAGES` have fallback texts (for example
  `deactivation_limit_reached`, `device_banned`, `license_locked`, `seat_cooling_down`, `virtual_machine_not_allowed`).

Management API (server side only, needs a secret key): `from licenserail import ManagementClient`.
Tests: `python -m unittest discover -s tests` (runs the shared vectors in `../test-vectors`).
