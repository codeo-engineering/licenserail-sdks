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
  id). The trial token is stored and checked like a license (`license.is_trial`) and is never refreshed.
- `borrow(hours)`: floating, keeps the seat for offline use (`license.borrowed_until`); `return_borrow()` gives it back early.
- `consume(count=1)`: use counting; returns `UseResult(uses, max_uses)`, `error_code == "use_limit_reached"` when used up.
- Offline rules from the token: `matching` (`strict` / `loose` / default device matching), `maxAppVersion` (a newer `app_version`
  gives status `AppVersionNotAllowed`), `license.expired` (expired but kept working by its strategy), `license.in_grace` /
  `grace_until`, `max_uses` / `uses`, `overage`.
- Virtual machines and containers are detected (Windows `Win32_ComputerSystem`, Linux DMI / cpuinfo / cgroup, macOS
  `kern.hv_vmm_present`; `detect_virtual_machine()`) and sent as `virtualMachine` with activations, checkouts and trials.
  Override with `virtual_machine=True|False`, or pass `detect_virtual_machine=False` to send nothing.
- Every activate, refresh, heartbeat, trial and borrow sends `clientTime` (UTC); a wrong device clock gives `clock_offset`.
- Error codes are in `ActivationResult.error_code`; `error_message(code)` / `ERROR_MESSAGES` have fallback texts (for example
  `deactivation_limit_reached`, `device_banned`, `license_locked`, `seat_cooling_down`, `virtual_machine_not_allowed`).

Management API (server side only, needs a secret key): `from licenserail import ManagementClient`.
Tests: `python -m unittest discover -s tests` (runs the shared vectors in `../test-vectors`).
