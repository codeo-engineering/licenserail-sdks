"""The licensing client for a vendor's app (no secrets: only the environment's public key)."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import platform
import re
import secrets
import socket
import subprocess
import threading
import urllib.error
import urllib.request
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

from cryptography.hazmat.primitives import serialization

from .core import (
    REVOKING_CODES, Fingerprint, decode_run_history, encode_run_history, evaluate, fingerprint_matches, hash_component, load_public_key, parse_time,
    verify_token,
)
from .virtualization import CREATE_NO_WINDOW, detect_virtual_machine, start_detection

#: How long check() waits after a license_expired answer before asking the server again (refresh() and activate() always ask).
EXPIRED_RETRY = timedelta(hours=1)
_warned_test = False  # the test-license warning is shown once per process

MESSAGES = {
    "Valid": "The license is valid.",
    "Missing": "No license is activated on this device.",
    "InvalidSignature": "The license file is invalid. Activate it again.",
    "WrongProduct": "The license is for another product.",
    "WrongMachine": "The license belongs to another device.",
    "Expired": "The license has expired.",
    "OfflineTooLong": "Connect to the internet to verify the license.",
    "ClockTampered": "The device's clock looks wrong. Correct it and connect to the internet.",
    "Unverified": "Connect to the internet to verify the license.",
    "Suspended": "The license has been suspended.",
    "AppVersionNotAllowed": "This license doesn't cover this version of the app. Contact your software vendor to upgrade.",
}

#: Fallback text for server error codes (the server's own message is used when it sends one).
ERROR_MESSAGES = {
    "license_not_found": "The license key was not found.",
    "wrong_product": "This license key is not for this product.",
    "wrong_environment": "This license key doesn't work with this build of the app: one is for testing, the other for release. Contact your software vendor.",
    "license_suspended": "The license has been suspended.",
    "license_expired": "The license has expired.",
    "license_in_use": "The license is already in use on another device.",
    "activation_revoked": "The license was removed from this device.",
    "wrong_machine": "The license belongs to another device.",
    "invalid_token": "The license file is invalid. Activate it again.",
    "bad_request": "The request was incomplete or invalid.",
    "license_revoked": "The license has been revoked.",
    "seat_limit_reached": "The license is already in use on its maximum number of devices.",
    "lease_expired": "The floating license lease has expired.",
    "tenant_suspended": "This software can't be licensed right now. Contact your software vendor.",
    "insufficient_balance": "This software can't be activated right now. Contact your software vendor.",
    "rate_limited": "Too many requests. Try again later.",
    "device_not_identified": "This device can't be identified, so a license can't be activated on it.",
    "host_user_limit_exceeded": "This installation has more users than the license allows. Contact your software vendor.",
    "trial_unavailable": "This software has no trial. Contact your software vendor.",
    "trial_host_unverified": "This installation couldn't be confirmed, so a trial can't start. Contact your software vendor.",
    "ip_blocked": "Requests from this network are blocked.",
    "deactivation_limit_reached": "This license can't be removed from more devices. Contact your software vendor.",
    "device_banned": "This device is not allowed to use the license.",
    "license_locked": "The license is locked after too many activation attempts. Contact your software vendor.",
    "clock_offset": "This device's date or time is wrong. Correct it and try again.",
    "app_version_not_allowed": "This license doesn't cover this version of the app.",
    "location_not_allowed": "The license can't be used from this location or network.",
    "portal_disabled": "The customer portal is turned off. Contact your software vendor.",
    "borrow_not_allowed": "This license can't be borrowed for offline use.",
    "seat_cooling_down": "A seat was released recently. Try again in a few minutes.",
    "use_limit_reached": "All uses of this license are used up.",
    "virtual_machine_not_allowed": "The license can't be used on a virtual machine.",
    "trial_ended": "The trial has ended.",
    "network": "Could not connect to the license server.",
    "no_license": "There is no license on this device.",
}


def error_message(code: Optional[str], server_message: Optional[str] = None) -> str:
    """The server's message, or a fallback text for its error code."""
    return server_message or ERROR_MESSAGES.get(code or "", "Server error.")


@dataclass
class License:
    payload: dict

    key = property(lambda self: self.payload.get("licenseKey"))
    customer = property(lambda self: self.payload.get("customer"))
    kind = property(lambda self: self.payload["kind"])
    #: The date the offline check enforces: the end of grace when the license has grace days; None when it never expires or its
    #: expiration strategy (maintain, allow) keeps it working.
    expires_at = property(lambda self: parse_time(self.payload.get("expiresAt")))
    #: The license's own expiry, for showing to the user (None = perpetual). Never enforced; use expires_at for the offline rule.
    license_expires_at = property(lambda self: parse_time(self.payload.get("licenseExpiresAt")))
    offline_until = property(lambda self: parse_time(self.payload["offlineUntil"]))
    is_test = property(lambda self: self.payload.get("test") is True)
    is_floating = property(lambda self: self.payload.get("floating") is True)
    #: A keyless trial (the token's `trial: true`): never refreshed, removed only locally. A keyed license of kind "trial" is an
    #: ordinary license (see kind).
    is_trial = property(lambda self: self.payload.get("trial") is True)
    features = property(lambda self: list(self.payload.get("entitlements") or []))
    metadata = property(lambda self: dict(self.payload.get("metadata") or {}))
    #: Device matching applied offline: "default", "strict" or "loose".
    matching = property(lambda self: self.payload.get("matching") or "default")
    #: The newest app version the license may run, or None.
    max_app_version = property(lambda self: self.payload.get("maxAppVersion"))
    #: The license expired but its expiration strategy keeps it working (maintain or allow).
    expired = property(lambda self: self.payload.get("expired") is True)
    #: End of the grace period after expiry, or None.
    grace_until = property(lambda self: parse_time(self.payload.get("graceUntil")))
    #: The license expired and works until grace_until.
    in_grace = property(lambda self: self.payload.get("graceUntil") is not None)
    #: Floating: the seat is borrowed for offline use until this time, or None.
    borrowed_until = property(lambda self: parse_time(self.payload.get("borrowedUntil")))
    is_borrowed = property(lambda self: self.payload.get("borrowedUntil") is not None)
    max_uses = property(lambda self: self.payload.get("maxUses"))
    uses = property(lambda self: self.payload.get("uses"))
    #: More devices are active than the license's seats (overdraft).
    overage = property(lambda self: self.payload.get("overage") is True)

    def has_feature(self, code: str) -> bool:
        return code in self.features


@dataclass
class CheckResult:
    status: str
    license: Optional[License] = None

    @property
    def valid(self) -> bool:
        return self.status == "Valid"


@dataclass
class ActivationResult:
    success: bool
    message: str
    error_code: Optional[str] = None
    #: The server's Retry-After in seconds on a refusal (rate_limited); None when it sent none.
    retry_after_seconds: Optional[int] = None


@dataclass
class UseResult:
    """Result of consume(): the license's uses so far and its limit."""
    success: bool
    message: str
    error_code: Optional[str] = None
    uses: Optional[int] = None
    max_uses: Optional[int] = None
    #: The server's Retry-After in seconds on a refusal (rate_limited); None when it sent none.
    retry_after_seconds: Optional[int] = None


_RETRY_AFTER = "_retryAfterSeconds"  # kept next to a refusal's code and message; never sent or stored


def _parse_retry_after(value: Optional[str]) -> Optional[int]:
    """A Retry-After header given in seconds (the form the server sends); None when absent or not a number."""
    try:
        n = int((value or "").strip())
    except ValueError:
        return None
    return n if n >= 0 else None


def _retry_after(data: dict) -> Optional[int]:
    return data.get(_RETRY_AFTER)


def _iso_utc(at: datetime) -> str:
    return at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.astimezone(timezone.utc).microsecond // 1000:03d}Z"


def _run(cmd: list[str]) -> Optional[str]:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False, stdin=subprocess.DEVNULL,
                              creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _read(path: str) -> Optional[str]:
    try:
        v = Path(path).read_text().strip()
        return v or None
    except OSError:
        return None


def collect_fingerprint(vendor: str, product: str, include_disk_id: bool = True, include_board_id: bool = True) -> Fingerprint:
    """Hashed device fingerprint (Windows, macOS, Linux). include_disk_id / include_board_id False: that identifier isn't
    collected or sent (no command runs and no file is read just for it; on macOS the system query that gives the serial number
    also returns the board ID, and it is discarded) and its part is "none" (see LicenseClient)."""
    system = platform.system()
    if system == "Windows":
        reg = _run(["reg", "query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid", "/reg:64"]) or ""
        m = re.search(r"MachineGuid\s+REG_SZ\s+(\S+)", reg)
        s = None
        if include_disk_id:
            vol = _run(["cmd", "/c", "vol", os.environ.get("SystemDrive", "C:")]) or ""
            s = re.search(r"([0-9A-F]{4})-([0-9A-F]{4})", vol, re.I)
        board = None
        if include_board_id:
            board = (_run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_ComputerSystemProduct).UUID"]) or "").strip()
        raw = (m.group(1) if m else None, (s.group(1) + s.group(2)).upper() if s else None, socket.gethostname(), board, "windows")
    elif system == "Darwin":
        io = _run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]) or ""  # also gives the machine id (serial number)
        uuid = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', io) if include_board_id else None
        serial = re.search(r'"IOPlatformSerialNumber"\s*=\s*"([^"]+)"', io)
        vol = re.search(r"Volume UUID:\s*([0-9A-F-]+)", _run(["diskutil", "info", "/"]) or "", re.I) if include_disk_id else None
        host = (_run(["scutil", "--get", "LocalHostName"]) or "").strip() or socket.gethostname()
        raw = (serial and serial.group(1), vol and vol.group(1), host, uuid and uuid.group(1), "macos")
    else:
        machine = _read("/etc/machine-id") or _read("/var/lib/dbus/machine-id")
        disk = None
        if include_disk_id:
            for line in (_read("/proc/self/mountinfo") or "").splitlines():
                f = line.split(" ")
                if len(f) > 4 and f[4] == "/" and "-" in f:
                    disk = (_run(["blkid", "-s", "UUID", "-o", "value", f[f.index("-") + 2]]) or "").strip() or None
                    break
        raw = (machine, disk, socket.gethostname(), _read("/sys/class/dmi/id/product_uuid") if include_board_id else None, "linux")
    board = raw[3]
    if board and re.fullmatch(r"[0F-]+", board.replace("-", ""), re.I):
        board = None
    return Fingerprint(hash_component(vendor, product, "machine", raw[0]), hash_component(vendor, product, "disk", raw[1]),
                       hash_component(vendor, product, "host", raw[2]), hash_component(vendor, product, "board", board), raw[4])


def _default_dir(product: str) -> Path:
    if platform.system() == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif platform.system() == "Darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "licenserail" / product


class LicenseClient:
    """Offline verification on every start, online refresh when due, activation, deactivation and floating leases."""

    def __init__(self, server_url: str, vendor: str, product: str, public_key_pem: str, storage_dir: Optional[str] = None,
                 app_version: Optional[str] = None, refresh_on_startup: bool = False, timeout: float = 10.0,
                 fingerprint: Optional[Callable[[], Fingerprint]] = None, now: Optional[Callable[[], datetime]] = None,
                 machine_name: Optional[str] = None, key_id: Optional[str] = None, virtual_machine: Optional[bool] = None,
                 detect_virtual_machine: bool = True, suppress_test_license_warning: bool = False, send_machine_name: bool = True,
                 include_disk_id: bool = True, include_board_id: bool = True):
        """send_machine_name=False: no device name is sent unless the app passes one (machine_name= here or to activate() /
        start_trial()); the computer's host name is never sent and the dashboard shows a new device as "Unknown" (a device
        already registered keeps the name it had).

        include_disk_id=False / include_board_id=False: the disk / board identifier isn't collected or sent (on macOS the system
        query that gives the serial number also returns the board ID, and the SDK discards it) and the fingerprint sends "none"
        for that part. Decide before you ship: turning the board ID off on a device that is already activated (or turning either
        one off under the strict matching strategy) makes it stop matching (wrong_machine); deactivate first, then activate
        again. With the disk ID off and no board ID (the board ID off too, or one the device can't read, e.g. Linux without
        root), the device is identified only by machine ID and host name; if either is missing, activation fails with
        device_not_identified. No effect with a custom fingerprint=."""
        if not server_url or not product or not public_key_pem:
            raise ValueError("server_url, vendor, product and public_key_pem are required")
        #: The organization ID from the dashboard (ten_...; part of every device identity).
        self.vendor = vendor
        self.server_url = server_url.rstrip("/")
        self.product = product
        self._key = load_public_key(public_key_pem)
        self._dir = Path(storage_dir) if storage_dir else _default_dir(product)
        self.app_version = app_version
        self.refresh_on_startup = refresh_on_startup
        self.timeout = timeout
        self._fingerprint_factory = fingerprint or (lambda: collect_fingerprint(vendor, product, include_disk_id, include_board_id))
        self._fp: Optional[Fingerprint] = None
        self._now = now or (lambda: datetime.now(timezone.utc))
        #: The device name sent when the call passes none (None: no name is sent; send_machine_name=False without machine_name=).
        self.machine_name: Optional[str] = machine_name or (socket.gethostname() if send_machine_name else None)
        #: The environment's signing key id from the dashboard (public), needed by start_trial().
        self.key_id = key_id
        #: True/False overrides virtual machine detection; None detects it (unless detect_virtual_machine is False: not sent).
        self._vm_override = virtual_machine
        self._detect_vm = detect_virtual_machine
        self.last_server_message: Optional[str] = None
        #: Why the last refresh (also the one check() makes) failed: the server's code, or "network" when the server couldn't be
        #: reached; None after a successful refresh.
        self.last_error_code: Optional[str] = None
        self._suppress_test_warning = suppress_test_license_warning
        #: The token the server last refused with license_expired: kept, but Expired until a fresh token replaces it; and when
        #: that answer came (self._now()).
        self._expired_token: Optional[str] = None
        self._expired_at: Optional[datetime] = None
        self._heartbeat: Optional[threading.Timer] = None

    # ---------------------------------------------------------------- state

    @property
    def fingerprint(self) -> Fingerprint:
        if self._fp is None:
            self._fp = self._fingerprint_factory()
        return self._fp

    @property
    def virtual_machine(self) -> Optional[bool]:
        """Whether this device is a virtual machine or container, as sent with activations and trials (None: not sent)."""
        if self._vm_override is not None:
            return self._vm_override
        if not self._detect_vm:
            return None
        return detect_virtual_machine()  # once per process; started here unless warm_up_virtual_machine_detection() did it

    def warm_up_virtual_machine_detection(self) -> None:
        """Starts virtual machine detection in the background now and returns at once. The client never starts it when it's
        created; without this call it starts at the first activate(), checkout or start_trial(), which then wait for it (at most
        5 s). Call it when the app is about to ask for a key or start a trial. Once per process; no-op when detection is off or the
        answer is fixed with virtual_machine=."""
        if self._vm_override is None and self._detect_vm:
            start_detection()

    @property
    def license(self) -> Optional[License]:
        payload = self._payload()
        return License(payload) if payload else None

    def message(self, status: str) -> str:
        return self.last_server_message if status == "Missing" and self.last_server_message else MESSAGES[status]

    def evaluate_local(self) -> CheckResult:
        token = self._read("license.lic")
        if not token:
            return CheckResult("Missing")
        payload = verify_token(token, self._key)
        last_seen = decode_run_history(self._read("license.seen"), self.vendor, self.product, self.fingerprint)
        now = self._now()
        if self._expired_token is None:
            at = self._stored_expired_answer(token)
            if at is not None:  # refused as expired before this process started
                self._expired_token, self._expired_at = token, at
        status = evaluate(payload, self.product, self.fingerprint, now, last_seen, self.app_version)
        if status == "Valid" and token == self._expired_token:  # the server said license_expired: valid only after a renewal
            status = "Expired"
        if status in ("Valid", "Expired", "OfflineTooLong") and (last_seen is None or now > last_seen):
            self._write("license.seen", encode_run_history(now, self.vendor, self.product, self.fingerprint))
        global _warned_test
        if payload and payload.get("test") and not self._suppress_test_warning and not _warned_test:
            _warned_test = True  # once per process
            warnings.warn("licenserail: test license, not for production use")
        return CheckResult(status, License(payload) if payload else None)

    def check(self) -> CheckResult:
        """Call on startup: evaluates offline, refreshes online when due or when only the server can clear the state."""
        result = self.evaluate_local()
        if result.license and result.license.payload.get("trial") is True:
            return result  # a keyless trial is never refreshed: it is valid until it expires
        if result.status == "Expired" and self._recently_refused_as_expired():
            return result  # the server said license_expired less than EXPIRED_RETRY ago: asked again after that
        due = result.valid and (self.refresh_on_startup or self._now() >= parse_time(result.license.payload["refreshAfter"]))
        if due or result.status in ("Expired", "Suspended", "OfflineTooLong", "ClockTampered", "Unverified", "AppVersionNotAllowed"):
            anomalies = ["clock_rollback"] if result.status == "ClockTampered" else ["history_missing"] if result.status == "Unverified" else None
            try:
                self.refresh(anomalies)
            except OSError:
                self.last_error_code = "network"  # offline: the local result stands until offlineUntil
            result = self.evaluate_local()
        return result

    # ---------------------------------------------------------------- server calls

    def activate(self, license_key: str, machine_name: Optional[str] = None) -> ActivationResult:
        if not license_key or not license_key.strip():
            return ActivationResult(False, "Enter the license key.", "bad_request")
        if not fingerprint_matches(self.fingerprint, self.fingerprint):  # would only use up a seat
            return ActivationResult(False, ERROR_MESSAGES["device_not_identified"], "device_not_identified")
        body = {"licenseKey": license_key.strip(), "product": self.product, "fingerprint": self.fingerprint.to_json(),
                "appVersion": self.app_version}
        if machine_name or self.machine_name:  # no name: left out
            body["machineName"] = machine_name or self.machine_name
        self._add_device_facts(body)
        # With it the server refuses a key of the other environment (Test or Live) before it takes a seat.
        body["publicKey"] = base64.b64encode(self._key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode("ascii")
        try:
            ok, data = self._post("/api/client/v2/activate", body)
            if not ok and data.get("code") == "bad_request" and "floating" in data.get("message", "").lower():
                ok, data = self._post("/api/client/v2/floating/checkout", body)
        except OSError:
            return ActivationResult(False, ERROR_MESSAGES["network"], "network")
        return self._accept(ok, data, "The license has been activated.")

    checkout = activate

    def start_trial(self, key_id: Optional[str] = None, machine_name: Optional[str] = None) -> ActivationResult:
        """Starts (or gets back) this device's keyless trial. The trial token is stored and checked like a license (kind "trial")
        and is never refreshed. key_id: the environment's signing key id (default: the key_id option)."""
        key_id = key_id or self.key_id
        if not key_id:
            return ActivationResult(False, "key_id is required to start a trial.", "bad_request")
        if not fingerprint_matches(self.fingerprint, self.fingerprint):
            return ActivationResult(False, ERROR_MESSAGES["device_not_identified"], "device_not_identified")
        body = {"keyId": key_id, "product": self.product, "fingerprint": self.fingerprint.to_json(),
                "appVersion": self.app_version}
        if machine_name or self.machine_name:  # no name: left out
            body["machineName"] = machine_name or self.machine_name
        self._add_device_facts(body)
        try:
            ok, data = self._post("/api/client/v2/trial", body)
        except OSError:
            return ActivationResult(False, ERROR_MESSAGES["network"], "network")
        return self._accept(ok, data, "The trial has started.")

    def borrow(self, hours: int) -> ActivationResult:
        """Floating: keeps this device's seat for offline use for `hours` (up to the license's limit); stores the new token."""
        token = self._read("license.lic")
        if not token:
            return ActivationResult(False, ERROR_MESSAGES["no_license"], "no_license")
        payload = verify_token(token, self._key) or {}
        if payload.get("trial") is True:  # a keyless trial isn't an activation: its token is never sent
            return ActivationResult(False, "A trial can't be borrowed.", "bad_request")
        if not isinstance(hours, int) or isinstance(hours, bool) or hours < 1:  # the server enforces the license's maximum
            return ActivationResult(False, "Borrow for at least one hour.", "bad_request")
        if payload.get("floating") is not True:
            return ActivationResult(False, ERROR_MESSAGES["borrow_not_allowed"], "borrow_not_allowed")
        try:
            ok, data = self._post("/api/client/v2/floating/borrow",
                                  {"token": token, "fingerprint": self.fingerprint.to_json(), "hours": int(hours),
                                   "appVersion": self.app_version, "clientTime": self._client_time()})
        except OSError:
            return ActivationResult(False, ERROR_MESSAGES["network"], "network")
        if not ok:
            self._forget_if_revoked(data, token)
            return ActivationResult(False, error_message(data.get("code"), data.get("message")), data.get("code"), _retry_after(data))
        if not self._save_if_valid(data.get("token", "")):
            return ActivationResult(False, "The server returned an invalid license.", "invalid_token")
        return ActivationResult(True, "The license is borrowed for offline use.")

    def return_borrow(self) -> ActivationResult:
        """Returns a floating seat early (releases it). On a node-locked license or a keyless trial it returns
        borrow_not_allowed without a request, so it can never use up a deactivation."""
        token = self._read("license.lic")
        if not token:
            return ActivationResult(True, "There is no license on this device.")
        payload = verify_token(token, self._key)
        if not payload or payload.get("floating") is not True or payload.get("trial") is True:
            return ActivationResult(False, ERROR_MESSAGES["borrow_not_allowed"], "borrow_not_allowed")
        return self.release()

    def consume(self, count: int = 1) -> UseResult:
        """Use counting: records `count` uses of the license. error_code "use_limit_reached" when they're used up."""
        token = self._read("license.lic")
        if not token:
            return UseResult(False, ERROR_MESSAGES["no_license"], "no_license")
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            return UseResult(False, "count must be at least 1.", "bad_request")
        if (verify_token(token, self._key) or {}).get("trial") is True:  # a keyless trial isn't an activation: never sent
            return UseResult(False, "Uses can't be recorded during a trial.", "bad_request")
        try:
            ok, data = self._post("/api/client/v2/use", {"token": token, "fingerprint": self.fingerprint.to_json(), "count": int(count)})
        except OSError:
            return UseResult(False, ERROR_MESSAGES["network"], "network")
        if not ok:
            self._forget_if_revoked(data, token)
            return UseResult(False, error_message(data.get("code"), data.get("message")), data.get("code"), retry_after_seconds=_retry_after(data))
        return UseResult(True, "The use has been recorded.", None, data.get("uses"), data.get("maxUses"))

    def release(self) -> ActivationResult:
        return self.deactivate()

    def deactivate(self) -> ActivationResult:
        self._stop_heartbeat()
        token = self._read("license.lic")
        if not token:
            return ActivationResult(True, "There is no license on this device.")
        payload = verify_token(token, self._key) or {}
        if payload.get("trial") is True:  # a keyless trial has no seat to free
            self._delete("license.lic")
            self._delete("license.expired")
            return ActivationResult(True, "The license has been removed from this device.")
        floating = payload.get("floating") is True
        try:
            ok, data = self._post("/api/client/v2/floating/release" if floating else "/api/client/v2/deactivate",
                                  {"token": token, "fingerprint": self.fingerprint.to_json()})
        except OSError:
            return ActivationResult(False, "Removing the license needs an internet connection.", "network")
        if not ok and data.get("code") not in REVOKING_CODES:
            return ActivationResult(False, error_message(data.get("code"), data.get("message")), data.get("code"), _retry_after(data))
        self._delete("license.lic")
        self._delete("license.expired")
        if not ok and data.get("code") == "wrong_machine":
            return ActivationResult(False, data["message"], "wrong_machine")
        return ActivationResult(True, "The license has been removed from this device.")

    def refresh(self, anomalies: Optional[list] = None) -> None:
        token = self._read("license.lic")
        if not token:
            return
        payload = verify_token(token, self._key) or {}
        if payload.get("trial") is True:
            return  # a keyless trial is never refreshed: the server would refuse its token with invalid_token, a revoking code
        floating = payload.get("floating") is True
        ok, data = self._post("/api/client/v2/floating/heartbeat" if floating else "/api/client/v2/refresh",
                              {"token": token, "fingerprint": self.fingerprint.to_json(), "appVersion": self.app_version, "anomalies": anomalies,
                               "clientTime": self._client_time()})
        self.last_error_code = None if ok else (data.get("code") or "network")  # no code: not the license server's answer
        if ok:
            fresh = data.get("token", "")
            self._save_if_valid(fresh)
            # A suspension comes as a signed token, not an error: name it, so the app can say why (both were empty), and clear
            # an older message once the license is fine again (it stayed after a successful refresh).
            suspended = (verify_token(fresh, self._key) or {}).get("suspended") is True
            self.last_error_code = "license_suspended" if suspended else None
            self.last_server_message = error_message("license_suspended") if suspended else None
        else:
            self._forget_if_revoked(data, token)

    # ---------------------------------------------------------------- internals

    def _client_time(self) -> str:
        return _iso_utc(self._now())

    def _add_device_facts(self, body: dict) -> None:
        """virtualMachine (when known) and clientTime, sent with activations, checkouts and trials."""
        vm = self.virtual_machine
        if vm is not None:
            body["virtualMachine"] = vm
        body["clientTime"] = self._client_time()

    def _recently_refused_as_expired(self) -> bool:
        """Whether the stored token got license_expired less than EXPIRED_RETRY ago (check() then doesn't ask again)."""
        token = self._read("license.lic")
        return (bool(token) and token == self._expired_token and self._expired_at is not None
                and self._now() - self._expired_at < EXPIRED_RETRY)

    def _forget_if_revoked(self, data: dict, token: str) -> None:
        """The one rule refresh(), consume() and borrow() share: a revoking code or lease_expired removes the local license.
        license_expired keeps it (the device stays activated on the server) but marks this token Expired, so the app is told and
        the next check() refreshes again (at most once per EXPIRED_RETRY); a renewal is picked up by that refresh without
        entering the key."""
        if data.get("code") in REVOKING_CODES or data.get("code") == "lease_expired":
            self._stop_heartbeat()
            self._delete("license.lic")
            self._delete("license.expired")
            self.last_server_message = data.get("message")
        elif data.get("code") == "license_expired":
            self._expired_token, self._expired_at = token, self._now()
            self.last_server_message = data.get("message")
            # Kept next to the license, so a restart doesn't turn the refused token Valid again until refreshAfter (2026-12-04).
            self._write("license.expired", json.dumps({"token": _token_hash(token), "at": int(self._expired_at.timestamp())}))

    def _stored_expired_answer(self, token: str) -> Optional[datetime]:
        """When the stored token was refused with license_expired, from license.expired; None for another token."""
        try:
            d = json.loads(self._read("license.expired") or "null")
            if d["token"] != _token_hash(token) or not isinstance(d["at"], int):
                return None
            return datetime.fromtimestamp(d["at"], timezone.utc)
        except (ValueError, TypeError, KeyError, OverflowError, OSError):
            return None

    def _accept(self, ok: bool, data: dict, success: str) -> ActivationResult:
        if not ok:
            return ActivationResult(False, error_message(data.get("code"), data.get("message")), data.get("code"), _retry_after(data))
        if not self._save_if_valid(data.get("token", "")):
            return ActivationResult(False, "The server returned an invalid license.", "invalid_token")
        result = self.evaluate_local()
        if result.license and result.license.is_floating:
            self._start_heartbeat()
        return ActivationResult(True, success) if result.valid else ActivationResult(False, MESSAGES[result.status], result.status)

    def _start_heartbeat(self) -> None:
        self._stop_heartbeat()
        payload = self._payload()
        if not payload or not payload.get("floating"):
            return
        interval = max(30.0, (parse_time(payload["offlineUntil"]) - parse_time(payload["issuedAt"])).total_seconds() / 2)

        def beat():
            try:
                self.refresh()
            except OSError:
                pass
            self._start_heartbeat()

        self._heartbeat = threading.Timer(interval, beat)
        self._heartbeat.daemon = True
        self._heartbeat.start()

    def _stop_heartbeat(self) -> None:
        if self._heartbeat:
            self._heartbeat.cancel()
            self._heartbeat = None

    def _post(self, path: str, body: dict) -> tuple[bool, dict]:
        request = urllib.request.Request(self.server_url + path, data=json.dumps(body).encode(), method="POST",
                                         headers={"Content-Type": "application/json", "User-Agent": "licenserail-python/0.1"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                text = response.read().decode()
                data = json.loads(text) if text else {}
        except urllib.error.HTTPError as e:
            try:
                data = json.loads(e.read().decode() or "{}")
            except (OSError, ValueError, http.client.HTTPException):
                data = None
            data = data if isinstance(data, dict) else {"message": f"Server error ({e.code})."}
            retry_after = _parse_retry_after(e.headers.get("Retry-After") if e.headers else None)
            if retry_after is not None:
                data[_RETRY_AFTER] = retry_after
            return False, data
        except (ValueError, http.client.HTTPException) as e:
            # Not our server (a captive portal, a proxy) or a broken connection: the same as being offline.
            raise ConnectionError(f"unexpected response from the license server: {e}") from e
        if not isinstance(data, dict):
            raise ConnectionError("unexpected response from the license server")
        return True, data

    def _save_if_valid(self, token: str) -> bool:
        payload = verify_token(token, self._key)
        if not payload or str(payload.get("product", "")).lower() != self.product.lower():
            return False
        self._write("license.lic", token)
        self._write("license.seen", encode_run_history(self._now(), self.vendor, self.product, self.fingerprint))
        return True

    def _payload(self) -> Optional[dict]:
        token = self._read("license.lic")
        return verify_token(token, self._key) if token else None

    def _read(self, name: str) -> Optional[str]:
        return _read(str(self._dir / name))

    def _write(self, name: str, value: str) -> None:
        # Only this user can read the files (the license key is in them): the folder 0700, each file written 0600 to a new name
        # and moved into place, so an existing file's wider mode, or a link planted under its name, is replaced, not followed.
        self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = self._dir / f"{name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(value)
            os.replace(temp, self._dir / name)
        except BaseException:
            temp.unlink(missing_ok=True)
            raise

    def _delete(self, name: str) -> None:
        try:
            (self._dir / name).unlink()
        except FileNotFoundError:
            pass
