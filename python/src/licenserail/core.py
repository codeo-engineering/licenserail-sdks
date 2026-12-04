"""Offline license logic shared by every LicenseRail SDK (see the test vectors)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

UNAVAILABLE = "none"
CLOCK_TOLERANCE = timedelta(minutes=10)
ISSUED_AT_TOLERANCE = timedelta(days=1)

#: Platforms whose apps run inside a host (an installation, not a computer): matched exactly.
HOST_PLATFORMS = frozenset({"youtrack"})

#: Error codes on which the local license is deleted; others (network, 402...) keep it. license_expired isn't one: the server
#: keeps the device activated, so the license stays, is reported Expired and is refreshed again; a renewal makes it valid.
REVOKING_CODES = frozenset({
    "license_not_found", "activation_revoked", "wrong_machine", "invalid_token", "license_revoked",
})

STATUSES = ("Valid", "Missing", "InvalidSignature", "WrongProduct", "WrongMachine", "Expired", "OfflineTooLong",
            "ClockTampered", "Unverified", "Suspended", "AppVersionNotAllowed")


@dataclass(frozen=True)
class Fingerprint:
    machine_id: str
    disk_id: str
    host_name: str
    board_id: str
    os: Optional[str] = None

    @staticmethod
    def from_json(d: dict) -> "Fingerprint":
        return Fingerprint(d.get("machineId", ""), d.get("diskId", ""), d.get("hostName", ""), d.get("boardId", ""), d.get("os"))

    def to_json(self) -> dict:
        d = {"machineId": self.machine_id, "diskId": self.disk_id, "hostName": self.host_name, "boardId": self.board_id}
        if self.os:
            d["os"] = self.os
        return d


def _b64url_decode(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def load_public_key(pem: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise ValueError("not an EC public key")
    return key


def verify_token(token: str, public_key: Any) -> Optional[dict]:
    """Verifies the ECDSA P-256 / SHA-256 signature (IEEE P1363 r||s) and returns the payload dict, or None."""
    if not token or not isinstance(token, str):
        return None
    parts = token.strip().split(".")
    if len(parts) != 2:
        return None
    try:
        key = load_public_key(public_key) if isinstance(public_key, str) else public_key
        signature = _b64url_decode(parts[1])
        if len(signature) != 64:
            return None
        der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
        key.verify(der, parts[0].encode("ascii"), ec.ECDSA(hashes.SHA256()))
        payload = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        return payload if isinstance(payload, dict) and "fingerprint" in payload else None
    except (InvalidSignature, ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError):
        return None


def hash_component(vendor: str, product: str, part: str, raw: Optional[str]) -> str:
    """vendor = the organization ID (ten_..., never changes). hex(SHA256(vendor + ":" + product + ":" + part + ":" + upper(trim(raw)))); blank -> "none"."""
    if raw is None or raw.strip() == "":
        return UNAVAILABLE
    return hashlib.sha256(f"{vendor}:{product}:{part}:{raw.strip().upper()}".encode("utf-8")).hexdigest()


def _available(v: Optional[str]) -> bool:
    return bool(v) and v != UNAVAILABLE


def _same(a: Optional[str], b: Optional[str]) -> bool:
    return _available(a) and a == b


def _is_host(fp: Fingerprint) -> bool:
    return bool(fp.os) and fp.os.lower() in HOST_PLATFORMS


def fingerprint_matches(registered: Fingerprint, presented: Fingerprint, strategy: Optional[str] = None) -> bool:
    """Whether `presented` is the device `registered` was issued for. `strategy` is the token's `matching`: None/"default"
    (board id + one other, or 2 of 3 without a board id), "strict" (every registered part) or "loose" (any one part).
    Host installations always match exactly."""
    host = _is_host(registered) or _is_host(presented)
    if strategy in ("strict", "loose") and not host:
        if registered.os and presented.os and registered.os.lower() != presented.os.lower():
            return False
        parts = [(a, b) for a, b in ((registered.machine_id, presented.machine_id), (registered.disk_id, presented.disk_id),
                                     (registered.host_name, presented.host_name), (registered.board_id, presented.board_id))
                 if _available(a)]
        if strategy == "strict":
            return bool(parts) and all(_same(a, b) for a, b in parts)
        return any(_same(a, b) for a, b in parts)
    if host:
        return (registered.os or "").lower() == (presented.os or "").lower() and _same(registered.machine_id, presented.machine_id)
    if registered.os and presented.os and registered.os.lower() != presented.os.lower():
        return False
    matches = sum(1 for a, b in ((registered.machine_id, presented.machine_id), (registered.disk_id, presented.disk_id),
                                 (registered.host_name, presented.host_name)) if _same(a, b))
    if _available(registered.board_id):
        return _same(registered.board_id, presented.board_id) and matches >= 1
    return matches >= 2


def parse_time(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    # .NET writes up to 7 fractional digits; Python accepts 6.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


#: Whitespace trimmed from versions: the same set as .NET's char.IsWhiteSpace (Unicode whitespace incl. U+00A0 no-break space,
#: tabs and newlines). Python's str.strip() also removes U+001C-U+001F, which the server keeps, so the set is explicit.
_VERSION_WHITESPACE = "".join(map(chr, (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029,
                                         0x202F, 0x205F, 0x3000)))


def _trim_version(v: Optional[str]) -> str:
    return (v or "").strip(_VERSION_WHITESPACE)


def _utf16_length(text: str) -> int:
    """Length in UTF-16 code units (what the server counts): characters outside the BMP count as 2."""
    return len(text.encode("utf-16-le")) // 2


def _version_parts(v: Optional[str]) -> list[int]:
    """test-vectors/versions.json: the leading run of ASCII digits and dots after a 'v'; a part above 2147483647 counts as 0."""
    core = re.match(r"[0-9.]*", _trim_version(v).lstrip("vV")).group(0)
    return [int(p) if int(p) <= 2147483647 else 0 for p in core.split(".") if p]


def is_version(v: Optional[str]) -> bool:
    """A version the server accepts: after trimming Unicode whitespace, 1-50 UTF-16 code units starting with an ASCII digit
    ("1.10.2", "2.0-beta")."""
    if not isinstance(v, str):
        return False
    t = _trim_version(v)
    return 0 < _utf16_length(t) <= 50 and "0" <= t[0] <= "9"


def compare_versions(a: str, b: str) -> int:
    """"1.10.2" > "1.9"; missing parts are 0; anything after the numbers (-beta, +build) is ignored. Returns -1, 0 or 1."""
    x, y = _version_parts(a), _version_parts(b)
    for i in range(max(len(x), len(y))):
        p, q = x[i] if i < len(x) else 0, y[i] if i < len(y) else 0
        if p != q:
            return -1 if p < q else 1
    return 0


def evaluate(payload: Optional[dict], product: str, machine: Fingerprint, now: datetime, last_seen: Optional[datetime],
             app_version: Optional[str] = None) -> str:
    """The offline check. The token's `matching` picks the device rule; `app_version` (optional) is compared with its
    `maxAppVersion`. A token with `expired: true` (no `expiresAt`) or `graceUntil` stays Valid."""
    if not payload:
        return "InvalidSignature"
    if str(payload.get("product", "")).lower() != product.lower():
        return "WrongProduct"
    if not fingerprint_matches(Fingerprint.from_json(payload["fingerprint"]), machine, payload.get("matching")):
        return "WrongMachine"
    if payload.get("suspended"):
        return "Suspended"
    max_version = payload.get("maxAppVersion")
    if is_version(app_version) and is_version(max_version) and compare_versions(app_version, max_version) > 0:
        return "AppVersionNotAllowed"
    if last_seen is None:
        return "Unverified"
    if now + ISSUED_AT_TOLERANCE < parse_time(payload["issuedAt"]) or now + CLOCK_TOLERANCE < last_seen:
        return "ClockTampered"
    expires = parse_time(payload.get("expiresAt"))
    if expires is not None and now >= expires:
        return "Expired"
    if now >= parse_time(payload["offlineUntil"]):
        return "OfflineTooLong"
    return "Valid"


def _history_mac(ms: str, vendor: str, product: str, machine: Fingerprint) -> str:
    key = hashlib.sha256(f"{vendor}:run-history:{product}:{machine.machine_id}:{machine.board_id}".encode()).digest()
    return hmac.new(key, ms.encode(), hashlib.sha256).hexdigest()[:32].upper()


def encode_run_history(at: datetime, vendor: str, product: str, machine: Fingerprint) -> str:
    ms = str(int(at.timestamp() * 1000))
    return f"{ms}.{_history_mac(ms, vendor, product, machine)}"


def decode_run_history(value: Optional[str], vendor: str, product: str, machine: Fingerprint) -> Optional[datetime]:
    if not value:
        return None
    parts = value.strip().split(".")
    if len(parts) != 2 or not re.fullmatch(r"\d{1,15}", parts[0]):
        return None
    if not hmac.compare_digest(parts[1], _history_mac(parts[0], vendor, product, machine)):
        return None
    return datetime.fromtimestamp(int(parts[0]) / 1000, tz=timezone.utc)
