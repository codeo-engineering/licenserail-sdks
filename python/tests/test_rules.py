import base64
import json
import pathlib
import socket
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402

from licenserail import License, LicenseClient  # noqa: E402
from licenserail.client import ERROR_MESSAGES, EXPIRED_RETRY, _parse_retry_after, error_message  # noqa: E402
from licenserail import client as client_module  # noqa: E402
from licenserail.client import collect_fingerprint  # noqa: E402
from licenserail.core import UNAVAILABLE, Fingerprint, compare_versions, evaluate, is_version  # noqa: E402
from licenserail import virtualization  # noqa: E402
from licenserail.virtualization import (  # noqa: E402
    cgroup_is_container, cpuinfo_has_hypervisor, is_vm_vendor, is_wsl, linux_is_virtual, parse_windows_system, sysctl_is_vm,
)

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
FP = Fingerprint("m", "d", "h", "b", "windows")


def payload(**extra):
    p = {"licenseId": "l", "activationId": "a", "licenseKey": "K", "product": "app", "customer": "C", "kind": "full",
         "issuedAt": "2026-11-30T12:00:00Z", "refreshAfter": "2026-12-10T12:00:00Z", "offlineUntil": "2026-12-20T12:00:00Z",
         "fingerprint": FP.to_json(), "suspended": False}
    p.update(extra)
    return p


class Detection(unittest.TestCase):
    def test_vendors(self):
        for maker, model in [("VMware, Inc.", "VMware Virtual Platform"), ("innotek GmbH", "VirtualBox"), ("QEMU", "Standard PC (Q35 + ICH9, 2009)"),
                             ("Red Hat", "KVM"), ("Xen", "HVM domU"), ("Parallels Software International Inc.", "Parallels Virtual Platform"),
                             ("Microsoft Corporation", "Virtual Machine"), ("QEMU", "KVM Virtual Machine"), ("BHYVE", "BHYVE"),
                             ("Bochs", "Bochs"), ("vmware, inc.", "vmware7,1")]:
            self.assertTrue(is_vm_vendor(maker, model), (maker, model))
        for maker, model in [("Dell Inc.", "XPS 15 9530"), ("Microsoft Corporation", "Surface Laptop 5"), ("LENOVO", "20XW"), ("", ""), (None, None),
                             # Hyper-V / VBS hosts report their real hardware; cloud vendors also sell bare metal
                             ("Microsoft Corporation", "Surface Pro 9"), ("ASUSTeK COMPUTER INC.", "ROG Strix"),
                             ("Amazon EC2", "m5.metal"), ("Google", "Google Compute Engine"), ("DigitalOcean", "Droplet"),
                             ("Hetzner", "AX41"), ("Contoso", "Virtual Machine"), ("Xenon Systems", "Kvmark 3"), ("Fooqemu", "parallelsx")]:
            self.assertFalse(is_vm_vendor(maker, model), (maker, model))

    def test_windows_output(self):
        self.assertEqual(parse_windows_system("\r\nMicrosoft Corporation|Virtual Machine\r\n"), ("Microsoft Corporation", "Virtual Machine"))
        self.assertEqual(parse_windows_system(None), ("", ""))

    def test_cpuinfo(self):
        self.assertTrue(cpuinfo_has_hypervisor("processor\t: 0\nflags\t\t: fpu vme de pse hypervisor lahf_lm\n"))
        self.assertFalse(cpuinfo_has_hypervisor("processor\t: 0\nflags\t\t: fpu vme de pse lahf_lm\nmodel name\t: hypervisor-free\n"))
        self.assertFalse(cpuinfo_has_hypervisor(None))

    def test_cgroup(self):
        self.assertTrue(cgroup_is_container("12:pids:/docker/3f2a\n"))
        self.assertTrue(cgroup_is_container("0::/kubepods/besteffort/pod1\n"))
        self.assertTrue(cgroup_is_container("0::/system.slice/containerd.service\n"))
        self.assertTrue(cgroup_is_container("0::/lxc.payload.c1\n"))
        self.assertFalse(cgroup_is_container("0::/init.scope\n"))

    def test_wsl(self):
        self.assertTrue(is_wsl("5.15.153.1-microsoft-standard-WSL2\n"))
        self.assertTrue(is_wsl("4.4.0-19041-Microsoft"))
        self.assertFalse(is_wsl("6.8.0-45-generic"))
        self.assertFalse(is_wsl(None))
        wsl_cpu = "flags\t\t: fpu vme hypervisor\n"
        # WSL2 sets the hypervisor flag (and Docker in WSL a container marker), but it is not reported as virtual
        self.assertFalse(linux_is_virtual("5.15.153.1-microsoft-standard-WSL2", False, "0::/", "", "", wsl_cpu))
        # a container on a WSL2 kernel (Docker Desktop) is a container
        self.assertTrue(linux_is_virtual("5.15.153.1-microsoft-standard-WSL2", True, "0::/", "", "", wsl_cpu))
        self.assertTrue(linux_is_virtual("5.15.153.1-microsoft-standard-WSL2", False, "0::/docker/1", "", "", wsl_cpu))
        self.assertTrue(linux_is_virtual("6.8.0-45-generic", False, "0::/init.scope", "QEMU", "Standard PC", ""))
        self.assertTrue(linux_is_virtual("6.8.0-45-generic", False, "0::/", "", "", wsl_cpu))
        self.assertTrue(linux_is_virtual("6.8.0-45-generic", True, "0::/", None, None, None))
        self.assertTrue(linux_is_virtual("6.8.0-45-generic", False, "0::/kubepods/besteffort/pod1", None, None, None))
        self.assertFalse(linux_is_virtual("6.8.0-45-generic", False, "0::/init.scope", "Dell Inc.", "PowerEdge R650", "flags\t: fpu vme\n"))
        self.assertFalse(linux_is_virtual(None, False, None, "Amazon EC2", "m5.metal", None))

    def test_sysctl(self):
        self.assertTrue(sysctl_is_vm("1\n"))
        self.assertFalse(sysctl_is_vm("0\n"))
        self.assertFalse(sysctl_is_vm(""))


class Rules(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(compare_versions("1.10.2", "1.9"), 1)
        self.assertEqual(compare_versions("2.0", "2.0.0"), 0)
        self.assertEqual(compare_versions("2.0-beta", "2.0"), 0)
        self.assertEqual(compare_versions("1.2", "1.2.1"), -1)
        self.assertTrue(is_version("v1.2".lstrip("v")))
        self.assertFalse(is_version("beta"))
        self.assertFalse(is_version(""))

    def test_version_trimming_and_length(self):
        nbsp, ideographic = chr(0xA0), chr(0x3000)
        self.assertTrue(is_version(nbsp + "2.0" + nbsp))
        self.assertTrue(is_version(ideographic + "2.0\t\r\n"))
        self.assertFalse(is_version(nbsp + " \t"))
        self.assertEqual(compare_versions(nbsp + "v2.1" + nbsp, "2.1"), 0)
        self.assertFalse(is_version(chr(0x1C) + "1.0"))  # not whitespace for the server (Python's strip() would remove it)
        self.assertTrue(is_version("1" * 50))
        self.assertFalse(is_version("1" * 51))
        astral = chr(0x1F600)  # one code point, two UTF-16 code units
        self.assertTrue(is_version("1" + astral * 24 + "1"))  # 50 units
        self.assertFalse(is_version("1" * 49 + astral))  # 49 code points, 51 units

    def test_max_app_version(self):
        p = payload(maxAppVersion="2.3")
        self.assertEqual(evaluate(p, "app", FP, NOW, NOW, "2.3.0"), "Valid")
        self.assertEqual(evaluate(p, "app", FP, NOW, NOW, "2.2.9"), "Valid")
        self.assertEqual(evaluate(p, "app", FP, NOW, NOW, "2.4"), "AppVersionNotAllowed")
        self.assertEqual(evaluate(p, "app", FP, NOW, NOW, None), "Valid")

    def test_matching_from_token(self):
        moved = Fingerprint("m", "d", "other", "b", "windows")
        self.assertEqual(evaluate(payload(), "app", moved, NOW, NOW), "Valid")
        self.assertEqual(evaluate(payload(matching="strict"), "app", moved, NOW, NOW), "WrongMachine")
        self.assertEqual(evaluate(payload(matching="loose"), "app", Fingerprint("x", "y", "h", "z", "windows"), NOW, NOW), "Valid")

    def test_expired_and_grace(self):
        lic = License(payload(expired=True))
        self.assertEqual(evaluate(lic.payload, "app", FP, NOW, NOW), "Valid")
        self.assertTrue(lic.expired)
        self.assertIsNone(lic.expires_at)
        grace = payload(expiresAt="2026-12-05T00:00:00Z", graceUntil="2026-12-05T00:00:00Z")
        self.assertEqual(evaluate(grace, "app", FP, NOW, NOW), "Valid")
        self.assertTrue(License(grace).in_grace)
        self.assertEqual(evaluate(grace, "app", FP, NOW + timedelta(days=5), NOW), "Expired")

    def test_exposed_fields(self):
        lic = License(payload(borrowedUntil="2026-12-03T00:00:00Z", maxUses=10, uses=4, overage=True, matching="loose"))
        self.assertTrue(lic.is_borrowed)
        self.assertEqual(lic.borrowed_until, datetime(2026, 12, 3, tzinfo=timezone.utc))
        self.assertEqual((lic.max_uses, lic.uses, lic.overage, lic.matching), (10, 4, True, "loose"))
        self.assertEqual(License(payload()).matching, "default")
        self.assertTrue(License(payload(kind="trial", trial=True)).is_trial)
        shown = License(payload(expired=True, licenseExpiresAt="2026-11-01T00:00:00Z"))
        self.assertEqual(shown.license_expires_at, datetime(2026, 11, 1, tzinfo=timezone.utc))
        self.assertIsNone(shown.expires_at)  # display only: the offline check still sees no expiry
        self.assertEqual(evaluate(shown.payload, "app", FP, NOW, NOW), "Valid")
        self.assertIsNone(License(payload()).license_expires_at)  # perpetual
        self.assertFalse(License(payload(kind="trial")).is_trial)  # a keyed trial license is an ordinary license


# ------------------------------------------------------------------ requests against a local server

KEY = ec.generate_private_key(ec.SECP256R1())
PEM = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def sign(p):
    body = base64.urlsafe_b64encode(json.dumps(p).encode()).rstrip(b"=")
    r, s = decode_dss_signature(KEY.sign(body, ec.ECDSA(hashes.SHA256())))
    return body.decode() + "." + base64.urlsafe_b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).rstrip(b"=").decode()


class Server:
    def __init__(self):
        self.requests, self.responses = [], {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append((self.path, body))
                status, data, *headers = outer.responses.get(self.path, (500, {"code": "error", "message": "no response"}))
                raw = json.dumps(data).encode()
                self.send_response(status)
                for name, value in (headers[0] if headers else {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def last(self, path):
        return next(b for p, b in reversed(self.requests) if p == path)


class Requests(unittest.TestCase):
    def setUp(self):
        self.server = Server()
        self.dir = tempfile.TemporaryDirectory()
        self.clock = [NOW]

    def tearDown(self):
        self.server.httpd.shutdown()
        self.server.httpd.server_close()
        self.dir.cleanup()

    def client(self, **kw):
        kw.setdefault("virtual_machine", True)
        kw.setdefault("machine_name", "PC")
        return LicenseClient(self.server.url, "ten_x", "app", PEM, storage_dir=self.dir.name, app_version="1.2.0", fingerprint=lambda: FP,
                             now=lambda: self.clock[0], key_id="kid_1", **kw)

    def test_activate_body(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        r = self.client().activate("K-1")
        self.assertTrue(r.success, r.message)
        body = self.server.last("/api/client/v2/activate")
        self.assertEqual(body["virtualMachine"], True)
        self.assertEqual(body["publicKey"], "".join(PEM.split("\n")[1:-2]))
        self.assertEqual(body["clientTime"], "2026-12-01T12:00:00.000Z")
        self.assertEqual((body["licenseKey"], body["appVersion"], body["machineName"]), ("K-1", "1.2.0", "PC"))

    def test_virtual_machine_disabled(self):
        self.server.responses["/api/client/v2/activate"] = (403, {"code": "virtual_machine_not_allowed", "message": "No VMs."})
        r = self.client(virtual_machine=None, detect_virtual_machine=False).activate("K-1")
        self.assertEqual((r.success, r.error_code, r.message), (False, "virtual_machine_not_allowed", "No VMs."))
        self.assertNotIn("virtualMachine", self.server.last("/api/client/v2/activate"))

    def test_floating_checkout_body(self):
        self.server.responses["/api/client/v2/activate"] = (400, {"code": "bad_request", "message": "This is a floating license."})
        self.server.responses["/api/client/v2/floating/checkout"] = (409, {"code": "seat_cooling_down"})
        r = self.client(virtual_machine=False).activate("K-1")
        self.assertEqual(r.error_code, "seat_cooling_down")
        self.assertIn("few minutes", r.message)
        body = self.server.last("/api/client/v2/floating/checkout")
        self.assertEqual((body["virtualMachine"], body["clientTime"]), (False, "2026-12-01T12:00:00.000Z"))

    def test_trial(self):
        trial = payload(kind="trial", trial=True, licenseKey="", expiresAt="2026-12-15T12:00:00Z")
        self.server.responses["/api/client/v2/trial"] = (200, {"token": sign(trial)})
        c = self.client()
        r = c.start_trial()
        self.assertTrue(r.success, r.message)
        body = self.server.last("/api/client/v2/trial")
        self.assertEqual({k: body[k] for k in ("keyId", "product", "machineName", "appVersion", "virtualMachine", "clientTime")},
                         {"keyId": "kid_1", "product": "app", "machineName": "PC", "appVersion": "1.2.0", "virtualMachine": True,
                          "clientTime": "2026-12-01T12:00:00.000Z"})
        self.assertEqual(body["fingerprint"], FP.to_json())
        result = c.check()
        self.assertTrue(result.valid)
        self.assertTrue(result.license.is_trial)
        self.assertEqual(len(self.server.requests), 1)  # a trial is never refreshed
        self.clock[0] = datetime(2026, 12, 16, tzinfo=timezone.utc)
        self.assertEqual(c.check().status, "Expired")
        self.assertEqual(len(self.server.requests), 1)
        self.assertTrue(c.deactivate().success)  # local only
        self.assertEqual(len(self.server.requests), 1)

    def test_send_machine_name_off(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        self.server.responses["/api/client/v2/trial"] = (200, {"token": sign(payload(kind="trial", trial=True, licenseKey=""))})
        off = self.client(machine_name=None, send_machine_name=False)
        off.activate("K-1")
        self.assertNotIn("machineName", self.server.last("/api/client/v2/activate"))  # no host name
        off.start_trial()
        self.assertNotIn("machineName", self.server.last("/api/client/v2/trial"))
        off.activate("K-1", machine_name="Desk")  # a name the app passes is still sent
        self.assertEqual(self.server.last("/api/client/v2/activate")["machineName"], "Desk")
        self.client(send_machine_name=False).start_trial()  # machine_name="PC" option
        self.assertEqual(self.server.last("/api/client/v2/trial")["machineName"], "PC")
        self.client(machine_name=None).activate("K-1")  # default: the host name
        self.assertEqual(self.server.last("/api/client/v2/activate")["machineName"], socket.gethostname())

    def test_trial_needs_key_id(self):
        r = LicenseClient(self.server.url, "ten_x", "app", PEM, storage_dir=self.dir.name, fingerprint=lambda: FP).start_trial()
        self.assertEqual(r.error_code, "bad_request")

    def test_refresh_heartbeat_borrow_and_use(self):
        token = sign(payload(floating=True))
        self.server.responses["/api/client/v2/activate"] = (200, {"token": token})
        c = self.client()
        self.assertTrue(c.activate("K-1").success)
        c._stop_heartbeat()
        self.server.responses["/api/client/v2/floating/heartbeat"] = (200, {"token": token})
        c.refresh()
        hb = self.server.last("/api/client/v2/floating/heartbeat")
        self.assertEqual(hb["clientTime"], "2026-12-01T12:00:00.000Z")

        borrowed = sign(payload(floating=True, borrowedUntil="2026-12-02T12:00:00Z"))
        self.server.responses["/api/client/v2/floating/borrow"] = (200, {"token": borrowed})
        self.assertTrue(c.borrow(24).success)
        self.assertEqual(self.server.last("/api/client/v2/floating/borrow"),
                         {"token": token, "fingerprint": FP.to_json(), "hours": 24, "appVersion": "1.2.0", "clientTime": "2026-12-01T12:00:00.000Z"})
        self.assertTrue(c.license.is_borrowed)
        c._stop_heartbeat()

        self.server.responses["/api/client/v2/use"] = (200, {"uses": 3, "maxUses": 5})
        u = c.consume(2)
        self.assertEqual((u.success, u.uses, u.max_uses), (True, 3, 5))
        self.assertEqual(self.server.last("/api/client/v2/use"), {"token": borrowed, "fingerprint": FP.to_json(), "count": 2})
        self.server.responses["/api/client/v2/use"] = (403, {"code": "use_limit_reached", "message": "All uses of this license are used up."})
        u = c.consume()
        self.assertEqual((u.success, u.error_code), (False, "use_limit_reached"))
        self.assertIsNotNone(c.license)  # not a revoking code

    def test_borrow_refused(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        c = self.client()
        c.activate("K-1")
        self.server.responses["/api/client/v2/floating/borrow"] = (403, {"code": "borrow_not_allowed"})
        r = c.borrow(8)
        self.assertEqual((r.success, r.error_code, r.message), (False, "borrow_not_allowed", "This license can't be borrowed for offline use."))
        self.assertFalse(any(p == "/api/client/v2/floating/borrow" for p, _ in self.server.requests))  # refused locally: not floating

    def test_refusal_falls_back_to_the_table_and_carries_retry_after(self):
        self.server.responses["/api/client/v2/activate"] = (429, {"code": "rate_limited"}, {"Retry-After": "42"})
        r = self.client().activate("K-1")
        self.assertEqual((r.success, r.error_code, r.message, r.retry_after_seconds),
                         (False, "rate_limited", ERROR_MESSAGES["rate_limited"], 42))
        self.server.responses["/api/client/v2/activate"] = (403, {"code": "host_user_limit_exceeded"})
        r = self.client().activate("K-1")
        self.assertEqual((r.error_code, r.message, r.retry_after_seconds),
                         ("host_user_limit_exceeded", ERROR_MESSAGES["host_user_limit_exceeded"], None))
        self.assertEqual([_parse_retry_after(v) for v in (None, "", "7", " 3 ", "-1", "Wed, 21 Oct 2026 07:28:00 GMT")],
                         [None, None, 7, 3, None, None])

    def test_local_refusals(self):
        c = self.client()
        self.assertEqual(c.borrow(8).error_code, "no_license")
        self.assertEqual(c.consume().error_code, "no_license")
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload(floating=True))})
        c.activate("K-1")
        c._stop_heartbeat()
        self.assertEqual(c.borrow(0).error_code, "bad_request")
        self.assertEqual(c.consume(0).error_code, "bad_request")
        self.assertEqual(c.consume(-2).error_code, "bad_request")
        self.assertEqual([p for p, _ in self.server.requests], ["/api/client/v2/activate"])
        self.server.responses["/api/client/v2/floating/borrow"] = (403, {"code": "borrow_not_allowed"})
        self.assertEqual(c.borrow(500).error_code, "borrow_not_allowed")  # the server enforces the maximum
        self.assertIsNotNone(c.license)  # not a revoking code
        self.server.responses["/api/client/v2/use"] = (403, {"code": "license_revoked", "message": "Revoked."})
        self.assertEqual(c.consume().error_code, "license_revoked")
        self.assertIsNone(c.license)  # a revoking code removes it

    def test_trial_refresh_is_local(self):
        trial = sign(payload(kind="trial", trial=True, licenseKey=""))
        self.server.responses["/api/client/v2/trial"] = (200, {"token": trial})
        self.server.responses["/api/client/v2/refresh"] = (403, {"code": "invalid_token"})
        c = self.client()
        self.assertTrue(c.start_trial().success)
        self.assertIsNone(c.refresh())
        self.assertEqual([p for p, _ in self.server.requests], ["/api/client/v2/trial"])
        self.assertEqual((pathlib.Path(self.dir.name) / "license.lic").read_text(), trial)  # unchanged
        if sys.platform != "win32":  # the license file: this user only (26007-312)
            self.assertEqual((pathlib.Path(self.dir.name) / "license.lic").stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(pathlib.Path(self.dir.name).glob("*.tmp")), [])

    def test_trial_consume_and_borrow_are_refused_locally(self):
        trial = sign(payload(kind="trial", trial=True, licenseKey=""))
        self.server.responses["/api/client/v2/trial"] = (200, {"token": trial})
        for path in ("/api/client/v2/use", "/api/client/v2/floating/borrow"):
            self.server.responses[path] = (403, {"code": "invalid_token"})
        c = self.client()
        self.assertTrue(c.start_trial().success)
        u = c.consume()
        self.assertEqual((u.success, u.error_code), (False, "bad_request"))
        r = c.borrow(8)
        self.assertEqual((r.success, r.error_code), (False, "bad_request"))
        self.assertEqual([p for p, _ in self.server.requests], ["/api/client/v2/trial"])  # the trial token is never sent
        self.assertTrue(c.check().valid)  # and the trial is kept

    def test_borrow_keeps_license_on_non_revoking_codes(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload(floating=True))})
        c = self.client()
        c.activate("K-1")
        c._stop_heartbeat()
        for code in ("seat_limit_reached", "rate_limited", "borrow_not_allowed"):
            self.server.responses["/api/client/v2/floating/borrow"] = (403, {"code": code})
            self.assertEqual(c.borrow(4).error_code, code)
            self.assertIsNotNone(c.license, code)
        self.server.responses["/api/client/v2/floating/borrow"] = (403, {"code": "activation_revoked", "message": "Removed."})
        self.assertEqual(c.borrow(4).error_code, "activation_revoked")
        self.assertIsNone(c.license)

    def test_lease_expired_removes_the_license(self):
        for path, call in (("/api/client/v2/floating/borrow", lambda c: c.borrow(4)), ("/api/client/v2/use", lambda c: c.consume())):
            self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload(floating=True))})
            c = self.client()
            c.activate("K-1")
            c._stop_heartbeat()
            self.server.responses[path] = (410, {"code": "lease_expired", "message": "Expired lease."})
            self.assertEqual(call(c).error_code, "lease_expired", path)
            self.assertIsNone(c.license, path)

    EXPIRED = (403, {"code": "license_expired", "message": "The license has expired."})

    def test_license_expired_keeps_the_license_and_a_renewal_is_picked_up(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload(expiresAt="2026-12-02T12:00:00Z"))})
        c = self.client()
        c.activate("K-1")
        self.clock[0] = NOW + timedelta(days=10)  # expired offline and due for a refresh
        self.server.responses["/api/client/v2/refresh"] = self.EXPIRED
        result = c.check()
        self.assertEqual(self.server.requests[-1][0], "/api/client/v2/refresh")
        self.assertEqual(result.status, "Expired")
        self.assertFalse(result.valid)
        self.assertIsNotNone(c.license)  # kept: the device is still activated on the server
        self.assertEqual(c.last_server_message, "The license has expired.")
        # the vendor renews: the next check (after the hour) refreshes again and is valid, without the key
        self.clock[0] += EXPIRED_RETRY
        self.server.responses["/api/client/v2/refresh"] = (200, {"token": sign(payload(
            issuedAt="2026-12-11T14:00:00Z", expiresAt="2027-12-11T12:00:00Z", refreshAfter="2026-12-12T12:00:00Z",
            offlineUntil="2027-01-10T12:00:00Z"))})
        self.assertTrue(c.check().valid)
        self.assertEqual(len(self.server.requests), 3)

    def test_license_expired_on_a_locally_valid_token_is_reported_and_retried(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        c = self.client()
        c.activate("K-1")
        self.clock[0] = NOW + timedelta(days=10)  # refreshAfter has passed; the token itself hasn't expired
        self.server.responses["/api/client/v2/refresh"] = self.EXPIRED
        self.assertEqual(c.check().status, "Expired")
        self.assertEqual(c.evaluate_local().status, "Expired")
        self.assertEqual(c.check().status, "Expired")  # within the hour: not asked again
        self.assertEqual(len(self.server.requests), 2)
        self.clock[0] += EXPIRED_RETRY + timedelta(minutes=1)
        self.assertEqual(c.check().status, "Expired")  # after the hour: asked again
        self.assertEqual(len(self.server.requests), 3)
        c.refresh()  # an explicit refresh is never throttled
        self.assertEqual(len(self.server.requests), 4)
        self.clock[0] += EXPIRED_RETRY
        self.server.responses["/api/client/v2/refresh"] = (200, {"token": sign(payload(
            issuedAt="2026-12-11T14:00:00Z", refreshAfter="2026-12-12T12:00:00Z", offlineUntil="2027-01-10T12:00:00Z"))})
        self.assertTrue(c.check().valid)
        # consume keeps it on license_expired too
        self.server.responses["/api/client/v2/use"] = self.EXPIRED
        self.assertEqual(c.consume().error_code, "license_expired")
        self.assertIsNotNone(c.license)
        self.assertEqual(c.evaluate_local().status, "Expired")

    def test_license_expired_survives_a_restart(self):
        # The refused token is still locally valid: a restart used to turn it Valid again until refreshAfter.
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        self.client().activate("K-1")
        self.clock[0] = NOW + timedelta(days=10)
        self.server.responses["/api/client/v2/refresh"] = self.EXPIRED
        self.assertEqual(self.client().check().status, "Expired")
        restarted = self.client()  # a new process on the same storage
        self.assertEqual(restarted.evaluate_local().status, "Expired")
        self.assertEqual(restarted.check().status, "Expired")
        self.assertEqual(len(self.server.requests), 2)  # within the hour: no request from the new process either
        self.clock[0] += EXPIRED_RETRY
        self.assertEqual(restarted.check().status, "Expired")  # asked again
        self.assertEqual(len(self.server.requests), 3)
        self.clock[0] += EXPIRED_RETRY
        self.server.responses["/api/client/v2/refresh"] = (200, {"token": sign(payload(
            issuedAt="2026-12-11T14:00:00Z", refreshAfter="2026-12-12T12:00:00Z", offlineUntil="2027-01-10T12:00:00Z"))})
        self.assertTrue(restarted.check().valid)  # renewed: the fresh token ends it
        self.assertTrue(self.client().evaluate_local().valid)

    def test_return_borrow_refuses_node_locked_and_trial(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        self.server.responses["/api/client/v2/trial"] = (200, {"token": sign(payload(kind="trial", trial=True, licenseKey=""))})
        c = self.client()
        self.assertTrue(c.return_borrow().success)  # no license: nothing to return
        c.activate("K-1")
        r = c.return_borrow()
        self.assertEqual((r.success, r.error_code), (False, "borrow_not_allowed"))
        self.assertIsNotNone(c.license)
        (pathlib.Path(self.dir.name) / "license.lic").unlink()
        c.start_trial()
        r = c.return_borrow()
        self.assertEqual((r.success, r.error_code), (False, "borrow_not_allowed"))
        self.assertIsNotNone(c.license)
        self.assertEqual([p for p, _ in self.server.requests], ["/api/client/v2/activate", "/api/client/v2/trial"])  # nothing sent

    def test_return_borrow_releases_the_seat(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload(floating=True))})
        self.server.responses["/api/client/v2/floating/release"] = (200, {})
        c = self.client()
        c.activate("K-1")
        self.assertTrue(c.return_borrow().success)
        self.assertEqual(self.server.requests[-1][0], "/api/client/v2/floating/release")
        self.assertIsNone(c.license)

    def test_keyed_trial_is_ordinary(self):
        keyed = sign(payload(kind="trial"))
        self.server.responses["/api/client/v2/activate"] = (200, {"token": keyed})
        self.server.responses["/api/client/v2/refresh"] = (200, {"token": keyed})
        self.server.responses["/api/client/v2/deactivate"] = (200, {})
        c = self.client()
        self.assertTrue(c.activate("K-1").success)
        c.refresh()
        self.assertTrue(c.deactivate().success)
        self.assertEqual([p for p, _ in self.server.requests],
                         ["/api/client/v2/activate", "/api/client/v2/refresh", "/api/client/v2/deactivate"])

    def test_check_that_cannot_reach_the_server_says_network_until_a_refresh_succeeds(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload(refreshAfter="2026-12-01T00:00:00Z"))})
        c = self.client()
        c.activate("K-1")
        post = c._post

        def offline(*a, **kw):
            raise ConnectionError("no route to host")
        c._post = offline
        self.assertTrue(c.check().valid)  # the result itself doesn't change
        self.assertEqual(c.last_error_code, "network")
        c._post = post
        self.server.responses["/api/client/v2/refresh"] = (403, {"code": "clock_offset", "message": "Wrong clock."})
        c.check()
        self.assertEqual(c.last_error_code, "clock_offset")
        self.server.responses["/api/client/v2/refresh"] = (200, {"token": sign(payload())})
        self.assertTrue(c.check().valid)
        self.assertIsNone(c.last_error_code)

    def test_a_suspension_is_named_and_cleared_when_resumed(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        c = self.client()
        c.activate("K-1")
        self.server.responses["/api/client/v2/refresh"] = (200, {"token": sign(payload(suspended=True))})  # not an error
        c.refresh()
        self.assertEqual(c.evaluate_local().status, "Suspended")
        self.assertEqual(c.last_error_code, "license_suspended")
        self.assertEqual(c.last_server_message, error_message("license_suspended"))
        self.server.responses["/api/client/v2/refresh"] = (200, {"token": sign(payload())})
        c.refresh()
        self.assertTrue(c.evaluate_local().valid)
        self.assertIsNone(c.last_error_code)
        self.assertIsNone(c.last_server_message)

    def test_refresh_body(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        c = self.client()
        c.activate("K-1")
        self.server.responses["/api/client/v2/refresh"] = (403, {"code": "clock_offset", "message": "Wrong clock."})
        c.refresh()
        self.assertEqual(self.server.last("/api/client/v2/refresh")["clientTime"], "2026-12-01T12:00:00.000Z")
        self.assertIsNotNone(c.license)  # clock_offset keeps the license

    def test_check_refreshes_at_once_on_app_version_not_allowed(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload(maxAppVersion="1.1"))})
        c = self.client()
        c.activate("K-1")
        self.server.responses["/api/client/v2/refresh"] = (200, {"token": sign(payload(maxAppVersion="1.2.0"))})
        r = c.check()  # refreshAfter is not due: the refresh is for the version cap (T-S1)
        self.assertEqual(r.status, "Valid")
        self.assertTrue(any(p == "/api/client/v2/refresh" for p, _ in self.server.requests))

    def test_newer_app_version(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload(maxAppVersion="1.1"))})
        r = self.client().activate("K-1")
        self.assertEqual((r.success, r.error_code), (False, "AppVersionNotAllowed"))


class BackgroundProbe(unittest.TestCase):
    """T-S2: the probe starts at the first activation or trial, or at warm_up_virtual_machine_detection(); never in the
    constructor. It runs on a background thread; activation waits for it at most 5 s."""

    def setUp(self):
        self.saved = (virtualization._probe, virtualization._detect, virtualization.PROBE_TIMEOUT)
        virtualization._probe = virtualization._Probe()
        self.calls = 0
        self.release = threading.Event()
        self.server = Server()
        self.dir = tempfile.TemporaryDirectory()

        def slow_detect():
            self.calls += 1
            self.release.wait(5)
            return True

        virtualization._detect = slow_detect

    def tearDown(self):
        self.release.set()
        virtualization._probe, virtualization._detect, virtualization.PROBE_TIMEOUT = self.saved
        self.server.httpd.shutdown()
        self.server.httpd.server_close()
        self.dir.cleanup()

    def client(self):
        return LicenseClient(self.server.url, "ten_x", "app", PEM, storage_dir=self.dir.name, fingerprint=lambda: FP, now=lambda: NOW)

    def test_not_started_at_creation(self):
        self.client()
        self.assertIsNone(virtualization._probe.thread)  # T-S2: never at app start or in the constructor

    def test_started_by_activate_and_runs_once(self):
        self.release.set()
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        self.assertTrue(self.client().activate("K-1").success)
        self.assertEqual(self.server.last("/api/client/v2/activate")["virtualMachine"], True)
        self.assertTrue(self.client().activate("K-1").success)
        self.assertEqual(self.calls, 1)

    def test_warm_up_starts_it_and_returns_at_once(self):
        c = self.client()
        started = time.monotonic()
        c.warm_up_virtual_machine_detection()
        c.warm_up_virtual_machine_detection()
        self.assertLess(time.monotonic() - started, 1)  # the probe is still blocked: warm-up didn't wait
        self.assertIsNotNone(virtualization._probe.thread)
        self.release.set()
        self.assertTrue(virtualization._probe.done.wait(2))
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        self.assertTrue(c.activate("K-1").success)
        self.assertEqual(self.server.last("/api/client/v2/activate")["virtualMachine"], True)
        self.assertEqual(self.calls, 1)

    def test_activation_waits_at_most_the_timeout(self):
        virtualization.PROBE_TIMEOUT = 0.3
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        c = self.client()
        started = time.monotonic()
        self.assertTrue(c.activate("K-1").success)
        self.assertLess(time.monotonic() - started, 2)
        self.assertNotIn("virtualMachine", self.server.last("/api/client/v2/activate"))  # timed out: not sent
        self.assertEqual(virtualization.PROBE_TIMEOUT, 0.3)

    def test_not_started_when_overridden_or_disabled(self):
        LicenseClient(self.server.url, "ten_x", "app", PEM, storage_dir=self.dir.name, fingerprint=lambda: FP,
                      virtual_machine=False).warm_up_virtual_machine_detection()
        LicenseClient(self.server.url, "ten_x", "app", PEM, storage_dir=self.dir.name, fingerprint=lambda: FP,
                      detect_virtual_machine=False).warm_up_virtual_machine_detection()
        self.assertIsNone(virtualization._probe.thread)


class FingerprintCollection(unittest.TestCase):
    COMMANDS = {
        "reg": "    MachineGuid    REG_SZ    abc-123",
        "cmd": " Volume Serial Number is ABCD-1234",
        "powershell": "4C4C4544-0031-3510-8052-B4C04F333232",
        "ioreg": '"IOPlatformSerialNumber" = "C02X"\n"IOPlatformUUID" = "4C4C4544-0031-3510-8052-B4C04F333232"',
        "diskutil": "Volume UUID: 1234ABCD-0000-1111-2222-333344445555",
        "scutil": "mac",
        "blkid": "1234abcd-0000",
    }
    FILES = {
        "/etc/machine-id": "mid",
        "/proc/self/mountinfo": "36 35 98:0 / / rw - ext4 /dev/sda1 rw",
        "/sys/class/dmi/id/product_uuid": "4C4C4544-0031-3510-8052-B4C04F333232",
    }
    DISK_OR_BOARD = {"cmd", "diskutil", "blkid", "powershell", "/proc/self/mountinfo", "/sys/class/dmi/id/product_uuid"}

    def collect(self, **kw):
        touched = []

        def run(cmd):
            touched.append(cmd[0])
            return self.COMMANDS.get(cmd[0])

        def read(path):
            touched.append(path)
            return self.FILES.get(path)

        with mock.patch.object(client_module, "_run", run), mock.patch.object(client_module, "_read", read):
            return collect_fingerprint("ten_x", "app", **kw), touched

    def test_disk_and_board_can_be_left_out(self):
        everything, _ = self.collect()
        self.assertNotEqual(everything.disk_id, UNAVAILABLE)
        self.assertNotEqual(everything.board_id, UNAVAILABLE)
        none, touched = self.collect(include_disk_id=False, include_board_id=False)
        self.assertEqual((none.disk_id, none.board_id), (UNAVAILABLE, UNAVAILABLE))
        self.assertEqual((none.machine_id, none.host_name), (everything.machine_id, everything.host_name))
        self.assertFalse(self.DISK_OR_BOARD & set(touched), touched)  # nothing run or read just for them
        no_disk, _ = self.collect(include_disk_id=False)
        self.assertEqual((no_disk.disk_id, no_disk.board_id), (UNAVAILABLE, everything.board_id))
        no_board, _ = self.collect(include_board_id=False)
        self.assertEqual((no_board.disk_id, no_board.board_id), (everything.disk_id, UNAVAILABLE))

    def test_client_passes_the_options(self):
        with mock.patch.object(client_module, "collect_fingerprint", return_value=FP) as collect:
            LicenseClient("https://x", "ten_x", "app", PEM, include_disk_id=False, include_board_id=False).fingerprint
        collect.assert_called_once_with("ten_x", "app", False, False)


class ErrorMessages(unittest.TestCase):
    def test_table_matches_the_shared_one(self):
        v = json.loads((pathlib.Path(__file__).resolve().parents[2] / "test-vectors" / "error-messages.json").read_text(encoding="utf-8"))
        self.assertEqual(len(v["serverCodes"]), 33)
        want = {**v["serverCodes"], **{c: v["clientCodes"][c] for c in ("network", "no_license")}}  # the codes this SDK returns itself
        self.assertEqual(ERROR_MESSAGES, want)
        for code, message in v["serverCodes"].items():
            self.assertEqual(error_message(code), message)
        self.assertEqual(error_message("license_expired", "From the server."), "From the server.")
        self.assertEqual(error_message("something_new"), v["unknownMessage"])
        self.assertEqual(error_message(None), v["unknownMessage"])


if __name__ == "__main__":
    unittest.main()
