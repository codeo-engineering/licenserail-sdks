import base64
import json
import pathlib
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402

from licenserail import License, LicenseClient  # noqa: E402
from licenserail.core import Fingerprint, compare_versions, evaluate, is_version  # noqa: E402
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
        self.assertFalse(linux_is_virtual("5.15.153.1-microsoft-standard-WSL2", True, "0::/docker/1", "", "", wsl_cpu))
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
                status, data = outer.responses.get(self.path, (500, {"code": "error", "message": "no response"}))
                raw = json.dumps(data).encode()
                self.send_response(status)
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
        self.dir.cleanup()

    def client(self, **kw):
        kw.setdefault("virtual_machine", True)
        return LicenseClient(self.server.url, "ten_x", "app", PEM, storage_dir=self.dir.name, app_version="1.2.0", fingerprint=lambda: FP,
                             now=lambda: self.clock[0], machine_name="PC", key_id="kid_1", **kw)

    def test_activate_body(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        r = self.client().activate("K-1")
        self.assertTrue(r.success, r.message)
        body = self.server.last("/api/client/v2/activate")
        self.assertEqual(body["virtualMachine"], True)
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
        self.server.responses["/api/client/v2/trial"] = (200, {"token": sign(payload(kind="trial", trial=True, licenseKey=""))})
        c = self.client()
        self.assertTrue(c.start_trial().success)
        c.refresh()
        self.assertEqual([p for p, _ in self.server.requests], ["/api/client/v2/trial"])
        self.assertIsNotNone(c.license)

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

    def test_refresh_body(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload())})
        c = self.client()
        c.activate("K-1")
        self.server.responses["/api/client/v2/refresh"] = (403, {"code": "clock_offset", "message": "Wrong clock."})
        c.refresh()
        self.assertEqual(self.server.last("/api/client/v2/refresh")["clientTime"], "2026-12-01T12:00:00.000Z")
        self.assertIsNotNone(c.license)  # clock_offset keeps the license

    def test_newer_app_version(self):
        self.server.responses["/api/client/v2/activate"] = (200, {"token": sign(payload(maxAppVersion="1.1"))})
        r = self.client().activate("K-1")
        self.assertEqual((r.success, r.error_code), (False, "AppVersionNotAllowed"))


if __name__ == "__main__":
    unittest.main()
