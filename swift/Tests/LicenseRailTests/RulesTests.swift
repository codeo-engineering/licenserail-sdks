#if canImport(CryptoKit)
import CryptoKit
#elseif canImport(Crypto)
import Crypto
#endif
import Foundation
import XCTest
@testable import LicenseRail

/// License rules (docs/saas/license-rules.md): virtual machine detection parsing, app versions, expired/grace tokens, and the request
/// bodies of trial, activate, borrow, use and refresh through a mock transport.
final class RulesTests: XCTestCase {
    private let device = Fingerprint(machineId: "m", diskId: "d", hostName: "h", boardId: "b", os: "macos")
    private let signer = P256.Signing.PrivateKey()

    private func b64(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private func iso(_ d: Date) -> String { LicenseClient.clientTime(d) }

    private func payload(_ extra: [String: Any]) -> [String: Any] {
        let now = Date()
        var p: [String: Any] = ["licenseId": "00000000-0000-0000-0000-000000000001", "activationId": "00000000-0000-0000-0000-000000000002",
                                "licenseKey": "LR-TEST", "product": "app", "customer": "Acme", "kind": "full", "issuedAt": iso(now - 60),
                                "refreshAfter": iso(now + 86_400), "offlineUntil": iso(now + 30 * 86_400), "suspended": false,
                                "fingerprint": ["machineId": "m", "diskId": "d", "hostName": "h", "boardId": "b", "os": "macos"]]
        for (k, v) in extra { p[k] = v }
        return p
    }

    private func sign(_ extra: [String: Any]) throws -> String {
        let body = b64(try JSONSerialization.data(withJSONObject: payload(extra)))
        return body + "." + b64(try signer.signature(for: Data(body.utf8)).rawRepresentation)
    }

    private func verify(_ extra: [String: Any]) throws -> LicensePayload? {
        Licensing.verify(token: try sign(extra), key: signer.publicKey)
    }

    func testDetectionParsing() {
        XCTAssertTrue(VirtualMachine.isVirtualHardware(manufacturer: "VMware, Inc.", model: "VMware7,1"))
        XCTAssertTrue(VirtualMachine.isVirtualHardware(manufacturer: "innotek GmbH", model: "VirtualBox"))
        XCTAssertTrue(VirtualMachine.isVirtualHardware(manufacturer: "Microsoft Corporation", model: "Virtual Machine"))
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "Microsoft Corporation", model: "Surface Laptop 5"))
        XCTAssertTrue(VirtualMachine.isVirtualHardware(manufacturer: "Parallels International GmbH.", model: "Parallels ARM Virtual Machine"))
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "Amazon EC2", model: "m5.metal"), "cloud vendor names don't count")
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "Google", model: "Google Compute Engine"))
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "DigitalOcean", model: "Droplet"))
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "Hetzner", model: "vServer"))
        XCTAssertTrue(VirtualMachine.isVirtualHardware(manufacturer: "Amazon EC2", model: "KVM"))
        XCTAssertTrue(VirtualMachine.isVirtualHardware(manufacturer: "Xen", model: "HVM domU"))
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "Contoso", model: "Virtual Machine"))
        XCTAssertTrue(VirtualMachine.isVirtualHardware(manufacturer: "microsoft corporation", model: "VIRTUAL MACHINE"))
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "Dell Inc.", model: "Precision 5570"), "a Windows host with Hyper-V/VBS")
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "Xenon Systems", model: "Kvmax 3"), "whole words only")
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "ACME", model: "QEMUX"), "whole words only")
        XCTAssertTrue(VirtualMachine.isVirtualHardware(manufacturer: "BOCHS", model: "bochs"))
        XCTAssertTrue(VirtualMachine.isVirtualHardware(manufacturer: "FreeBSD", model: "BHYVE"))
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: nil, model: nil))
        XCTAssertFalse(VirtualMachine.isVirtualHardware(manufacturer: "Apple Inc.", model: "Mac14,2"))
        let host = "processor\t: 0\nflags\t\t: fpu vme de pse tsc msr pae\n", guest = "processor\t: 0\nflags\t\t: fpu vme hypervisor lahf_lm\n"
        XCTAssertFalse(VirtualMachine.hasHypervisorFlag(host))
        XCTAssertTrue(VirtualMachine.hasHypervisorFlag(guest))
        XCTAssertFalse(VirtualMachine.hasHypervisorFlag("flags : fpu hypervisorx\n"))
        XCTAssertTrue(VirtualMachine.isContainer(markerFile: false, cgroup: "12:memory:/docker/3f1a2b\n"))
        XCTAssertFalse(VirtualMachine.isContainer(markerFile: false, cgroup: "0::/init.scope\n"))
        XCTAssertTrue(VirtualMachine.fromLinux(sysVendor: "QEMU", productName: "Standard PC", cpuinfo: host, containerMarker: false, cgroup: nil))
        XCTAssertFalse(VirtualMachine.fromLinux(sysVendor: "Dell Inc.", productName: "OptiPlex 7090", cpuinfo: host, containerMarker: false, cgroup: "0::/"))
        XCTAssertTrue(VirtualMachine.fromLinux(sysVendor: nil, productName: nil, cpuinfo: guest, containerMarker: false, cgroup: nil, osRelease: "6.5.0-generic"))
        XCTAssertTrue(VirtualMachine.isContainer(markerFile: true, cgroup: nil))
        XCTAssertTrue(VirtualMachine.isContainer(markerFile: false, cgroup: "0::/system.slice/containerd.service\n"))
        XCTAssertTrue(VirtualMachine.isContainer(markerFile: false, cgroup: "5:cpu:/lxc/web\n"))
        XCTAssertTrue(VirtualMachine.isContainer(markerFile: false, cgroup: "1:name=systemd:/kubepods/burstable/pod1\n"))
        let wsl = "5.15.153.1-microsoft-standard-WSL2\n"
        XCTAssertTrue(VirtualMachine.isWSL(wsl))
        XCTAssertTrue(VirtualMachine.isWSL("4.4.0-19041-Microsoft"))
        XCTAssertFalse(VirtualMachine.isWSL("6.5.0-generic"))
        XCTAssertFalse(VirtualMachine.fromLinux(sysVendor: "Microsoft Corporation", productName: "Virtual Machine", cpuinfo: guest, containerMarker: false,
                                                cgroup: "0::/", osRelease: wsl), "WSL2 is not virtual")
        XCTAssertTrue(VirtualMachine.fromLinux(sysVendor: nil, productName: nil, cpuinfo: guest, containerMarker: true, cgroup: "0::/",
                                               osRelease: wsl), "a container on WSL2 (Docker Desktop): marker file")
        XCTAssertTrue(VirtualMachine.fromLinux(sysVendor: nil, productName: nil, cpuinfo: guest, containerMarker: false, cgroup: "12:memory:/docker/1",
                                               osRelease: wsl), "a container on WSL2 (Docker Desktop): cgroup")
        XCTAssertTrue(VirtualMachine.fromLinux(sysVendor: "Microsoft Corporation", productName: "Virtual Machine", cpuinfo: host, containerMarker: false,
                                               cgroup: "0::/", osRelease: "6.5.0-azure"), "Linux Hyper-V guest")
        XCTAssertEqual(VirtualMachine.detect(), VirtualMachine.detect(), "detected once per process")
        XCTAssertTrue(VirtualMachine.fromSysctl("1\n"))
        XCTAssertFalse(VirtualMachine.fromSysctl("0\n"))
        XCTAssertTrue(VirtualMachine.fromSysctl("kern.hv_vmm_present: 1"))
        XCTAssertFalse(VirtualMachine.fromSysctl(""))
        #if targetEnvironment(simulator)
        XCTAssertEqual(VirtualMachine.detect(), true)
        #endif
    }

    func testVersions() {
        XCTAssertGreaterThan(Licensing.compareVersions("1.10.2", "1.9"), 0)
        XCTAssertEqual(Licensing.compareVersions("2.0", "2.0.0"), 0)
        XCTAssertEqual(Licensing.compareVersions("v2.1", "2.1.0-beta"), 0)
        XCTAssertLessThan(Licensing.compareVersions("2.0.1", "2.1"), 0)
        XCTAssertTrue(Licensing.isVersion("3.4"))
        XCTAssertFalse(Licensing.isVersion("beta"))
        XCTAssertFalse(Licensing.isVersion(""))
        XCTAssertTrue(Licensing.appVersionAllowed(maxAppVersion: "2.0", appVersion: "2.0.0"))
        XCTAssertFalse(Licensing.appVersionAllowed(maxAppVersion: "2.0", appVersion: "2.0.1"))
        XCTAssertTrue(Licensing.appVersionAllowed(maxAppVersion: "2.0", appVersion: nil))
        XCTAssertTrue(Licensing.appVersionAllowed(maxAppVersion: nil, appVersion: "9.9"))
        XCTAssertEqual(Licensing.compareVersions("1.0\n", "\t1.0 "), 0, "trims newlines and tabs")
        XCTAssertTrue(Licensing.isVersion("\n2.0\r\n"))
        XCTAssertLessThan(Licensing.compareVersions("2.3000000000", "2.5"), 0, "a part above Int32.max is 0")
        XCTAssertGreaterThan(Licensing.compareVersions("1.0.2147483647", "1.0.2147483646"), 0)
        XCTAssertFalse(Licensing.isVersion("\u{0663}.\u{0661}"), "ASCII digits only")
        XCTAssertTrue(Licensing.isVersion("\u{00A0}\u{2007}\u{202F}\u{3000}\u{2028}1.0\u{2029}\u{0085}"), "trims Unicode whitespace")
        XCTAssertEqual(Licensing.compareVersions("\u{00A0}v1.2\u{00A0}", "1.2"), 0)
        XCTAssertFalse(Licensing.isVersion("\u{200B}1.0"), "zero-width space is not whitespace")
        XCTAssertFalse(Licensing.isVersion("\u{FEFF}1.0"), "U+FEFF is not whitespace")
        XCTAssertFalse(Licensing.isVersion("\u{001C}1.0"), "U+001C is not whitespace")
        let e49 = String(repeating: "\u{00E9}", count: 49)
        XCTAssertTrue(Licensing.isVersion("1" + e49))
        XCTAssertFalse(Licensing.isVersion("1" + e49 + "x"))
        XCTAssertFalse(Licensing.isVersion("1" + String(repeating: "\u{1F600}", count: 25)), "a surrogate pair counts 2")
        XCTAssertTrue(Licensing.isVersion("1" + String(repeating: "\u{1F600}", count: 24)))
        // 50 graphemes but 51 UTF-16 units (e + combining acute): the server counts units.
        XCTAssertFalse(Licensing.isVersion("1" + String(repeating: "e\u{0301}", count: 25)), "UTF-16 units, not characters")
    }

    func testTokenRules() throws {
        let now = Date(), seen = now - 30
        let otherHost = Fingerprint(machineId: "m", diskId: "d", hostName: "x", boardId: "b", os: "macos")
        XCTAssertEqual(Licensing.evaluate(try verify([:]), product: "app", machine: otherHost, now: now, lastSeen: seen), .valid)
        let strict = try verify(["matching": "strict"])
        XCTAssertEqual(Licensing.evaluate(strict, product: "app", machine: otherHost, now: now, lastSeen: seen), .wrongMachine)
        XCTAssertEqual(Licensing.evaluate(strict, product: "app", machine: device, now: now, lastSeen: seen), .valid)
        let loose = Fingerprint(machineId: "z", diskId: "z", hostName: "h", boardId: "z", os: "macos")
        XCTAssertEqual(Licensing.evaluate(try verify(["matching": "loose"]), product: "app", machine: loose, now: now, lastSeen: seen), .valid)

        let capped = try verify(["maxAppVersion": "2.0"])
        XCTAssertEqual(Licensing.evaluate(capped, product: "app", machine: device, now: now, lastSeen: seen, appVersion: "2.1"), .appVersionNotAllowed)
        XCTAssertEqual(Licensing.evaluate(capped, product: "app", machine: device, now: now, lastSeen: seen, appVersion: "2.0.0"), .valid)
        XCTAssertEqual(Licensing.evaluate(capped, product: "app", machine: device, now: now, lastSeen: seen), .valid)

        let expired = try XCTUnwrap(try verify(["expired": true]))
        XCTAssertEqual(Licensing.evaluate(expired, product: "app", machine: device, now: now, lastSeen: seen), .valid)
        XCTAssertTrue(expired.isExpired)
        XCTAssertNil(expired.expiresAt)

        let end = iso(now + 3 * 86_400)
        let grace = try XCTUnwrap(try verify(["graceUntil": end, "expiresAt": end]))
        XCTAssertEqual(Licensing.evaluate(grace, product: "app", machine: device, now: now, lastSeen: seen), .valid)
        XCTAssertEqual(Licensing.evaluate(grace, product: "app", machine: device, now: now + 4 * 86_400, lastSeen: seen), .expired)
        XCTAssertTrue(grace.isInGrace)
        XCTAssertEqual(grace.graceUntil, Licensing.date(end))

        let extra = try XCTUnwrap(try verify(["borrowedUntil": end, "maxUses": 10, "uses": 4, "overage": true, "matching": "loose"]))
        XCTAssertEqual(extra.borrowedUntil, Licensing.date(end))
        XCTAssertEqual(extra.maxUses, 10)
        XCTAssertEqual(extra.uses, 4)
        XCTAssertTrue(extra.isOverage)
        XCTAssertEqual(extra.matching, "loose")
        XCTAssertFalse(extra.isTrial)

        let realEnd = iso(now - 10 * 86_400)
        let dated = try XCTUnwrap(try verify(["expired": true, "licenseExpiresAt": realEnd]))
        XCTAssertEqual(dated.licenseExpiresAt, Licensing.date(realEnd))
        XCTAssertNil(dated.expiresAt)
        XCTAssertEqual(Licensing.evaluate(dated, product: "app", machine: device, now: now, lastSeen: seen), .valid, "licenseExpiresAt is never enforced")
        XCTAssertNil(try verify([:])?.licenseExpiresAt, "absent = perpetual")
    }

    private final class Server {
        var calls: [(url: URL, body: [String: Any])] = []
        var replies: [(Int, [String: Any])] = []
        var last: [String: Any] { calls.last!.body }
        var lastPath: String { calls.last!.url.path }
        /// true: the transport fails as if the server couldn't be reached.
        var offline = false
    }

    private func isClientTime(_ v: Any?) -> Bool {
        guard let s = v as? String, s.hasSuffix("Z"), let d = Licensing.date(s) else { return false }
        return abs(d.timeIntervalSinceNow) < 120
    }

    private func client(_ server: Server, dir: URL, virtualMachine: Bool? = true, detect: Bool = true, refreshOnStartup: Bool = false, sendMachineName: Bool = true) throws -> LicenseClient {
        try LicenseClient(options: .init(serverURL: URL(string: "https://licensing.test")!, vendor: "ten_x", product: "app", appVersion: "1.2.0",
                                         publicKeyPEM: signer.publicKey.pemRepresentation, storageDirectory: dir, refreshOnStartup: refreshOnStartup,
                                         fingerprint: device, keyId: "key_1", virtualMachine: virtualMachine, detectVirtualMachine: detect,
                                         transport: { url, body in
                                             if server.offline { throw URLError(.notConnectedToInternet) }
                                             server.calls.append((url, try JSONSerialization.jsonObject(with: body) as! [String: Any]))
                                             let r = server.replies.isEmpty ? (500, ["code": "error"] as [String: Any]) : server.replies.removeFirst()
                                             return (r.0, try JSONSerialization.data(withJSONObject: r.1))
                                         }, sendMachineName: sendMachineName))
    }

    func testRequests() async throws {
        let server = Server()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = try client(server, dir: dir)

        let end = iso(Date() + 14 * 86_400)
        server.replies.append((200, ["token": try sign(["licenseKey": "", "customer": "", "kind": "trial", "trial": true, "expiresAt": end,
                                                       "refreshAfter": end, "offlineUntil": end])]))
        let t = await c.startTrial()
        XCTAssertTrue(t.success, t.message)
        // The license file: this user only (26007-312).
        let mode = try FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent("license.lic").path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)
        XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: dir.path).contains { $0.hasSuffix(".tmp") })
        XCTAssertEqual(server.lastPath, "/api/client/v2/trial")
        XCTAssertEqual(server.last["keyId"] as? String, "key_1")
        XCTAssertEqual(server.last["product"] as? String, "app")
        XCTAssertEqual(server.last["appVersion"] as? String, "1.2.0")
        XCTAssertEqual(server.last["virtualMachine"] as? Bool, true)
        XCTAssertTrue(isClientTime(server.last["clientTime"]))
        XCTAssertNotNil(server.last["fingerprint"] as? [String: Any])
        XCTAssertEqual(c.license?.isTrial, true)
        let before = server.calls.count
        let refreshing = try client(server, dir: dir, refreshOnStartup: true)
        let checked = await refreshing.check()
        XCTAssertTrue(checked.isValid)
        XCTAssertEqual(server.calls.count, before, "a trial is never refreshed")
        let trialBorrow = await c.borrow(hours: 2), trialUse = await c.consume(), trialReturn = await c.returnBorrow()
        XCTAssertEqual(trialBorrow.errorCode, "bad_request")
        XCTAssertEqual(trialUse.errorCode, "bad_request")
        XCTAssertEqual(trialReturn.errorCode, "borrow_not_allowed")
        server.replies.append((403, ["code": "invalid_token", "message": "Not an activation."]))
        try await c.refresh()
        XCTAssertEqual(server.calls.count, before, "keyless trial: no request for borrow, consume, returnBorrow or refresh")
        XCTAssertEqual(c.license?.isTrial, true, "refresh() keeps the trial")
        server.replies.removeAll()

        server.replies.append((403, ["code": "virtual_machine_not_allowed", "message": "No trials on virtual machines."]))
        let refused = await c.startTrial()
        XCTAssertEqual(refused.errorCode, "virtual_machine_not_allowed")

        server.replies.append((400, ["code": "bad_request", "message": "This is a floating license; check it out instead."]))
        server.replies.append((200, ["token": try sign(["floating": true])]))
        let a = await c.activate(licenseKey: "LR-TEST")
        XCTAssertTrue(a.success, a.message)
        for call in server.calls.suffix(2) {
            XCTAssertEqual(call.body["virtualMachine"] as? Bool, true)
            XCTAssertEqual(call.body["publicKey"] as? String, signer.publicKey.derRepresentation.base64EncodedString())
            XCTAssertTrue(isClientTime(call.body["clientTime"]))
        }
        XCTAssertEqual(server.lastPath, "/api/client/v2/floating/checkout")

        server.replies.append((200, ["token": try sign(["floating": true])]))
        try await c.refresh()
        XCTAssertEqual(server.lastPath, "/api/client/v2/floating/heartbeat")
        XCTAssertTrue(isClientTime(server.last["clientTime"]))
        server.replies.append((403, ["code": "clock_offset", "message": "Wrong clock."]))
        try await c.refresh()
        XCTAssertEqual(c.lastErrorCode, "clock_offset")
        XCTAssertNotNil(c.license)

        let until = iso(Date() + 8 * 3600)
        server.replies.append((200, ["token": try sign(["floating": true, "borrowedUntil": until])]))
        let b = await c.borrow(hours: 8)
        XCTAssertTrue(b.success, b.message)
        XCTAssertEqual(server.lastPath, "/api/client/v2/floating/borrow")
        XCTAssertEqual(server.last["hours"] as? Int, 8)
        XCTAssertEqual(server.last["appVersion"] as? String, "1.2.0")
        XCTAssertTrue(isClientTime(server.last["clientTime"]))
        XCTAssertEqual(c.license?.borrowedUntil, Licensing.date(until))
        server.replies.append((400, ["code": "borrow_not_allowed", "message": "Up to 4 hours."]))
        let tooLong = await c.borrow(hours: 100)
        XCTAssertEqual(tooLong.errorCode, "borrow_not_allowed")
        XCTAssertNotNil(c.license)
        let n0 = server.calls.count
        let zeroHours = await c.borrow(hours: 0), negativeHours = await c.borrow(hours: -3)
        let zeroUses = await c.consume(count: 0), negativeUses = await c.consume(count: -1)
        XCTAssertEqual([zeroHours.errorCode, negativeHours.errorCode, zeroUses.errorCode, negativeUses.errorCode], Array(repeating: "bad_request", count: 4))
        XCTAssertEqual(server.calls.count, n0, "hours/count below 1: no request")

        server.replies.append((200, ["uses": 3, "maxUses": 10]))
        let u = await c.consume(count: 3)
        XCTAssertTrue(u.success)
        XCTAssertEqual(u.uses, 3)
        XCTAssertEqual(u.maxUses, 10)
        XCTAssertEqual(server.lastPath, "/api/client/v2/use")
        XCTAssertEqual(server.last["count"] as? Int, 3)
        server.replies.append((403, ["code": "use_limit_reached", "message": "All uses of this license are used up."]))
        let full = await c.consume()
        XCTAssertEqual(full.errorCode, "use_limit_reached")
        XCTAssertEqual(server.last["count"] as? Int, 1)
        XCTAssertNotNil(c.license, "use_limit_reached keeps the license")

        server.replies.append((200, [:]))
        let returned = await c.returnBorrow()
        XCTAssertTrue(returned.success, returned.message)
        XCTAssertEqual(server.lastPath, "/api/client/v2/floating/release")
        XCTAssertNil(c.license)
        server.replies.append((200, ["token": try sign(["floating": true])]))
        _ = await c.activate(licenseKey: "LR-TEST")
        server.replies.append((403, ["code": "license_revoked", "message": "Revoked."]))
        let revokedUse = await c.consume()
        XCTAssertEqual(revokedUse.errorCode, "license_revoked")
        XCTAssertNil(c.license, "consume: a revoking code removes the license")
        server.replies.append((200, ["token": try sign(["floating": true])]))
        _ = await c.activate(licenseKey: "LR-TEST")
        server.replies.append((403, ["code": "license_suspended", "message": "Suspended."]))
        let suspendedBorrow = await c.borrow(hours: 2)
        XCTAssertEqual(suspendedBorrow.errorCode, "license_suspended")
        XCTAssertNotNil(c.license, "borrow: a suspension keeps the license (it is temporary)")

        let dir2 = dir.appendingPathComponent("off")
        let off = try client(server, dir: dir2, virtualMachine: nil, detect: false)
        server.replies.append((200, ["token": try sign([:])]))
        let activated = await off.activate(licenseKey: "LR-TEST")
        XCTAssertTrue(activated.success, activated.message)
        XCTAssertNil(server.last["virtualMachine"])
        XCTAssertNil(off.virtualMachine)
        server.replies.append((200, ["token": try sign([:])]))
        try await off.refresh(anomalies: ["clock_rollback"])
        XCTAssertEqual(server.lastPath, "/api/client/v2/refresh")
        XCTAssertTrue(isClientTime(server.last["clientTime"]))
        server.replies.append((403, ["code": "device_banned", "message": "This device may not use the license."]))
        let banned = await off.activate(licenseKey: "LR-TEST")
        XCTAssertEqual(banned.errorCode, "device_banned")
        XCTAssertNotNil(off.license)
    }

    func testKeyedTrialIsAnOrdinaryLicense() async throws {
        let server = Server()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let k = try client(server, dir: dir, virtualMachine: nil, detect: false, refreshOnStartup: true)
        let noBorrow = await k.borrow(hours: 2), noUse = await k.consume()
        XCTAssertEqual(noBorrow.errorCode, "no_license")
        XCTAssertEqual(noUse.errorCode, "no_license")
        XCTAssertEqual(server.calls.count, 0)

        // A keyed license of kind "trial" (no trial flag) refreshes and deactivates on the server.
        server.replies.append((200, ["token": try sign(["kind": "trial"])]))
        let a = await k.activate(licenseKey: "LR-TRIAL")
        XCTAssertTrue(a.success, a.message)
        XCTAssertEqual(k.license?.isTrial, false)
        XCTAssertEqual(k.license?.kind, "trial")
        server.replies.append((200, ["token": try sign(["kind": "trial"])]))
        var n = server.calls.count
        let checked = await k.check()
        XCTAssertTrue(checked.isValid)
        XCTAssertEqual(server.calls.count, n + 1)
        XCTAssertEqual(server.lastPath, "/api/client/v2/refresh")
        server.replies.append((403, ["code": "license_suspended", "message": "Suspended."]))
        try await k.refresh()
        XCTAssertEqual(server.lastPath, "/api/client/v2/refresh")
        XCTAssertNotNil(k.license, "the suspension is picked up and the license is kept")
        server.replies.append((200, ["token": try sign(["kind": "trial"])]))
        _ = await k.activate(licenseKey: "LR-TRIAL")
        server.replies.append((200, [:]))
        n = server.calls.count
        let removed = await k.deactivate()
        XCTAssertTrue(removed.success)
        XCTAssertEqual(server.calls.count, n + 1)
        XCTAssertEqual(server.lastPath, "/api/client/v2/deactivate")
        XCTAssertNil(k.license)

        // A keyless trial (trial: true) is never refreshed and is removed locally only.
        server.replies.append((200, ["token": try sign(["kind": "trial", "trial": true])]))
        _ = await k.activate(licenseKey: "LR-TRIAL")
        n = server.calls.count
        let trialChecked = await k.check()
        XCTAssertTrue(trialChecked.isValid)
        let trialRemoved = await k.deactivate()
        XCTAssertTrue(trialRemoved.success)
        XCTAssertEqual(server.calls.count, n)
        XCTAssertNil(k.license)

        server.replies.append((200, ["token": try sign([:])]))
        _ = await k.activate(licenseKey: "LR-TEST")
        n = server.calls.count
        let notFloating = await k.returnBorrow()
        XCTAssertEqual(notFloating.errorCode, "borrow_not_allowed")
        XCTAssertEqual(server.calls.count, n, "returnBorrow on a node-locked license: no request")
        XCTAssertNotNil(k.license)
    }

    /// When rule: the probe never runs in init; the warm-up returns at once; activations wait for it (at most 5 s).
    func testVirtualMachineDetectionStartsLazily() async throws {
        let server = Server()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = try client(server, dir: dir, virtualMachine: nil, detect: true)
        let started = Date()
        c.warmUpVirtualMachineDetection()
        XCTAssertLessThan(Date().timeIntervalSince(started), 1, "the warm-up doesn't wait for the probe")
        server.replies.append((200, ["token": try sign([:])]))
        let a = await c.activate(licenseKey: "LR-TEST")
        XCTAssertTrue(a.success, a.message)
        XCTAssertEqual(server.last["virtualMachine"] as? Bool, VirtualMachine.detect())
        let detected = await VirtualMachine.detectAsync()
        XCTAssertEqual(detected, VirtualMachine.detect())
    }

    /// T-S1: an app updated past a maintain license's cap refreshes online at once (not only when refreshAfter is due).
    func testAppVersionNotAllowedRefreshesAtOnce() async throws {
        let server = Server()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = try client(server, dir: dir)
        server.replies.append((200, ["token": try sign(["maxAppVersion": "1.1"])]))
        _ = await c.activate(licenseKey: "LR-TEST")
        XCTAssertEqual(c.evaluateLocal().status, .appVersionNotAllowed)
        let n = server.calls.count
        server.replies.append((200, ["token": try sign(["maxAppVersion": "1.2.0"])]))
        let r = await c.check()
        XCTAssertEqual(server.calls.count, n + 1)
        XCTAssertEqual(server.lastPath, "/api/client/v2/refresh")
        XCTAssertEqual(r.status, .valid)
    }

    /// license_expired keeps the license (the server doesn't deactivate the device): `.expired`, refreshed again by check() at most
    /// hourly (refresh() always), and a renewal is picked up without the key.
    func testLicenseExpiredKeepsTheLicenseAndARenewalIsPickedUp() async throws {
        let server = Server()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = try client(server, dir: dir, virtualMachine: nil, detect: false)
        let past = iso(Date() - 3600)
        let expired: (Int, [String: Any]) = (403, ["code": "license_expired", "message": "The license has expired."])
        server.replies.append((200, ["token": try sign(["expiresAt": past, "refreshAfter": past])]))
        _ = await c.activate(licenseKey: "LR-TEST")
        XCTAssertEqual(c.evaluateLocal().status, .expired)
        server.replies.append(expired)
        var n = server.calls.count
        var r = await c.check()
        XCTAssertEqual(server.calls.count, n + 1, "an expired token is still refreshed")
        XCTAssertEqual(server.lastPath, "/api/client/v2/refresh")
        XCTAssertEqual(r.status, .expired)
        XCTAssertNotNil(r.license)
        XCTAssertNotNil(c.license, "license_expired keeps the license")
        XCTAssertEqual(c.lastErrorCode, "license_expired")
        XCTAssertEqual(c.lastServerMessage, "The license has expired.")
        n = server.calls.count
        r = await c.check()
        XCTAssertEqual(r.status, .expired)
        XCTAssertEqual(server.calls.count, n, "a second check() within the hour sends nothing")
        server.replies.append(expired)
        try await c.refresh()
        XCTAssertEqual(server.calls.count, n + 1, "an explicit refresh() is never held back")
        c.clock = { Date() + 61 * 60 }
        server.replies.append((200, ["token": try sign([:])]))
        r = await c.check()
        XCTAssertTrue(r.isValid, "after the hour check() asks again and picks up the renewal")
        XCTAssertEqual(server.calls.count, n + 2)

        // A token still valid offline: the server's license_expired is reported until a fresh token arrives.
        server.replies.append((200, ["token": try sign(["refreshAfter": past])]))
        try await c.refresh()
        server.replies.append(expired)
        r = await c.check()
        XCTAssertEqual(r.status, .expired)
        XCTAssertEqual(c.evaluateLocal().status, .expired)
        n = server.calls.count
        r = await c.check()
        XCTAssertEqual(r.status, .expired)
        XCTAssertEqual(server.calls.count, n, "no request within the hour")
        c.clock = { Date() + 122 * 60 }
        server.replies.append(expired)
        r = await c.check()
        XCTAssertEqual(r.status, .expired)
        XCTAssertEqual(server.calls.count, n + 1, "check() asks again after the hour")
        server.replies.append(expired)
        let used = await c.consume()
        XCTAssertEqual(used.errorCode, "license_expired")
        XCTAssertNotNil(c.license, "consume: license_expired keeps the license")
        c.clock = { Date() + 183 * 60 }
        server.replies.append((200, ["token": try sign([:])]))
        r = await c.check()
        XCTAssertTrue(r.isValid)
    }

    /// The refused token is still valid offline: a restart used to turn it valid again until refreshAfter.
    func testLicenseExpiredSurvivesARestart() async throws {
        let server = Server()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = try client(server, dir: dir, virtualMachine: nil, detect: false)
        let expired: (Int, [String: Any]) = (403, ["code": "license_expired", "message": "The license has expired."])
        server.replies.append((200, ["token": try sign(["refreshAfter": iso(Date() - 3600)])]))
        _ = await c.activate(licenseKey: "LR-TEST")
        server.replies.append(expired)
        var r = await c.check()
        XCTAssertEqual(r.status, .expired)
        let restarted = try client(server, dir: dir, virtualMachine: nil, detect: false)
        let n = server.calls.count
        XCTAssertEqual(restarted.evaluateLocal().status, .expired)
        r = await restarted.check()
        XCTAssertEqual(r.status, .expired)
        XCTAssertEqual(server.calls.count, n, "within the hour: no request from the new process either")
        restarted.clock = { Date() + 61 * 60 }
        server.replies.append(expired)
        r = await restarted.check()
        XCTAssertEqual(r.status, .expired)
        XCTAssertEqual(server.calls.count, n + 1, "asked again after the hour")
        restarted.clock = { Date() + 122 * 60 }
        server.replies.append((200, ["token": try sign([:])]))
        r = await restarted.check()
        XCTAssertTrue(r.isValid, "renewed: the fresh token ends it")
        XCTAssertTrue(try client(server, dir: dir, virtualMachine: nil, detect: false).evaluateLocal().isValid)
    }

    /// A check() whose refresh can't reach the server keeps its result and sets lastErrorCode to "network"; a successful refresh
    /// clears it. The test license warning can be turned off.
    func testCheckReportsANetworkFailureAndClearsItOnSuccess() async throws {
        let server = Server()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = try client(server, dir: dir, virtualMachine: true, detect: false, refreshOnStartup: true)
        server.replies.append((200, ["token": try sign([:])]))
        _ = await c.activate(licenseKey: "LR-TEST")
        server.offline = true
        var r = await c.check()
        XCTAssertEqual(r.status, .valid, "the result stays the offline evaluation")
        XCTAssertEqual(c.lastErrorCode, "network")
        server.offline = false
        server.replies.append((403, ["code": "clock_offset", "message": "Clock."]))
        r = await c.check()
        XCTAssertEqual(c.lastErrorCode, "clock_offset")
        server.replies.append((200, ["token": try sign([:])]))
        r = await c.check()
        XCTAssertTrue(r.isValid)
        XCTAssertNil(c.lastErrorCode, "cleared after a successful refresh")

        let options = LicenseClient.Options(serverURL: URL(string: "https://licensing.test")!, vendor: "ten_x", product: "app",
                                            publicKeyPEM: signer.publicKey.pemRepresentation, suppressTestLicenseWarning: true)
        XCTAssertTrue(options.suppressTestLicenseWarning)
        XCTAssertFalse(LicenseClient.Options(serverURL: URL(string: "https://licensing.test")!, vendor: "ten_x", product: "app",
                                             publicKeyPEM: signer.publicKey.pemRepresentation).suppressTestLicenseWarning, "warns by default")
    }

    /// A suspension comes as a signed token, not an error: it is named in lastErrorCode/lastServerMessage; resumed, both are cleared.
    func testASuspensionIsNamedAndClearedWhenResumed() async throws {
        let server = Server()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = try client(server, dir: dir, virtualMachine: true, detect: false)
        server.replies.append((200, ["token": try sign([:])]))
        _ = await c.activate(licenseKey: "LR-TEST")
        server.replies.append((200, ["token": try sign(["suspended": true])]))
        try await c.refresh()
        XCTAssertEqual(c.evaluateLocal().status, .suspended)
        XCTAssertEqual(c.lastErrorCode, "license_suspended")
        XCTAssertEqual(c.lastServerMessage, Licensing.errorMessage(code: "license_suspended"))
        server.replies.append((200, ["token": try sign([:])]))
        try await c.refresh()
        XCTAssertTrue(c.evaluateLocal().isValid)
        XCTAssertNil(c.lastErrorCode)
        XCTAssertNil(c.lastServerMessage)
    }

    /// The portable SHA-256/HMAC (platforms without CryptoKit or swift-crypto) agrees with the crypto library.
    /// Every server code and client code has exactly the shared English text (test-vectors/error-messages.json), and nothing else.
    func testErrorMessagesMatchTheSharedTable() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../test-vectors/error-messages.json").standardized
        let v = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let server = try XCTUnwrap(v["serverCodes"] as? [String: String])
        let client = try XCTUnwrap(v["clientCodes"] as? [String: String])
        XCTAssertEqual(server.count, 33)
        let expected = server.merging(client) { a, _ in a }
        XCTAssertEqual(Licensing.errorMessages, expected)
        for (code, text) in expected {
            XCTAssertEqual(Licensing.errorMessage(code: code), text, code)
            XCTAssertEqual(Licensing.errorMessage(code: code, serverMessage: ""), text, code)
        }
        XCTAssertEqual(Licensing.errorMessage(code: "license_expired", serverMessage: "From the server."), "From the server.")
        XCTAssertEqual(Licensing.errorMessage(code: "something_new"), v["unknownMessage"] as? String)
        XCTAssertEqual(Licensing.errorMessage(code: nil), "Server error.")
    }

    func testPortableSHA256() {
        let abc = PortableSHA256.hash(Array("abc".utf8)).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(abc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        for n in [0, 1, 55, 56, 63, 64, 65, 119, 200] {
            let data = Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) })
            XCTAssertEqual(PortableSHA256.hash(Array(data)), Signing.sha256(data), "length \(n)")
            for keyLength in [0, 32, 64, 100] {
                let key = (0..<keyLength).map { UInt8(truncatingIfNeeded: $0 &+ 3) }
                XCTAssertEqual(PortableSHA256.hmac(key: key, message: Array(data)), Signing.hmacSHA256(key: key, data: data))
            }
        }
    }

    /// sendMachineName false: no computer name in activate and trial bodies; a name the app passes is still sent.
    func testSendMachineNameOff() async throws {
        let server = Server()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let end = iso(Date() + 14 * 86_400)
        let trial: [String: Any] = try ["token": sign(["licenseKey": "", "customer": "", "kind": "trial", "trial": true, "expiresAt": end,
                                                      "refreshAfter": end, "offlineUntil": end])]
        let off = try client(server, dir: dir.appendingPathComponent("a"), sendMachineName: false)
        server.replies.append((200, ["token": try sign([:])]))
        let a = await off.activate(licenseKey: "LR-TEST")
        XCTAssertTrue(a.success, a.message)
        XCTAssertNil(server.last["machineName"], "no device name in activate")
        let offTrial = try client(server, dir: dir.appendingPathComponent("b"), sendMachineName: false)
        server.replies.append((200, trial))
        let t = await offTrial.startTrial()
        XCTAssertTrue(t.success, t.message)
        XCTAssertNil(server.last["machineName"], "no device name in trial")
        let named = try client(server, dir: dir.appendingPathComponent("c"), sendMachineName: false)
        server.replies.append((200, ["token": try sign([:])]))
        _ = await named.activate(licenseKey: "LR-TEST", machineName: "Front desk")
        XCTAssertEqual(server.last["machineName"] as? String, "Front desk")
        let namedTrial = try client(server, dir: dir.appendingPathComponent("d"), sendMachineName: false)
        server.replies.append((200, trial))
        _ = await namedTrial.startTrial(machineName: "Front desk")
        XCTAssertEqual(server.last["machineName"] as? String, "Front desk")
        let byDefault = try client(server, dir: dir.appendingPathComponent("e"))
        server.replies.append((200, ["token": try sign([:])]))
        _ = await byDefault.activate(licenseKey: "LR-TEST")
        XCTAssertNotNil(server.last["machineName"] as? String, "by default the computer's name is sent")
    }

    /// Fake fingerprint sources (every platform's) that record which identifier sources were read.
    private final class FakeSources {
        var touched: [String] = []

        /// The first source only the disk or board identifier needs; nil when none was read.
        var diskOrBoardTouched: String? {
            touched.first { ["ioreg:IOPlatformUUID", "diskutil", "rootVolumeUUID", "/sys/class/dmi/id/product_uuid"].contains($0) }
        }

        var sources: LicenseClient.FingerprintSources {
            var s = LicenseClient.FingerprintSources()
            s.ioreg = { [unowned self] key in
                touched.append("ioreg:\(key)")
                return key == "IOPlatformUUID" ? "4C4C4544-0031-3510-8052-B4C04F333232" : "C02X"
            }
            s.systemVolumeUUID = { [unowned self] in touched.append("diskutil"); return "1234ABCD-0000-1111-2222-333344445555" }
            s.readFirst = { [unowned self] paths in
                touched.append(paths[0])
                return ["/etc/machine-id": "mid", "/sys/class/dmi/id/product_uuid": "4C4C4544-0031-3510-8052-B4C04F333232"][paths[0]]
            }
            s.rootVolumeUUID = { [unowned self] in touched.append("rootVolumeUUID"); return "1234abcd-0000" }
            s.hostName = { "host-1" }
            return s
        }
    }

    /// includeDiskId / includeBoardId false: those parts are not read (their sources are never called) and are sent as the
    /// placeholder; the defaults still read them. This platform's branch, with fake sources.
    func testDiskAndBoardIdsCanBeLeftOut() throws {
        #if os(macOS) || os(Linux)
        func collect(_ fake: FakeSources, _ disk: Bool, _ board: Bool) -> Fingerprint {
            LicenseClient.collectFingerprint(vendor: "ten_x", product: "app", includeDiskId: disk, includeBoardId: board, sources: fake.sources)
        }
        let all = collect(FakeSources(), true, true)
        XCTAssertNotEqual(all.diskId, Licensing.unavailable)
        XCTAssertNotEqual(all.boardId, Licensing.unavailable)
        let off = FakeSources()
        let none = collect(off, false, false)
        XCTAssertEqual(none.diskId, Licensing.unavailable)
        XCTAssertEqual(none.boardId, Licensing.unavailable)
        XCTAssertEqual(none.machineId, all.machineId)
        XCTAssertEqual(none.hostName, all.hostName)
        XCTAssertNil(off.diskOrBoardTouched, "an excluded identifier was read")
        let diskOnly = collect(FakeSources(), true, false)
        XCTAssertEqual(diskOnly.diskId, all.diskId, "the disk is still read")
        XCTAssertEqual(diskOnly.boardId, Licensing.unavailable)
        let boardOnly = collect(FakeSources(), false, true)
        XCTAssertEqual(boardOnly.boardId, all.boardId, "the board is still read")
        XCTAssertEqual(boardOnly.diskId, Licensing.unavailable)
        #else
        throw XCTSkip("no hardware identifiers on this platform")
        #endif
    }

    /// The client passes includeDiskId / includeBoardId to fingerprint collection when no fingerprint is set.
    func testClientPassesDiskAndBoardOptionsToCollection() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("licenserail-rules-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        for (disk, board) in [(true, true), (false, true), (true, false), (false, false)] {
            var calls: [(Bool, Bool)] = []
            var options = LicenseClient.Options(serverURL: URL(string: "https://licensing.test")!, vendor: "ten_x", product: "app",
                                                publicKeyPEM: signer.publicKey.pemRepresentation, storageDirectory: dir, virtualMachine: false,
                                                transport: { _, _ in (403, try JSONSerialization.data(withJSONObject: ["code": "device_banned"])) },
                                                includeDiskId: disk, includeBoardId: board)
            options.collect = { _, _, d, b in calls.append((d, b)); return self.device }
            let client = try LicenseClient(options: options)
            _ = await client.activate(licenseKey: "LR-TEST")
            XCTAssertEqual(calls.count, 1, "collected once")
            XCTAssertEqual(calls.first?.0, disk, "includeDiskId reaches collection")
            XCTAssertEqual(calls.first?.1, board, "includeBoardId reaches collection")
        }
    }

    #if os(Linux)
    /// Swift on Linux sent no ids at all before 2026-12-04, so every activation got device_not_identified.
    func testLinuxFingerprintIsCollected() {
        let fp = LicenseClient.collectFingerprint(vendor: "ten_x", product: "app")
        XCTAssertEqual(fp.os, "linux")
        XCTAssertNotEqual(fp.hostName, Licensing.unavailable, "the host name is always there")
        if let id = try? String(contentsOfFile: "/etc/machine-id", encoding: .utf8), !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            XCTAssertNotEqual(fp.machineId, Licensing.unavailable)
        }
    }
    #endif
}
