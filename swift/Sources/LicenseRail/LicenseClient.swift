import CryptoKit
import Foundation
#if canImport(IOKit)
import IOKit
#endif
#if canImport(UIKit)
import UIKit
#endif

public struct ActivationResult {
    public let success: Bool
    public let errorCode: String?
    public let message: String
}

/// `consume(count:)`: the license's use counter after the use (nil when the server wasn't reached or refused).
public struct UseResult {
    public let success: Bool
    public let uses: Int?
    public let maxUses: Int?
    public let errorCode: String?
    public let message: String
}

public struct CheckResult {
    public let status: LicenseStatus
    public let license: LicensePayload?
    public var isValid: Bool { status == .valid }
}

/// Licensing for macOS and iOS apps. Needs only the public key; never ship an API key.
public final class LicenseClient {
    /// POSTs a JSON body; returns the HTTP status and body. Throws when the server can't be reached.
    public typealias Transport = (_ url: URL, _ body: Data) async throws -> (status: Int, body: Data)

    public struct Options {
        public var serverURL: URL
        /// Your organization ID from the dashboard (ten_...; part of every device identity).
        public var vendor: String
        public var product: String
        public var appVersion: String?
        public var publicKeyPEM: String
        public var storageDirectory: URL?
        public var refreshOnStartup = false
        public var fingerprint: Fingerprint?
        /// The environment's signing key id (public; from the dashboard or `licenserail init`); needed by `startTrial()`.
        public var keyId: String?
        /// Sent as `virtualMachine` with activations, checkouts and trials instead of detecting it.
        public var virtualMachine: Bool?
        /// false: no detection and no `virtualMachine` field (the server treats it as not checked).
        public var detectVirtualMachine = true
        /// Replaces URLSession (tests, custom networking).
        public var transport: Transport?

        public init(serverURL: URL, vendor: String, product: String, appVersion: String? = nil, publicKeyPEM: String, storageDirectory: URL? = nil,
                    refreshOnStartup: Bool = false, fingerprint: Fingerprint? = nil, keyId: String? = nil, virtualMachine: Bool? = nil,
                    detectVirtualMachine: Bool = true, transport: Transport? = nil) {
            self.serverURL = serverURL; self.vendor = vendor; self.product = product; self.appVersion = appVersion; self.publicKeyPEM = publicKeyPEM
            self.storageDirectory = storageDirectory; self.refreshOnStartup = refreshOnStartup; self.fingerprint = fingerprint
            self.keyId = keyId; self.virtualMachine = virtualMachine; self.detectVirtualMachine = detectVirtualMachine; self.transport = transport
        }
    }

    private let options: Options
    private let key: P256.Signing.PublicKey
    private let dir: URL
    private lazy var fp: Fingerprint = options.fingerprint ?? LicenseClient.collectFingerprint(vendor: options.vendor, product: options.product)
    public private(set) var lastServerMessage: String?
    /// The error code of the last refused refresh or heartbeat (e.g. clock_offset, app_version_not_allowed); nil after a success.
    public private(set) var lastErrorCode: String?
    /// Whether the app runs on a virtual machine (macOS), in a container (Linux) or in the simulator (iOS), detected once per process,
    /// as sent to the server. The options' `virtualMachine` wins; nil when detection is turned off or nothing could be read.
    public private(set) lazy var virtualMachine: Bool? = options.virtualMachine ?? (options.detectVirtualMachine ? VirtualMachine.detect() : nil)

    /// The device clock as the server checks it: UTC, ISO 8601, whole seconds.
    static func clientTime(_ date: Date = Date()) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f.string(from: date)
    }

    public init(options: Options) throws {
        self.options = options
        key = try Licensing.publicKey(pem: options.publicKeyPEM)
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first ?? FileManager.default.temporaryDirectory
        dir = options.storageDirectory ?? base.appendingPathComponent("licenserail/\(options.product)", isDirectory: true)
    }

    public var license: LicensePayload? { read("license.lic").flatMap { Licensing.verify(token: $0, key: key) } }

    public func evaluateLocal() -> CheckResult {
        guard let token = read("license.lic") else { return CheckResult(status: .missing, license: nil) }
        let p = Licensing.verify(token: token, key: key)
        let last = decodeHistory(read("license.seen"))
        let now = Date()
        let s = Licensing.evaluate(p, product: options.product, machine: fp, now: now, lastSeen: last, appVersion: options.appVersion)
        if [.valid, .expired, .offlineTooLong].contains(s), last.map({ now > $0 }) ?? true { write("license.seen", encodeHistory(now)) }
        return CheckResult(status: s, license: p)
    }

    /// Call on startup: evaluates offline, refreshes online when due or when only the server can clear the state.
    public func check() async -> CheckResult {
        var r = evaluateLocal()
        let due = r.isValid && (options.refreshOnStartup || Date() >= r.license!.refreshAfter)
        if r.license?.isTrial == true {
            // A trial is never refreshed: its token is valid until it ends. Only the run history needs the server: ask for the trial again.
            if r.status == .unverified || r.status == .clockTampered {
                _ = await startTrial()
                r = evaluateLocal()
            }
        } else if due || [.expired, .suspended, .offlineTooLong, .clockTampered, .unverified, .appVersionNotAllowed].contains(r.status) {
            let anomalies: [String]? = r.status == .clockTampered ? ["clock_rollback"] : r.status == .unverified ? ["history_missing"] : nil
            try? await refresh(anomalies: anomalies)
            r = evaluateLocal()
        }
        if r.license?.isTest == true { print("[licenserail] Test license: not for production use.") }
        return r
    }

    public func activate(licenseKey: String, machineName: String? = nil) async -> ActivationResult {
        let k = licenseKey.trimmingCharacters(in: .whitespaces)
        guard !k.isEmpty else { return ActivationResult(success: false, errorCode: "bad_request", message: "Enter the license key.") }
        // It would only use up a seat.
        guard fp.matches(fp) else {
            return ActivationResult(success: false, errorCode: "device_not_identified", message: "This device can't be identified, so a license can't be activated on it.")
        }
        var body: [String: Any] = ["licenseKey": k, "product": options.product, "fingerprint": fpJSON(),
                                   "machineName": machineName ?? ProcessInfo.processInfo.hostName]
        body["appVersion"] = options.appVersion
        body["virtualMachine"] = virtualMachine
        body["clientTime"] = LicenseClient.clientTime()
        do {
            var (ok, data) = try await post("/api/client/v2/activate", body)
            if !ok, data["code"] as? String == "bad_request", (data["message"] as? String ?? "").lowercased().contains("floating") {
                (ok, data) = try await post("/api/client/v2/floating/checkout", body)
            }
            guard ok else { return ActivationResult(success: false, errorCode: data["code"] as? String, message: data["message"] as? String ?? "Server error.") }
            guard saveIfValid(data["token"] as? String ?? "") else {
                return ActivationResult(success: false, errorCode: "invalid_token", message: "The server returned an invalid license.")
            }
        } catch {
            return ActivationResult(success: false, errorCode: "network", message: "Could not connect to the license server.")
        }
        let r = evaluateLocal()
        return r.isValid ? ActivationResult(success: true, errorCode: nil, message: "The license has been activated.")
            : ActivationResult(success: false, errorCode: r.status.rawValue, message: r.status.rawValue)
    }

    public func deactivate() async -> ActivationResult {
        guard let token = read("license.lic") else { return ActivationResult(success: true, errorCode: nil, message: "There is no license on this device.") }
        let p = Licensing.verify(token: token, key: key)
        if p?.isTrial == true {  // a trial has no seat to free
            delete("license.lic")
            return ActivationResult(success: true, errorCode: nil, message: "The license has been removed from this device.")
        }
        let floating = p?.isFloating == true
        do {
            let (ok, data) = try await post(floating ? "/api/client/v2/floating/release" : "/api/client/v2/deactivate", ["token": token, "fingerprint": fpJSON()])
            let code = data["code"] as? String
            if !ok, !Licensing.revokingCodes.contains(code ?? "") {
                return ActivationResult(success: false, errorCode: code, message: data["message"] as? String ?? "Server error.")
            }
            delete("license.lic")
            return ActivationResult(success: true, errorCode: nil, message: "The license has been removed from this device.")
        } catch {
            return ActivationResult(success: false, errorCode: "network", message: "Removing the license needs an internet connection.")
        }
    }

    /// Fresh token now (floating: a heartbeat; call every lease/2 while running).
    public func refresh(anomalies: [String]? = nil) async throws {
        guard let token = read("license.lic") else { return }
        let floating = Licensing.verify(token: token, key: key)?.isFloating == true
        var body: [String: Any] = ["token": token, "fingerprint": fpJSON()]
        body["appVersion"] = options.appVersion
        body["anomalies"] = anomalies
        body["clientTime"] = LicenseClient.clientTime()
        let (ok, data) = try await post(floating ? "/api/client/v2/floating/heartbeat" : "/api/client/v2/refresh", body)
        let code = data["code"] as? String ?? ""
        lastErrorCode = ok ? nil : code
        if ok { _ = saveIfValid(data["token"] as? String ?? "") }
        else if Licensing.revokingCodes.contains(code) || code == "lease_expired" {
            delete("license.lic")
            lastServerMessage = data["message"] as? String
        }
    }

    /// Starts (or gets back) this device's keyless trial (needs `keyId` in the options). The trial token is stored and checked like a
    /// license (`isTrial`, the token's `trial: true`); it ends at `expiresAt` and is never refreshed. A keyed license of kind "trial"
    /// refreshes and deactivates like any license.
    public func startTrial() async -> ActivationResult {
        guard let keyId = options.keyId, !keyId.trimmingCharacters(in: .whitespaces).isEmpty else {
            return ActivationResult(success: false, errorCode: "bad_request", message: "Set keyId in the options to start a trial.")
        }
        guard fp.matches(fp) else {
            return ActivationResult(success: false, errorCode: "device_not_identified", message: "This device can't be identified, so a trial can't start on it.")
        }
        var body: [String: Any] = ["keyId": keyId, "product": options.product, "fingerprint": fpJSON(), "machineName": ProcessInfo.processInfo.hostName,
                                   "clientTime": LicenseClient.clientTime()]
        body["appVersion"] = options.appVersion
        body["virtualMachine"] = virtualMachine
        do {
            let (ok, data) = try await post("/api/client/v2/trial", body)
            guard ok else { return ActivationResult(success: false, errorCode: data["code"] as? String, message: data["message"] as? String ?? "Server error.") }
            guard saveIfValid(data["token"] as? String ?? "") else {
                return ActivationResult(success: false, errorCode: "invalid_token", message: "The server returned an invalid license.")
            }
        } catch {
            return ActivationResult(success: false, errorCode: "network", message: "Could not connect to the license server.")
        }
        let r = evaluateLocal()
        return r.isValid ? ActivationResult(success: true, errorCode: nil, message: "The trial has started.")
            : ActivationResult(success: false, errorCode: r.status.rawValue, message: r.status.rawValue)
    }

    /// Floating: keeps this device's seat for offline use for `hours` (up to the license's limit; `borrowedUntil` says until when).
    /// `deactivate()` returns it early.
    public func borrow(hours: Int) async -> ActivationResult {
        guard let token = read("license.lic") else {
            return ActivationResult(success: false, errorCode: "no_license", message: "There is no license on this device.")
        }
        guard Licensing.verify(token: token, key: key)?.isFloating == true else {
            return ActivationResult(success: false, errorCode: "borrow_not_allowed", message: "Only a floating license can be borrowed.")
        }
        var body: [String: Any] = ["token": token, "fingerprint": fpJSON(), "hours": hours, "clientTime": LicenseClient.clientTime()]
        body["appVersion"] = options.appVersion
        do {
            let (ok, data) = try await post("/api/client/v2/floating/borrow", body)
            guard ok else {
                let code = data["code"] as? String ?? ""
                if Licensing.revokingCodes.contains(code) || code == "lease_expired" { delete("license.lic") }
                return ActivationResult(success: false, errorCode: code, message: data["message"] as? String ?? "Server error.")
            }
            guard saveIfValid(data["token"] as? String ?? "") else {
                return ActivationResult(success: false, errorCode: "invalid_token", message: "The server returned an invalid license.")
            }
        } catch {
            return ActivationResult(success: false, errorCode: "network", message: "Borrowing the license needs an internet connection.")
        }
        return ActivationResult(success: true, errorCode: nil, message: "The license is borrowed for offline use.")
    }

    /// Licenses with a use limit: counts `count` uses on the server; errorCode use_limit_reached once they're used up.
    public func consume(count: Int = 1) async -> UseResult {
        guard let token = read("license.lic") else {
            return UseResult(success: false, uses: nil, maxUses: nil, errorCode: "no_license", message: "There is no license on this device.")
        }
        do {
            let (ok, data) = try await post("/api/client/v2/use", ["token": token, "fingerprint": fpJSON(), "count": count])
            guard ok else {
                return UseResult(success: false, uses: nil, maxUses: nil, errorCode: data["code"] as? String, message: data["message"] as? String ?? "Server error.")
            }
            let uses = data["uses"] as? Int, max = data["maxUses"] as? Int
            return UseResult(success: true, uses: uses, maxUses: max, errorCode: nil, message: "\(uses ?? 0) of \(max ?? 0) uses.")
        } catch {
            return UseResult(success: false, uses: nil, maxUses: nil, errorCode: "network", message: "Could not connect to the license server.")
        }
    }

    private func fpJSON() -> [String: Any] {
        var d: [String: Any] = ["machineId": fp.machineId, "diskId": fp.diskId, "hostName": fp.hostName, "boardId": fp.boardId]
        d["os"] = fp.os
        return d
    }

    private func post(_ path: String, _ body: [String: Any]) async throws -> (Bool, [String: Any]) {
        let url = options.serverURL.appendingPathComponent(path)
        let payload = try JSONSerialization.data(withJSONObject: body)
        let result: (status: Int, body: Data)
        if let transport = options.transport {
            result = try await transport(url, payload)
        } else {
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = payload
            req.timeoutInterval = 10
            let (d, response) = try await URLSession.shared.data(for: req)
            result = ((response as? HTTPURLResponse)?.statusCode ?? 0, d)
        }
        let status = result.status, data = result.body
        let ok = (200..<300).contains(status)
        let json = data.isEmpty ? [:] : (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        // Not our server (a captive portal, a proxy): the same as being offline.
        if ok, json == nil { throw URLError(.cannotParseResponse) }
        return (ok, json ?? [:])
    }

    private func saveIfValid(_ token: String) -> Bool {
        guard let p = Licensing.verify(token: token, key: key), p.product.lowercased() == options.product.lowercased() else { return false }
        write("license.lic", token)
        write("license.seen", encodeHistory(Date()))
        return true
    }

    private func encodeHistory(_ at: Date) -> String {
        let ms = String(Int64(at.timeIntervalSince1970 * 1000))
        return "\(ms).\(Licensing.historyMac(ms, vendor: options.vendor, product: options.product, machine: fp))"
    }

    private func decodeHistory(_ v: String?) -> Date? {
        guard let parts = v?.split(separator: "."), parts.count == 2, let ms = Int64(parts[0]),
              String(parts[1]) == Licensing.historyMac(String(parts[0]), vendor: options.vendor, product: options.product, machine: fp) else { return nil }
        return Date(timeIntervalSince1970: Double(ms) / 1000)
    }

    private func read(_ name: String) -> String? {
        (try? String(contentsOf: dir.appendingPathComponent(name), encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
    }

    private func write(_ name: String, _ value: String) {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? value.write(to: dir.appendingPathComponent(name), atomically: true, encoding: .utf8)
    }

    private func delete(_ name: String) { try? FileManager.default.removeItem(at: dir.appendingPathComponent(name)) }

    /// macOS: hardware serial (machine), IOPlatformUUID (board), host name. iOS: identifierForVendor (no hardware ids).
    public static func collectFingerprint(vendor: String, product: String) -> Fingerprint {
        #if os(macOS)
        func ioreg(_ key: String) -> String? {
            let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
            defer { IOObjectRelease(service) }
            return IORegistryEntryCreateCFProperty(service, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String
        }
        return Fingerprint(machineId: Licensing.hashComponent(vendor: vendor, product: product, part: "machine", raw: ioreg(kIOPlatformSerialNumberKey)),
                           diskId: Licensing.unavailable,
                           hostName: Licensing.hashComponent(vendor: vendor, product: product, part: "host", raw: ProcessInfo.processInfo.hostName),
                           boardId: Licensing.hashComponent(vendor: vendor, product: product, part: "board", raw: ioreg(kIOPlatformUUIDKey)), os: "macos")
        #elseif canImport(UIKit)
        let installId = UIDevice.current.identifierForVendor?.uuidString
        return Fingerprint(machineId: Licensing.hashComponent(vendor: vendor, product: product, part: "machine", raw: installId), diskId: Licensing.unavailable,
                           hostName: Licensing.hashComponent(vendor: vendor, product: product, part: "host", raw: UIDevice.current.model),
                           boardId: Licensing.unavailable, os: "ios")
        #else
        return Fingerprint(machineId: Licensing.unavailable, diskId: Licensing.unavailable, hostName: Licensing.unavailable, boardId: Licensing.unavailable)
        #endif
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
