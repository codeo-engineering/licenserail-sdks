import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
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
        /// true: `check()` doesn't write the test license warning to stderr (otherwise written once per process).
        public var suppressTestLicenseWarning = false
        /// false: when the app passes no `machineName`, no device name is sent (not the computer's name), and the dashboard shows a new
        /// device as "Unknown" (a device already registered keeps the name it had). A name passed to `activate` / `startTrial` is
        /// still sent.
        public var sendMachineName = true
        /// false: the disk (system volume) identifier is not read (no command runs and no file is read for it) and "none" is sent in
        /// its place. Decide before you ship: turning the board ID off on a device that is already activated (or turning either one
        /// off under the strict matching strategy) makes it stop matching (wrong_machine); deactivate first, then activate again.
        /// With the disk ID off and no board ID (`includeBoardId` false too, or one the device can't read, e.g. Linux without root),
        /// the device is identified only by machine ID and host name; if either is missing, activation fails with
        /// device_not_identified. No effect with a custom `fingerprint` (or on iOS, which never reads it).
        public var includeDiskId = true
        /// false: the board (platform UUID / SMBIOS) identifier is not read and "none" is sent in its place. Decide before you ship:
        /// turning the board ID off on a device that is already activated (or turning either one off under the strict matching
        /// strategy) makes it stop matching (wrong_machine); deactivate first, then activate again. With the disk ID off too, the
        /// device is identified only by machine ID and host name (see `includeDiskId`). No effect with a custom `fingerprint` (or on
        /// iOS, which never reads it).
        public var includeBoardId = true
        /// Tests: collects the fingerprint (vendor, product, includeDiskId, includeBoardId) when `fingerprint` is nil.
        var collect: ((String, String, Bool, Bool) -> Fingerprint)?

        public init(serverURL: URL, vendor: String, product: String, appVersion: String? = nil, publicKeyPEM: String, storageDirectory: URL? = nil,
                    refreshOnStartup: Bool = false, fingerprint: Fingerprint? = nil, keyId: String? = nil, virtualMachine: Bool? = nil,
                    detectVirtualMachine: Bool = true, transport: Transport? = nil, suppressTestLicenseWarning: Bool = false,
                    sendMachineName: Bool = true, includeDiskId: Bool = true, includeBoardId: Bool = true) {
            self.serverURL = serverURL; self.vendor = vendor; self.product = product; self.appVersion = appVersion; self.publicKeyPEM = publicKeyPEM
            self.storageDirectory = storageDirectory; self.refreshOnStartup = refreshOnStartup; self.fingerprint = fingerprint
            self.keyId = keyId; self.virtualMachine = virtualMachine; self.detectVirtualMachine = detectVirtualMachine; self.transport = transport
            self.suppressTestLicenseWarning = suppressTestLicenseWarning
            self.sendMachineName = sendMachineName; self.includeDiskId = includeDiskId; self.includeBoardId = includeBoardId
        }
    }

    private let options: Options
    private let key: LicensePublicKey
    private let dir: URL
    private lazy var fp: Fingerprint = options.fingerprint
        ?? (options.collect ?? { LicenseClient.collectFingerprint(vendor: $0, product: $1, includeDiskId: $2, includeBoardId: $3) })(
            options.vendor, options.product, options.includeDiskId, options.includeBoardId)
    public private(set) var lastServerMessage: String?
    /// The error code of the last failed refresh or heartbeat, also the one `check()` makes: "network" when the server couldn't be
    /// reached, otherwise the server's code (e.g. clock_offset, app_version_not_allowed); nil after a successful refresh.
    public private(set) var lastErrorCode: String?
    /// After license_expired, `check()` asks the server again at most this often; `refresh()` and `activate()` always ask.
    public static let expiredRetry: TimeInterval = 3600
    /// The token the server last refused with license_expired (kept, but `.expired` until a fresh token replaces it), and when.
    private var expired: (token: String, at: Date)?
    /// The clock of the license_expired retry limit; tests move it.
    internal var clock: () -> Date = Date.init
    /// Whether the app runs on a virtual machine (macOS), in a container (Linux) or in the simulator (iOS), detected once per process,
    /// as sent to the server. The options' `virtualMachine` wins; nil when detection is turned off or nothing could be read.
    /// Synchronous: runs the probe on the calling thread if it hasn't run yet (activations, checkouts and trials don't use this).
    public var virtualMachine: Bool? { options.virtualMachine ?? (options.detectVirtualMachine ? VirtualMachine.detect() : nil) }

    /// Starts virtual machine detection in the background and returns at once (once per process; nothing when the options set
    /// `virtualMachine` or turn detection off). Optional: the probe never runs at app start or in `init`, but the first activation,
    /// checkout or trial waits for it (at most 5 seconds); call this earlier, e.g. when the activation screen opens, to avoid that.
    public func warmUpVirtualMachineDetection() {
        if options.virtualMachine == nil && options.detectVirtualMachine { VirtualMachine.warmUp() }
    }

    /// What activations, checkouts and trials send as `virtualMachine`: the probe runs off the caller's thread, at most 5 seconds.
    private func virtualMachineField() async -> Bool? {
        if let set = options.virtualMachine { return set }
        return options.detectVirtualMachine ? await VirtualMachine.detectAsync() : nil
    }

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
        if expired == nil, let at = storedExpiredRefusal(token) { expired = (token, at) } // refused as expired before this process started
        var s = Licensing.evaluate(p, product: options.product, machine: fp, now: now, lastSeen: last, appVersion: options.appVersion)
        if s == .valid, token == expired?.token { s = .expired } // the server said license_expired: valid only after a renewal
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
        } else if r.status == .expired, let x = expired, x.token == read("license.lic"), clock() < x.at + LicenseClient.expiredRetry {
            // license_expired on this very token less than expiredRetry ago: the local result stands until the next retry.
        } else if due || [.expired, .suspended, .offlineTooLong, .clockTampered, .unverified, .appVersionNotAllowed].contains(r.status) {
            let anomalies: [String]? = r.status == .clockTampered ? ["clock_rollback"] : r.status == .unverified ? ["history_missing"] : nil
            try? await refresh(anomalies: anomalies)
            r = evaluateLocal()
        }
        if r.license?.isTest == true, !options.suppressTestLicenseWarning { _ = LicenseClient.testLicenseWarning }
        return r
    }

    /// The test license warning, written to stderr the first time it is read: once per process (a lazily initialized static).
    private static let testLicenseWarning: Void = {
        FileHandle.standardError.write(Data("[licenserail] Test license: not for production use.\n".utf8))
    }()

    /// The device name to send: the app's own, else the computer's name unless `sendMachineName` is false (then nil: not sent).
    private func deviceName(_ name: String?) -> String? {
        name ?? (options.sendMachineName ? ProcessInfo.processInfo.hostName : nil)
    }

    public func activate(licenseKey: String, machineName: String? = nil) async -> ActivationResult {
        let k = licenseKey.trimmingCharacters(in: .whitespaces)
        guard !k.isEmpty else { return ActivationResult(success: false, errorCode: "bad_request", message: "Enter the license key.") }
        // It would only use up a seat.
        guard fp.matches(fp) else {
            return ActivationResult(success: false, errorCode: "device_not_identified", message: Licensing.errorMessage(code: "device_not_identified"))
        }
        var body: [String: Any] = ["licenseKey": k, "product": options.product, "fingerprint": fpJSON()]
        body["machineName"] = deviceName(machineName)
        body["appVersion"] = options.appVersion
        body["virtualMachine"] = await virtualMachineField()
        body["clientTime"] = LicenseClient.clientTime()
        // With it the server refuses a key of the other environment (Test or Live) before it takes a seat.
        body["publicKey"] = Signing.text(of: key)
        do {
            var (ok, data) = try await post("/api/client/v2/activate", body)
            if !ok, data["code"] as? String == "bad_request", (data["message"] as? String ?? "").lowercased().contains("floating") {
                (ok, data) = try await post("/api/client/v2/floating/checkout", body)
            }
            guard ok else { return ActivationResult(success: false, errorCode: data["code"] as? String, message: Licensing.errorMessage(code: data["code"] as? String, serverMessage: data["message"] as? String)) }
            guard saveIfValid(data["token"] as? String ?? "") else {
                return ActivationResult(success: false, errorCode: "invalid_token", message: "The server returned an invalid license.")
            }
        } catch {
            return ActivationResult(success: false, errorCode: "network", message: Licensing.errorMessage(code: "network"))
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
            delete("license.expired")
            return ActivationResult(success: true, errorCode: nil, message: "The license has been removed from this device.")
        }
        let floating = p?.isFloating == true
        do {
            let (ok, data) = try await post(floating ? "/api/client/v2/floating/release" : "/api/client/v2/deactivate", ["token": token, "fingerprint": fpJSON()])
            let code = data["code"] as? String
            if !ok, !Licensing.revokingCodes.contains(code ?? "") {
                return ActivationResult(success: false, errorCode: code, message: Licensing.errorMessage(code: data["code"] as? String, serverMessage: data["message"] as? String))
            }
            delete("license.lic")
            delete("license.expired")
            return ActivationResult(success: true, errorCode: nil, message: "The license has been removed from this device.")
        } catch {
            return ActivationResult(success: false, errorCode: "network", message: "Removing the license needs an internet connection.")
        }
    }

    /// Fresh token now (floating: a heartbeat; call every lease/2 while running).
    /// A keyless trial is never sent to the server: it stays as it is.
    public func refresh(anomalies: [String]? = nil) async throws {
        guard let token = read("license.lic") else { return }
        let p = Licensing.verify(token: token, key: key)
        // A keyless trial is never refreshed: it isn't an activation, so the server would refuse its token with invalid_token (a
        // revoking code) and the trial would be deleted.
        if p?.isTrial == true { return }
        let floating = p?.isFloating == true
        var body: [String: Any] = ["token": token, "fingerprint": fpJSON()]
        body["appVersion"] = options.appVersion
        body["anomalies"] = anomalies
        body["clientTime"] = LicenseClient.clientTime()
        let ok: Bool, data: [String: Any]
        do {
            (ok, data) = try await post(floating ? "/api/client/v2/floating/heartbeat" : "/api/client/v2/refresh", body)
        } catch {
            lastErrorCode = "network" // check() swallows the error; this tells the app the server couldn't be reached
            throw error
        }
        let code = data["code"] as? String ?? ""
        lastErrorCode = ok ? nil : code
        if ok {
            let fresh = data["token"] as? String ?? ""
            _ = saveIfValid(fresh)
            // A suspension comes as a signed token, not an error: name it, so the app can say why (both were empty), and clear
            // an older message once the license is fine again (it stayed after a successful refresh).
            let suspended = Licensing.verify(token: fresh, key: key)?.suspended == true
            lastErrorCode = suspended ? "license_suspended" : nil
            lastServerMessage = suspended ? Licensing.errorMessage(code: "license_suspended") : nil
        }
        else { forgetIfRevoked(data, token: token) }
    }

    /// Refresh, borrow and consume: the local license is removed only on a revoking code (or an expired floating lease).
    /// license_expired keeps it (the device stays activated on the server) but marks this token `.expired`, so the app is told and the
    /// next `check()` refreshes again (at most every `expiredRetry`); a renewal is picked up by that refresh without entering the key.
    private func forgetIfRevoked(_ data: [String: Any], token: String) {
        let code = data["code"] as? String ?? ""
        if Licensing.revokingCodes.contains(code) || code == "lease_expired" {
            delete("license.lic")
            delete("license.expired")
            lastServerMessage = data["message"] as? String
        } else if code == "license_expired" {
            let at = clock()
            expired = (token, at)
            lastServerMessage = data["message"] as? String
            // Kept next to the license, so a restart doesn't turn the refused token Valid again until refreshAfter (2026-12-04).
            let record: [String: Any] = ["token": Self.tokenHash(token), "at": Int64(at.timeIntervalSince1970.rounded(.down))]
            if let json = try? JSONSerialization.data(withJSONObject: record) { write("license.expired", String(decoding: json, as: UTF8.self)) }
        }
    }

    /// When the stored token was refused with license_expired, from `license.expired`; nil for another token or an unreadable record.
    private func storedExpiredRefusal(_ token: String) -> Date? {
        guard let raw = read("license.expired"),
              let d = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any],
              d["token"] as? String == Self.tokenHash(token),
              let at = (d["at"] as? Int).map(Double.init) ?? d["at"] as? Double else { return nil }
        return Date(timeIntervalSince1970: at)
    }

    private static func tokenHash(_ token: String) -> String {
        Signing.sha256(Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Starts (or gets back) this device's keyless trial (needs `keyId` in the options). The trial token is stored and checked like a
    /// license (`isTrial`, the token's `trial: true`); it ends at `expiresAt` and is never refreshed. A keyed license of kind "trial"
    /// refreshes and deactivates like any license. `machineName` is the device name shown to the vendor; the computer's name by
    /// default (pass your own, or set `sendMachineName: false` in the options to send no device name).
    public func startTrial(machineName: String? = nil) async -> ActivationResult {
        guard let keyId = options.keyId, !keyId.trimmingCharacters(in: .whitespaces).isEmpty else {
            return ActivationResult(success: false, errorCode: "bad_request", message: "Set keyId in the options to start a trial.")
        }
        guard fp.matches(fp) else {
            return ActivationResult(success: false, errorCode: "device_not_identified", message: "This device can't be identified, so a trial can't start on it.")
        }
        var body: [String: Any] = ["keyId": keyId, "product": options.product, "fingerprint": fpJSON(), "clientTime": LicenseClient.clientTime()]
        body["machineName"] = deviceName(machineName)
        body["appVersion"] = options.appVersion
        body["virtualMachine"] = await virtualMachineField()
        do {
            let (ok, data) = try await post("/api/client/v2/trial", body)
            guard ok else { return ActivationResult(success: false, errorCode: data["code"] as? String, message: Licensing.errorMessage(code: data["code"] as? String, serverMessage: data["message"] as? String)) }
            guard saveIfValid(data["token"] as? String ?? "") else {
                return ActivationResult(success: false, errorCode: "invalid_token", message: "The server returned an invalid license.")
            }
        } catch {
            return ActivationResult(success: false, errorCode: "network", message: Licensing.errorMessage(code: "network"))
        }
        let r = evaluateLocal()
        return r.isValid ? ActivationResult(success: true, errorCode: nil, message: "The trial has started.")
            : ActivationResult(success: false, errorCode: r.status.rawValue, message: r.status.rawValue)
    }

    /// Floating: keeps this device's seat for offline use for `hours` (up to the license's limit; `borrowedUntil` says until when).
    /// `returnBorrow()` returns it early. bad_request (no request) for hours below 1 and during a keyless trial.
    public func borrow(hours: Int) async -> ActivationResult {
        guard let token = read("license.lic") else {
            return ActivationResult(success: false, errorCode: "no_license", message: Licensing.errorMessage(code: "no_license"))
        }
        let p = Licensing.verify(token: token, key: key)
        if p?.isTrial == true { return ActivationResult(success: false, errorCode: "bad_request", message: "A trial can't be borrowed.") }
        guard p?.isFloating == true else {
            return ActivationResult(success: false, errorCode: "borrow_not_allowed", message: "Only a floating license can be borrowed.")
        }
        guard hours >= 1 else { return ActivationResult(success: false, errorCode: "bad_request", message: "Borrow for at least one hour.") }
        var body: [String: Any] = ["token": token, "fingerprint": fpJSON(), "hours": hours, "clientTime": LicenseClient.clientTime()]
        body["appVersion"] = options.appVersion
        do {
            let (ok, data) = try await post("/api/client/v2/floating/borrow", body)
            guard ok else {
                forgetIfRevoked(data, token: token)
                return ActivationResult(success: false, errorCode: data["code"] as? String ?? "", message: Licensing.errorMessage(code: data["code"] as? String, serverMessage: data["message"] as? String))
            }
            guard saveIfValid(data["token"] as? String ?? "") else {
                return ActivationResult(success: false, errorCode: "invalid_token", message: "The server returned an invalid license.")
            }
        } catch {
            return ActivationResult(success: false, errorCode: "network", message: "Borrowing the license needs an internet connection.")
        }
        return ActivationResult(success: true, errorCode: nil, message: "The license is borrowed for offline use.")
    }

    /// Floating: returns the (borrowed) seat early, the same as releasing it with `deactivate()`; the local license is removed.
    /// borrow_not_allowed (no request) when the license isn't floating, so a node-locked device is never deactivated by it.
    public func returnBorrow() async -> ActivationResult {
        guard let token = read("license.lic") else { return ActivationResult(success: true, errorCode: nil, message: "There is no license on this device.") }
        let p = Licensing.verify(token: token, key: key)
        guard let p, p.isFloating, !p.isTrial else {
            return ActivationResult(success: false, errorCode: "borrow_not_allowed", message: "Only a floating license can be borrowed and returned.")
        }
        return await deactivate()
    }

    /// Licenses with a use limit: counts `count` uses on the server; errorCode use_limit_reached once they're used up. bad_request (no
    /// request) for a count below 1 and during a keyless trial.
    public func consume(count: Int = 1) async -> UseResult {
        guard let token = read("license.lic") else {
            return UseResult(success: false, uses: nil, maxUses: nil, errorCode: "no_license", message: Licensing.errorMessage(code: "no_license"))
        }
        guard count >= 1 else { return UseResult(success: false, uses: nil, maxUses: nil, errorCode: "bad_request", message: "count must be at least 1.") }
        if Licensing.verify(token: token, key: key)?.isTrial == true {
            return UseResult(success: false, uses: nil, maxUses: nil, errorCode: "bad_request", message: "Uses can't be counted during a trial.")
        }
        do {
            let (ok, data) = try await post("/api/client/v2/use", ["token": token, "fingerprint": fpJSON(), "count": count])
            guard ok else {
                forgetIfRevoked(data, token: token)
                return UseResult(success: false, uses: nil, maxUses: nil, errorCode: data["code"] as? String, message: Licensing.errorMessage(code: data["code"] as? String, serverMessage: data["message"] as? String))
            }
            let uses = data["uses"] as? Int, max = data["maxUses"] as? Int
            return UseResult(success: true, uses: uses, maxUses: max, errorCode: nil, message: "\(uses ?? 0) of \(max ?? 0) uses.")
        } catch {
            return UseResult(success: false, uses: nil, maxUses: nil, errorCode: "network", message: Licensing.errorMessage(code: "network"))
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
            let (d, response) = try await LicenseClient.send(req)
            result = ((response as? HTTPURLResponse)?.statusCode ?? 0, d)
        }
        let status = result.status, data = result.body
        let ok = (200..<300).contains(status)
        let json = data.isEmpty ? [:] : (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        // Not our server (a captive portal, a proxy): the same as being offline.
        if ok, json == nil { throw URLError(.cannotParseResponse) }
        return (ok, json ?? [:])
    }

    private static func send(_ req: URLRequest) async throws -> (Data, URLResponse) {
        #if canImport(FoundationNetworking)
        // Linux: swift-corelibs-foundation has no async URLSession.data(for:).
        return try await withCheckedThrowingContinuation { cont in
            URLSession.shared.dataTask(with: req) { data, response, error in
                if let error { cont.resume(throwing: error) }
                else if let response { cont.resume(returning: (data ?? Data(), response)) }
                else { cont.resume(throwing: URLError(.badServerResponse)) }
            }.resume()
        }
        #else
        return try await URLSession.shared.data(for: req)
        #endif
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

    /// Only this user can read the files (the license key is in them): the folder 0700, each file written 0600 to a new name and
    /// moved into place, so an existing file's wider mode, or a link planted under its name, is replaced rather than followed.
    private func write(_ name: String, _ value: String) {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let temp = dir.appendingPathComponent("\(name).\(ProcessInfo.processInfo.processIdentifier).\(UUID().uuidString).tmp")
        guard FileManager.default.createFile(atPath: temp.path, contents: nil, attributes: [.posixPermissions: 0o600]) else { return }
        do {
            let handle = try FileHandle(forWritingTo: temp)
            handle.write(Data(value.utf8))
            try handle.close()
            guard rename(temp.path, dir.appendingPathComponent(name).path) == 0 else { throw CocoaError(.fileWriteUnknown) }
        } catch {
            try? FileManager.default.removeItem(at: temp)
        }
    }

    private func delete(_ name: String) { try? FileManager.default.removeItem(at: dir.appendingPathComponent(name)) }

    /// macOS: hardware serial (machine), IOPlatformUUID (board), host name. iOS: identifierForVendor (no hardware ids).
    #if os(macOS)
    /// The system volume's UUID from `diskutil info /` (stdout only; killed after 5 seconds), as the Go and .NET SDKs read it, so the
    /// disk component is the same in every SDK. nil when unreadable.
    static func systemVolumeUUID() -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        p.arguments = ["info", "/"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        DispatchQueue.global().asyncAfter(deadline: .now() + 5) { if p.isRunning { p.terminate() } }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard let text = String(data: data, encoding: .utf8),
              let re = try? NSRegularExpression(pattern: "Volume UUID:\\s*([0-9A-F-]+)", options: .caseInsensitive),
              let m = re.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              let r = Range(m.range(at: 1), in: text) else { return nil }
        return String(text[r])
    }
    #endif

    #if os(Linux)
    /// The first readable, non-empty file of `paths`, trimmed; nil when none.
    static func readFirst(_ paths: [String]) -> String? {
        for path in paths {
            if let text = try? String(contentsOfFile: path, encoding: .utf8) {
                let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
                if !t.isEmpty { return t }
            }
        }
        return nil
    }

    /// The root file system's UUID: its device from /proc/self/mountinfo, then `blkid -s UUID -o value <device>` (stdout only;
    /// killed after 5 seconds), the same source as the Go and .NET SDKs. nil when unreadable.
    static func rootVolumeUUID() -> String? {
        guard let info = readFirst(["/proc/self/mountinfo"]) else { return nil }
        for line in info.split(separator: "\n") {
            let f = line.split(separator: " ").map(String.init)
            guard f.count > 4, f[4] == "/", let dash = f.firstIndex(of: "-"), dash + 2 < f.count else { continue }
            for blkid in ["/usr/sbin/blkid", "/sbin/blkid", "/usr/bin/blkid"] where FileManager.default.isExecutableFile(atPath: blkid) {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: blkid)
                p.arguments = ["-s", "UUID", "-o", "value", f[dash + 2]]
                let out = Pipe()
                p.standardOutput = out
                p.standardError = FileHandle.nullDevice
                p.standardInput = FileHandle.nullDevice
                do { try p.run() } catch { return nil }
                DispatchQueue.global().asyncAfter(deadline: .now() + 5) { if p.isRunning { p.terminate() } }
                let data = out.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                guard p.terminationStatus == 0 else { return nil }
                let uuid = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
                return uuid?.isEmpty == false ? uuid : nil
            }
            return nil
        }
        return nil
    }
    #endif

    /// What fingerprint collection reads, one source per identifier; tests pass fakes to see which identifiers are read.
    struct FingerprintSources {
        /// macOS: an IOPlatformExpertDevice property (serial number or platform UUID), read per key.
        var ioreg: (String) -> String? = { _ in nil }
        /// macOS: the system volume's UUID (`diskutil info /`).
        var systemVolumeUUID: () -> String? = { nil }
        /// Linux: the first non-empty file of the paths, trimmed.
        var readFirst: ([String]) -> String? = { _ in nil }
        /// Linux: the root file system's UUID (/proc/self/mountinfo, then blkid).
        var rootVolumeUUID: () -> String? = { nil }
        var hostName: () -> String = { ProcessInfo.processInfo.hostName }

        /// This device.
        static var system: FingerprintSources {
            var s = FingerprintSources()
            #if os(macOS)
            s.ioreg = LicenseClient.ioreg
            s.systemVolumeUUID = LicenseClient.systemVolumeUUID
            #elseif os(Linux)
            s.readFirst = LicenseClient.readFirst
            s.rootVolumeUUID = LicenseClient.rootVolumeUUID
            #endif
            return s
        }
    }

    #if os(macOS)
    static func ioreg(_ key: String) -> String? {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        defer { IOObjectRelease(service) }
        return IORegistryEntryCreateCFProperty(service, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String
    }
    #endif

    /// Collects and hashes this device's fingerprint. With `includeDiskId` / `includeBoardId` false that identifier is not read and
    /// `Licensing.unavailable` ("none") is sent in its place (see `Options.includeDiskId`).
    public static func collectFingerprint(vendor: String, product: String, includeDiskId: Bool = true, includeBoardId: Bool = true) -> Fingerprint {
        collectFingerprint(vendor: vendor, product: product, includeDiskId: includeDiskId, includeBoardId: includeBoardId, sources: .system)
    }

    static func collectFingerprint(vendor: String, product: String, includeDiskId: Bool, includeBoardId: Bool, sources src: FingerprintSources) -> Fingerprint {
        #if os(macOS)
        return Fingerprint(machineId: Licensing.hashComponent(vendor: vendor, product: product, part: "machine", raw: src.ioreg(kIOPlatformSerialNumberKey)),
                           diskId: Licensing.hashComponent(vendor: vendor, product: product, part: "disk", raw: includeDiskId ? src.systemVolumeUUID() : nil),
                           hostName: Licensing.hashComponent(vendor: vendor, product: product, part: "host", raw: src.hostName()),
                           boardId: Licensing.hashComponent(vendor: vendor, product: product, part: "board", raw: includeBoardId ? src.ioreg(kIOPlatformUUIDKey) : nil), os: "macos")
        #elseif canImport(UIKit)
        let installId = UIDevice.current.identifierForVendor?.uuidString
        return Fingerprint(machineId: Licensing.hashComponent(vendor: vendor, product: product, part: "machine", raw: installId), diskId: Licensing.unavailable,
                           hostName: Licensing.hashComponent(vendor: vendor, product: product, part: "host", raw: UIDevice.current.model),
                           boardId: Licensing.unavailable, os: "ios")
        #elseif os(Linux)
        // The same sources as the Go and .NET SDKs, so one Linux machine gets the same fingerprint from every SDK. Before
        // 2026-12-04 Swift on Linux sent no ids at all, so every activation was refused with device_not_identified.
        var board = includeBoardId ? src.readFirst(["/sys/class/dmi/id/product_uuid"]) : nil
        if let b = board, b.replacingOccurrences(of: "-", with: "").allSatisfy({ $0 == "0" || $0 == "F" || $0 == "f" }) {
            board = nil // a placeholder some firmware reports instead of a real id
        }
        return Fingerprint(machineId: Licensing.hashComponent(vendor: vendor, product: product, part: "machine",
                                                              raw: src.readFirst(["/etc/machine-id", "/var/lib/dbus/machine-id"])),
                           diskId: Licensing.hashComponent(vendor: vendor, product: product, part: "disk", raw: includeDiskId ? src.rootVolumeUUID() : nil),
                           hostName: Licensing.hashComponent(vendor: vendor, product: product, part: "host", raw: src.hostName()),
                           boardId: Licensing.hashComponent(vendor: vendor, product: product, part: "board", raw: board), os: "linux")
        #else
        return Fingerprint(machineId: Licensing.unavailable, diskId: Licensing.unavailable, hostName: Licensing.unavailable, boardId: Licensing.unavailable)
        #endif
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
