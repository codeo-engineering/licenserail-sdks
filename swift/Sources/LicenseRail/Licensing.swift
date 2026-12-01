#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto  // swift-crypto (Linux): the same API as CryptoKit
#endif
import Foundation

/// Hashed device components.
public struct Fingerprint: Codable, Equatable {
    public var machineId: String
    public var diskId: String
    public var hostName: String
    public var boardId: String
    public var os: String?

    public init(machineId: String, diskId: String, hostName: String, boardId: String, os: String? = nil) {
        self.machineId = machineId; self.diskId = diskId; self.hostName = hostName; self.boardId = boardId; self.os = os
    }

    /// Platforms whose apps run inside a host (an installation, not a computer); they always match exactly.
    public static let hostPlatforms: Set<String> = ["youtrack"]

    var isHostInstallation: Bool { os.map { Fingerprint.hostPlatforms.contains($0.lowercased()) } ?? false }

    /// Whether `presented` is the device this (registered) fingerprint was issued for. `strategy` is the token's `matching`:
    /// nil/"default" (board id + one other, or 2 of 3), "strict" (every registered part equal) or "loose" (any one part).
    public func matches(_ presented: Fingerprint, strategy: String? = nil) -> Bool {
        if isHostInstallation || presented.isHostInstallation {
            return os?.lowercased() == presented.os?.lowercased() && os != nil && Licensing.same(machineId, presented.machineId)
        }
        if let a = os, let b = presented.os, !a.isEmpty, !b.isEmpty, a.lowercased() != b.lowercased() { return false }
        if strategy == "strict" || strategy == "loose" {
            let parts = [(machineId, presented.machineId), (diskId, presented.diskId), (hostName, presented.hostName), (boardId, presented.boardId)]
            let registered = parts.filter { Licensing.available($0.0) }
            let equal = registered.filter { Licensing.same($0.0, $0.1) }.count
            return strategy == "strict" ? !registered.isEmpty && equal == registered.count : equal > 0
        }
        var n = 0
        if Licensing.same(machineId, presented.machineId) { n += 1 }
        if Licensing.same(diskId, presented.diskId) { n += 1 }
        if Licensing.same(hostName, presented.hostName) { n += 1 }
        return Licensing.available(boardId) ? Licensing.same(boardId, presented.boardId) && n >= 1 : n >= 2
    }
}

/// The signed license content. The raw JSON is kept for metadata and future fields.
public struct LicensePayload {
    public let json: [String: Any]
    public let product: String
    public let customer: String
    public let licenseKey: String
    public let kind: String
    /// When the offline check stops accepting the token: the end of grace with grace days; nil when it keeps working (or perpetual).
    public let expiresAt: Date?
    /// The license's own expiry, for showing to the user (nil = perpetual or not sent). Never enforced: `expiresAt` is.
    public var licenseExpiresAt: Date? { Licensing.date(json["licenseExpiresAt"]) }
    public let issuedAt: Date
    public let refreshAfter: Date
    public let offlineUntil: Date
    public let fingerprint: Fingerprint
    public let suspended: Bool
    public var entitlements: [String] { json["entitlements"] as? [String] ?? [] }
    public var metadata: [String: Any] { json["metadata"] as? [String: Any] ?? [:] }
    public var isTest: Bool { json["test"] as? Bool == true }
    public var isFloating: Bool { json["floating"] as? Bool == true }
    public func hasFeature(_ code: String) -> Bool { entitlements.contains(code) }
    /// A keyless trial (startTrial; the token's `trial: true`): valid until expiresAt, never refreshed. A keyed license of kind
    /// "trial" is not one: it refreshes and deactivates on the server like any license.
    public var isTrial: Bool { json["trial"] as? Bool == true }
    /// Device matching applied offline: "strict", "loose" or nil (default).
    public var matching: String? { json["matching"] as? String }
    /// The newest app version this license may run (nil = any).
    public var maxAppVersion: String? { json["maxAppVersion"] as? String }
    /// The license has expired but keeps working (expiration strategy maintain or allow); expiresAt is then nil.
    public var isExpired: Bool { json["expired"] as? Bool == true }
    /// The license expired and works until this time (grace period); nil when not in grace.
    public var graceUntil: Date? { Licensing.date(json["graceUntil"]) }
    public var isInGrace: Bool { graceUntil != nil }
    /// Floating: the seat is borrowed for offline use until this time.
    public var borrowedUntil: Date? { Licensing.date(json["borrowedUntil"]) }
    /// Use counting: the license's limit and the uses so far when the token was issued (nil = not counted).
    public var maxUses: Int? { json["maxUses"] as? Int }
    public var uses: Int? { json["uses"] as? Int }
    /// More devices are active than the license's seats (overdraft).
    public var isOverage: Bool { json["overage"] as? Bool == true }

    init?(data: Data) {
        guard let j = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let fp = j["fingerprint"] as? [String: Any],
              let product = j["product"] as? String,
              let issued = Licensing.date(j["issuedAt"]), let refresh = Licensing.date(j["refreshAfter"]), let offline = Licensing.date(j["offlineUntil"])
        else { return nil }
        json = j
        self.product = product
        customer = j["customer"] as? String ?? ""
        licenseKey = j["licenseKey"] as? String ?? ""
        kind = j["kind"] as? String ?? ""
        expiresAt = Licensing.date(j["expiresAt"])
        issuedAt = issued; refreshAfter = refresh; offlineUntil = offline
        fingerprint = Fingerprint(machineId: fp["machineId"] as? String ?? "", diskId: fp["diskId"] as? String ?? "",
                                  hostName: fp["hostName"] as? String ?? "", boardId: fp["boardId"] as? String ?? "", os: fp["os"] as? String)
        suspended = j["suspended"] as? Bool ?? false
    }
}

public enum LicenseStatus: String {
    case valid = "Valid", missing = "Missing", invalidSignature = "InvalidSignature", wrongProduct = "WrongProduct", wrongMachine = "WrongMachine"
    case expired = "Expired", offlineTooLong = "OfflineTooLong", clockTampered = "ClockTampered", unverified = "Unverified", suspended = "Suspended"
    /// This app version is newer than the license's maxAppVersion.
    case appVersionNotAllowed = "AppVersionNotAllowed"
}

public enum Licensing {
    public static let unavailable = "none"
    public static let revokingCodes: Set<String> = ["license_not_found", "license_suspended", "license_expired", "activation_revoked", "wrong_machine",
                                                    "invalid_token", "license_revoked"]

    static func available(_ v: String) -> Bool { !v.isEmpty && v != unavailable }
    static func same(_ a: String, _ b: String) -> Bool { available(a) && a == b }

    static func date(_ v: Any?) -> Date? {
        guard var s = v as? String else { return nil }
        // .NET writes up to 7 fractional digits; ISO8601DateFormatter reads 3.
        if let r = s.range(of: #"\.\d+"#, options: .regularExpression) {
            let digits = s[r].dropFirst()
            s.replaceSubrange(r, with: "." + String((digits + "000").prefix(3)))
        }
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: s)
    }

    static func base64url(_ s: Substring) -> Data? {
        guard s.allSatisfy({ $0.isLetter && $0.isASCII || $0.isNumber && $0.isASCII || $0 == "-" || $0 == "_" }) else { return nil }
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }

    public static func publicKey(pem: String) throws -> P256.Signing.PublicKey {
        try P256.Signing.PublicKey(pemRepresentation: pem)
    }

    /// Verifies ECDSA P-256 / SHA-256 (IEEE P1363 r||s) over the ASCII encoded body; returns the payload or nil.
    public static func verify(token: String, key: P256.Signing.PublicKey) -> LicensePayload? {
        let parts = token.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 2, let sigData = base64url(parts[1]), sigData.count == 64, let body = base64url(parts[0]),
              let sig = try? P256.Signing.ECDSASignature(rawRepresentation: sigData),
              key.isValidSignature(sig, for: Data(parts[0].utf8)) else { return nil }
        return LicensePayload(data: body)
    }

    /// hex(SHA256(vendor + ":" + product + ":" + part + ":" + upper(trim(raw)))); blank gives "none".
    /// `vendor` is the organization ID (ten_..., never changes).
    public static func hashComponent(vendor: String, product: String, part: String, raw: String?) -> String {
        guard let t = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return unavailable }
        let digest = SHA256.hash(data: Data("\(vendor):\(product):\(part):\(t.uppercased(with: Locale(identifier: "en_US_POSIX")))".utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// "1.10.2" > "1.9"; missing parts are 0; a leading v and anything after the numbers (-beta, +build) are ignored.
    public static func compareVersions(_ a: String, _ b: String) -> Int {
        let x = versionParts(a), y = versionParts(b)
        for i in 0..<max(x.count, y.count) {
            let l = i < x.count ? x[i] : 0, r = i < y.count ? y[i] : 0
            if l != r { return l < r ? -1 : 1 }
        }
        return 0
    }

    /// A version the server compares (versions.json): after trimming Unicode whitespace (incl. U+00A0), 1-50 UTF-16 code units (not
    /// characters) and the first is an ASCII digit.
    public static func isVersion(_ v: String?) -> Bool {
        guard let v else { return false }
        let t = trimVersion(v)
        guard !t.isEmpty, t.utf16.count <= 50, let first = t.unicodeScalars.first else { return false }
        return ("0"..."9").contains(first)
    }

    /// Whitespace as the server trims it (.NET char.IsWhiteSpace): U+0009-U+000D, U+0085 and the Unicode space, line and paragraph
    /// separators (U+0020, U+00A0, U+1680, U+2000-U+200A, U+2028, U+2029, U+202F, U+205F, U+3000).
    static func isServerWhitespace(_ s: Unicode.Scalar) -> Bool {
        switch s.value {
        case 0x09...0x0D, 0x20, 0x85, 0xA0, 0x1680, 0x2000...0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000: return true
        default: return false
        }
    }

    /// Trims by Unicode scalars, as the server does.
    static func trimVersion(_ v: String) -> String {
        let s = v.unicodeScalars
        guard let start = s.firstIndex(where: { !isServerWhitespace($0) }), let end = s.lastIndex(where: { !isServerWhitespace($0) }) else { return "" }
        return String(String.UnicodeScalarView(s[start...end]))
    }

    /// The leading run of ASCII digits and dots, split on "."; a part above 2147483647 counts as 0, as on the server.
    static func versionParts(_ v: String) -> [Int] {
        let t = trimVersion(v).unicodeScalars.drop(while: { $0 == "v" || $0 == "V" })
        let core = String(String.UnicodeScalarView(t.prefix(while: { ("0"..."9").contains($0) || $0 == "." })))
        return core.split(separator: ".").map { part in
            guard let n = Int64(part), n <= Int64(Int32.max) else { return 0 }  // nil: more than Int64 holds
            return Int(n)
        }
    }

    /// False when `appVersion` is newer than `maxAppVersion` (either one missing or not a version: allowed).
    public static func appVersionAllowed(maxAppVersion: String?, appVersion: String?) -> Bool {
        guard let max = maxAppVersion, let app = appVersion, isVersion(max), isVersion(app) else { return true }
        return compareVersions(app, max) <= 0
    }

    /// The offline check (identical in every SDK). The token's `matching` is applied, and `appVersion` (nil = not checked) against
    /// its maxAppVersion. Tokens with `expired: true` (maintain/allow) or `graceUntil` stay valid.
    public static func evaluate(_ p: LicensePayload?, product: String, machine: Fingerprint, now: Date, lastSeen: Date?,
                                appVersion: String? = nil) -> LicenseStatus {
        guard let p else { return .invalidSignature }
        if p.product.lowercased() != product.lowercased() { return .wrongProduct }
        if !p.fingerprint.matches(machine, strategy: p.matching) { return .wrongMachine }
        if p.suspended { return .suspended }
        if !appVersionAllowed(maxAppVersion: p.maxAppVersion, appVersion: appVersion) { return .appVersionNotAllowed }
        guard let seen = lastSeen else { return .unverified }
        if now.addingTimeInterval(86_400) < p.issuedAt || now.addingTimeInterval(600) < seen { return .clockTampered }
        if let e = p.expiresAt, now >= e { return .expired }
        if now >= p.offlineUntil { return .offlineTooLong }
        return .valid
    }

    static func historyMac(_ ms: String, vendor: String, product: String, machine: Fingerprint) -> String {
        let key = SymmetricKey(data: SHA256.hash(data: Data("\(vendor):run-history:\(product):\(machine.machineId):\(machine.boardId)".utf8)))
        let mac = HMAC<SHA256>.authenticationCode(for: Data(ms.utf8), using: key)
        return String(mac.map { String(format: "%02X", $0) }.joined().prefix(32))
    }
}
