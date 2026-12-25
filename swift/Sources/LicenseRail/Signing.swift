#if canImport(CryptoKit)
import CryptoKit
#elseif canImport(Crypto)
import Crypto  // swift-crypto (Linux only, see Package.swift): the same API as CryptoKit
#endif
import Foundation

// The only file that touches CryptoKit or swift-crypto. Apple platforms use CryptoKit, Linux uses swift-crypto. Platforms with
// neither (Windows, Android) still compile: hashing (fingerprints, run history) uses the portable SHA-256 below, and ECDSA is not
// available, so the SDK fails closed there: `Licensing.publicKey(pem:)` throws `LicenseRailError.signingUnavailable` (so
// `LicenseClient.init` throws) and no token is ever accepted as valid.

#if canImport(CryptoKit) || canImport(Crypto)
/// The environment's public key (ECDSA P-256).
public typealias LicensePublicKey = P256.Signing.PublicKey
#else
/// Stand-in on platforms without CryptoKit or swift-crypto: a key can't be imported (fails closed).
public struct LicensePublicKey {
    public init(pemRepresentation: String) throws { throw LicenseRailError.signingUnavailable }
}
#endif

public enum LicenseRailError: Error {
    /// This platform has neither CryptoKit nor swift-crypto, so license signatures can't be checked.
    case signingUnavailable
}

enum Signing {
    static func publicKey(pem: String) throws -> LicensePublicKey {
        try LicensePublicKey(pemRepresentation: pem)
    }

    /// The key in base64 (DER); nil without a crypto library.
    static func text(of key: LicensePublicKey) -> String? {
        #if canImport(CryptoKit) || canImport(Crypto)
        return key.derRepresentation.base64EncodedString()
        #else
        return nil
        #endif
    }

    /// ECDSA P-256 / SHA-256 over `message`, the signature in IEEE P1363 (r||s); always false without a crypto library.
    static func isValid(signature: Data, message: Data, key: LicensePublicKey) -> Bool {
        #if canImport(CryptoKit) || canImport(Crypto)
        guard let sig = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
        return key.isValidSignature(sig, for: message)
        #else
        return false
        #endif
    }

    static func sha256(_ data: Data) -> [UInt8] {
        #if canImport(CryptoKit) || canImport(Crypto)
        return Array(SHA256.hash(data: data))
        #else
        return PortableSHA256.hash(Array(data))
        #endif
    }

    static func hmacSHA256(key: [UInt8], data: Data) -> [UInt8] {
        #if canImport(CryptoKit) || canImport(Crypto)
        return Array(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
        #else
        return PortableSHA256.hmac(key: key, message: Array(data))
        #endif
    }
}

/// FIPS 180-4 SHA-256 and RFC 2104 HMAC in plain Swift, for platforms without a crypto library. Always compiled, so the tests can
/// check it against CryptoKit / swift-crypto.
enum PortableSHA256 {
    private static let k: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }

    static func hash(_ message: [UInt8]) -> [UInt8] {
        var h: [UInt32] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
        var m = message
        let bits = UInt64(message.count) * 8
        m.append(0x80)
        while m.count % 64 != 56 { m.append(0) }
        for i in (0..<8).reversed() { m.append(UInt8(truncatingIfNeeded: bits >> (UInt64(i) * 8))) }
        var w = [UInt32](repeating: 0, count: 64)
        for chunk in stride(from: 0, to: m.count, by: 64) {
            for i in 0..<16 {
                let j = chunk + i * 4
                w[i] = UInt32(m[j]) << 24 | UInt32(m[j + 1]) << 16 | UInt32(m[j + 2]) << 8 | UInt32(m[j + 3])
            }
            for i in 16..<64 {
                let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }
            var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7]
            for i in 0..<64 {
                let t1 = hh &+ (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) &+ ((e & f) ^ (~e & g)) &+ k[i] &+ w[i]
                let t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) &+ ((a & b) ^ (a & c) ^ (b & c))
                hh = g; g = f; f = e; e = d &+ t1; d = c; c = b; b = a; a = t1 &+ t2
            }
            h[0] = h[0] &+ a; h[1] = h[1] &+ b; h[2] = h[2] &+ c; h[3] = h[3] &+ d
            h[4] = h[4] &+ e; h[5] = h[5] &+ f; h[6] = h[6] &+ g; h[7] = h[7] &+ hh
        }
        return h.flatMap { v in (0..<4).map { UInt8(truncatingIfNeeded: v >> (24 - UInt32($0) * 8)) } }
    }

    static func hmac(key: [UInt8], message: [UInt8]) -> [UInt8] {
        var k = key.count > 64 ? hash(key) : key
        k += [UInt8](repeating: 0, count: 64 - k.count)
        return hash(k.map { $0 ^ 0x5c } + hash(k.map { $0 ^ 0x36 } + message))
    }
}
