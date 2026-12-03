import Foundation

/// Fill these in from the dashboard before running: switch to the Test environment, open Developers and copy the values from the
/// Swift example there. All of them are public (no API key); the app never needs a secret.
enum Config {
    static let serverURL = URL(string: "https://api.licenserail.com")!
    /// Organization ID, starts with ten_.
    static let vendor = "ten_PASTE_HERE"
    /// Product code, e.g. my-app.
    static let product = "PASTE_HERE"
    /// The Test environment's public key, including the BEGIN and END lines.
    static let publicKeyPEM = """
    -----BEGIN PUBLIC KEY-----
    PASTE_HERE
    -----END PUBLIC KEY-----
    """
    /// Optional: a Test license key (TEST-...) to prefill the text field.
    static let licenseKey = ""
    static let appVersion = "1.0.0"
}
