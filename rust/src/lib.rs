//! LicenseRail client SDK: offline license verification, activation, refresh and floating leases.
//!
//! ```no_run
//! use licenserail::{LicenseClient, Options};
//! let mut client = LicenseClient::new(Options {
//!     server_url: "https://api.licenserail.com".into(),
//!     vendor: "ten_6f1a7e2c3b4d4e5f8a9b0c1d2e3f4a5b".into(),
//!     product: "my-app".into(),
//!     public_key_pem: std::fs::read_to_string("public-key.pem").unwrap(),
//!     ..Options::default()
//! }).unwrap();
//! if !client.check().is_valid() {
//!     client.activate("XXXXX-XXXXX-XXXXX-XXXXX", None);
//! }
//! ```

mod client;
mod fingerprint;
pub mod virtualization;

pub use client::{error_message, ActivationResult, CheckResult, LicenseClient, Options, UseResult, ERROR_MESSAGES, EXPIRED_RETRY};
pub use fingerprint::{collect_fingerprint, collect_fingerprint_with};
pub use virtualization::detect_virtual_machine;

use std::cmp::Ordering;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const UNAVAILABLE: &str = "none";

/// Server error codes on which the local license is deleted; any other error keeps it. `license_expired` isn't one: the server
/// keeps the device activated, so the license stays, is reported `Expired` and is refreshed again (a renewal needs no key).
pub const REVOKING_CODES: &[&str] = &[
    "license_not_found", "activation_revoked", "wrong_machine", "invalid_token", "license_revoked",
];

/// Platforms whose apps run inside a host (an installation, not a computer); they always match exactly.
pub const HOST_PLATFORMS: &[&str] = &["youtrack"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Valid,
    Missing,
    InvalidSignature,
    WrongProduct,
    WrongMachine,
    Expired,
    OfflineTooLong,
    ClockTampered,
    Unverified,
    Suspended,
    /// The app's version is newer than the token's `maxAppVersion`.
    AppVersionNotAllowed,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Valid => "Valid",
            Status::Missing => "Missing",
            Status::InvalidSignature => "InvalidSignature",
            Status::WrongProduct => "WrongProduct",
            Status::WrongMachine => "WrongMachine",
            Status::Expired => "Expired",
            Status::OfflineTooLong => "OfflineTooLong",
            Status::ClockTampered => "ClockTampered",
            Status::Unverified => "Unverified",
            Status::Suspended => "Suspended",
            Status::AppVersionNotAllowed => "AppVersionNotAllowed",
        }
    }
}

/// Hashed device components.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fingerprint {
    pub machine_id: String,
    pub disk_id: String,
    pub host_name: String,
    pub board_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
}

/// The signed license content.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Payload {
    pub license_id: String,
    pub activation_id: String,
    pub license_key: String,
    pub product: String,
    pub customer: String,
    pub kind: String,
    /// What the offline check enforces: the end of grace when the license has grace days; None when the license is perpetual
    /// or its strategy (maintain, allow) keeps it working after expiry. Show `license_expires_at` to the user instead.
    pub expires_at: Option<DateTime<Utc>>,
    /// The license's own expiry (None: perpetual), for showing to the user; never enforced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_expires_at: Option<DateTime<Utc>>,
    pub issued_at: DateTime<Utc>,
    pub refresh_after: DateTime<Utc>,
    pub offline_until: DateTime<Utc>,
    pub fingerprint: Fingerprint,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub test: Option<bool>,
    #[serde(default)]
    pub entitlements: Option<Vec<String>>,
    #[serde(default)]
    pub metadata: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    pub floating: Option<bool>,
    #[serde(default)]
    pub lease_expires_at: Option<DateTime<Utc>>,
    /// A keyless trial (never refreshed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial: Option<bool>,
    /// Device matching applied offline: "strict", "loose" or None (default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching: Option<String>,
    /// The newest app version the license may run; None = any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_app_version: Option<String>,
    /// The license expired but its strategy keeps it working (`expires_at` is then None).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<bool>,
    /// The license expired and works until this time (`expires_at` is the same moment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_until: Option<DateTime<Utc>>,
    /// Floating: the seat is borrowed for offline use until this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub borrowed_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<i64>,
    /// More devices are active than the license's seats (overdraft).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overage: Option<bool>,
}

impl Payload {
    /// A keyless trial (the token's `trial: true`): never refreshed, removed only locally. A keyed license of kind "trial" is
    /// an ordinary license.
    pub fn is_trial(&self) -> bool {
        self.trial == Some(true)
    }
    /// Expired, but kept working by its expiration strategy (maintain or allow).
    pub fn is_expired(&self) -> bool {
        self.expired == Some(true)
    }
    /// Expired and working until `grace_until`.
    pub fn in_grace(&self) -> bool {
        self.grace_until.is_some()
    }
    pub fn is_borrowed(&self) -> bool {
        self.borrowed_until.is_some()
    }
    pub fn has_overage(&self) -> bool {
        self.overage == Some(true)
    }
    pub fn features(&self) -> &[String] {
        self.entitlements.as_deref().unwrap_or(&[])
    }
    pub fn has_feature(&self, code: &str) -> bool {
        self.features().iter().any(|f| f == code)
    }
    pub fn is_test(&self) -> bool {
        self.test == Some(true)
    }
    pub fn is_floating(&self) -> bool {
        self.floating == Some(true)
    }
}

pub fn parse_public_key(pem: &str) -> Result<VerifyingKey, String> {
    VerifyingKey::from_public_key_pem(pem.trim()).map_err(|e| e.to_string())
}

fn b64(text: &str) -> Option<Vec<u8>> {
    if !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return None;
    }
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// Verifies the ECDSA P-256/SHA-256 signature (IEEE P1363 r||s) over the ASCII encoded body; returns the payload or None.
pub fn verify_token(token: &str, key: &VerifyingKey) -> Option<Payload> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 2 {
        return None;
    }
    let sig_bytes = b64(parts[1])?;
    if sig_bytes.len() != 64 {
        return None;
    }
    let sig = Signature::from_slice(&sig_bytes).ok()?;
    key.verify(parts[0].as_bytes(), &sig).ok()?;
    serde_json::from_slice(&b64(parts[0])?).ok()
}

/// hex(SHA256(vendor + ":" + product + ":" + part + ":" + upper(trim(raw)))); blank gives "none".
/// `vendor` is the organization ID (ten_..., never changes).
pub fn hash_component(vendor: &str, product: &str, part: &str, raw: Option<&str>) -> String {
    match raw.map(str::trim) {
        None | Some("") => UNAVAILABLE.to_string(),
        Some(t) => hex::encode(Sha256::digest(format!("{vendor}:{product}:{part}:{}", t.to_uppercase()).as_bytes())),
    }
}

fn available(v: &str) -> bool {
    !v.is_empty() && v != UNAVAILABLE
}
fn same(a: &str, b: &str) -> bool {
    available(a) && a == b
}

impl Fingerprint {
    fn is_host(&self) -> bool {
        self.os.as_deref().map_or(false, |o| HOST_PLATFORMS.iter().any(|h| h.eq_ignore_ascii_case(o)))
    }

    fn os_differs(&self, presented: &Fingerprint) -> bool {
        match (self.os.as_deref(), presented.os.as_deref()) {
            (Some(a), Some(b)) => !a.is_empty() && !b.is_empty() && !a.eq_ignore_ascii_case(b),
            _ => false,
        }
    }

    /// Whether `presented` is the device this (registered) fingerprint was issued for (default matching).
    pub fn matches(&self, presented: &Fingerprint) -> bool {
        self.matches_with(presented, None)
    }

    /// `strategy` is the token's `matching`: None or "default" (board id + one other, or 2 of 3 without a board id),
    /// "strict" (every part this registered fingerprint has) or "loose" (any one part). Host installations match exactly.
    pub fn matches_with(&self, presented: &Fingerprint, strategy: Option<&str>) -> bool {
        let host = self.is_host() || presented.is_host();
        if let Some(s @ ("strict" | "loose")) = strategy {
            if !host {
                if self.os_differs(presented) {
                    return false;
                }
                let parts = [
                    (self.machine_id.as_str(), presented.machine_id.as_str()),
                    (self.disk_id.as_str(), presented.disk_id.as_str()),
                    (self.host_name.as_str(), presented.host_name.as_str()),
                    (self.board_id.as_str(), presented.board_id.as_str()),
                ];
                let registered: Vec<(&str, &str)> = parts.iter().copied().filter(|(a, _)| available(a)).collect();
                return if s == "strict" {
                    !registered.is_empty() && registered.iter().all(|(a, b)| same(a, b))
                } else {
                    registered.iter().any(|(a, b)| same(a, b))
                };
            }
        }
        if host {
            let (a, b) = (self.os.as_deref().unwrap_or(""), presented.os.as_deref().unwrap_or(""));
            return a.eq_ignore_ascii_case(b) && same(&self.machine_id, &presented.machine_id);
        }
        if self.os_differs(presented) {
            return false;
        }
        let n = [(&self.machine_id, &presented.machine_id), (&self.disk_id, &presented.disk_id), (&self.host_name, &presented.host_name)]
            .iter()
            .filter(|(a, b)| same(a, b))
            .count();
        if available(&self.board_id) {
            same(&self.board_id, &presented.board_id) && n >= 1
        } else {
            n >= 2
        }
    }
}

fn version_parts(v: &str) -> Vec<i32> {
    let t = v.trim().trim_start_matches(|c: char| c == 'v' || c == 'V');
    let core: String = t.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    core.split('.').filter(|p| !p.is_empty()).map(|p| p.parse::<i32>().unwrap_or(0)).collect()
}

/// A version the server accepts (test-vectors/versions.json): after trimming Unicode whitespace (U+00A0 no-break space, tabs
/// and newlines included), 1-50 UTF-16 code units starting with an ASCII digit ("1.10.2", "2.0-beta").
pub fn is_version(v: &str) -> bool {
    let t = v.trim(); // str::trim removes Unicode White_Space, the same set .NET's string.Trim() removes
    t.encode_utf16().count() <= 50 && t.chars().next().map_or(false, |c| c.is_ascii_digit())
}

/// "1.10.2" > "1.9"; missing parts are 0; anything after the numbers (-beta, +build) is ignored.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (x, y) = (version_parts(a), version_parts(b));
    for i in 0..x.len().max(y.len()) {
        let c = x.get(i).copied().unwrap_or(0).cmp(&y.get(i).copied().unwrap_or(0));
        if c != Ordering::Equal {
            return c;
        }
    }
    Ordering::Equal
}

/// The offline check (identical in every SDK).
pub fn evaluate(payload: Option<&Payload>, product: &str, machine: &Fingerprint, now: DateTime<Utc>, last_seen: Option<DateTime<Utc>>) -> Status {
    evaluate_app(payload, product, machine, now, last_seen, None)
}

/// `evaluate` that also compares `app_version` with the token's `maxAppVersion`. The token's `matching` picks the device rule;
/// `expired: true` (no `expiresAt`) and `graceUntil` stay Valid.
pub fn evaluate_app(
    payload: Option<&Payload>,
    product: &str,
    machine: &Fingerprint,
    now: DateTime<Utc>,
    last_seen: Option<DateTime<Utc>>,
    app_version: Option<&str>,
) -> Status {
    let Some(p) = payload else { return Status::InvalidSignature };
    if !p.product.eq_ignore_ascii_case(product) {
        return Status::WrongProduct;
    }
    if !p.fingerprint.matches_with(machine, p.matching.as_deref()) {
        return Status::WrongMachine;
    }
    if p.suspended {
        return Status::Suspended;
    }
    if let (Some(app), Some(max)) = (app_version, p.max_app_version.as_deref()) {
        if is_version(app) && is_version(max) && compare_versions(app, max) == Ordering::Greater {
            return Status::AppVersionNotAllowed;
        }
    }
    let Some(seen) = last_seen else { return Status::Unverified };
    if now + Duration::days(1) < p.issued_at || now + Duration::minutes(10) < seen {
        return Status::ClockTampered;
    }
    if matches!(p.expires_at, Some(e) if now >= e) {
        return Status::Expired;
    }
    if now >= p.offline_until {
        return Status::OfflineTooLong;
    }
    Status::Valid
}

pub(crate) fn history_mac(ms: &str, vendor: &str, product: &str, m: &Fingerprint) -> String {
    let key = Sha256::digest(format!("{vendor}:run-history:{product}:{}:{}", m.machine_id, m.board_id).as_bytes());
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("any key length");
    mac.update(ms.as_bytes());
    hex::encode_upper(mac.finalize().into_bytes())[..32].to_string()
}
