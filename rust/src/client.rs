use crate::{evaluate_app, history_mac, parse_public_key, verify_token, Fingerprint, Payload, Status, REVOKING_CODES};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::EncodePublicKey;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// The test-license warning is printed once per process.
static TEST_LICENSE_WARNED: AtomicBool = AtomicBool::new(false);

/// Client options. `server_url`, `vendor`, `product` and `public_key_pem` are required.
///
/// New options are added in minor versions, so build it with `..Default::default()` (or `..Options::default()`) after the
/// fields you set; a struct literal that lists every field stops compiling when one is added:
///
/// ```no_run
/// let opts = licenserail::Options {
///     server_url: "https://api.licenserail.com".into(),
///     vendor: "ten_...".into(),
///     product: "my-app".into(),
///     public_key_pem: std::fs::read_to_string("public-key.pem").unwrap(),
///     ..Default::default()
/// };
/// ```
#[derive(Clone)]
pub struct Options {
    pub server_url: String,
    /// Your organization ID from the dashboard (ten_...; part of every device identity).
    pub vendor: String,
    pub product: String,
    pub public_key_pem: String,
    pub app_version: String,
    pub storage_dir: Option<PathBuf>,
    pub refresh_on_startup: bool,
    pub timeout: Duration,
    pub machine_name: Option<String>,
    /// Overrides device fingerprinting (tests, custom ids).
    pub fingerprint: Option<Fingerprint>,
    /// The environment's signing key id from the dashboard (public); `start_trial` needs it.
    pub key_id: Option<String>,
    /// Overrides virtual machine detection (None: detected). Sent as `virtualMachine` with activations, checkouts and trials.
    pub virtual_machine: Option<bool>,
    /// false: no detection, and no `virtualMachine` is sent unless `virtual_machine` is set. Default true.
    pub detect_virtual_machine: bool,
    /// true: `check()` doesn't print the test-license warning (otherwise once per process, on stderr). Default false.
    pub suppress_test_license_warning: bool,
    /// false: no device name is sent with activations, checkouts and trials unless the app passes one (the `machine_name`
    /// argument of `activate` / `start_trial`, or `machine_name` here); the dashboard then shows a new device as "Unknown" (a
    /// device already registered keeps the name it had). Default true (the host name when none is passed).
    pub send_machine_name: bool,
    /// false: the disk id is not read (no command runs and no file is read for it) and is sent as the placeholder "none". Decide
    /// before you ship: turning the board id off on a device that is already activated (or turning either one off under the
    /// strict matching strategy) makes it stop matching (wrong_machine); deactivate first, then activate again. With the disk id
    /// off and no board id (`include_board_id` false too, or one the device can't read, e.g. Linux without root), the device is
    /// identified only by machine id and host name; if either is missing, activation fails with device_not_identified. No effect
    /// when `fingerprint` is set. Default true.
    pub include_disk_id: bool,
    /// false: the board (hardware) id isn't collected or sent (on macOS the system query that gives the serial number also
    /// returns it, and the SDK discards it) and is sent as the placeholder "none". Decide before you ship: turning the board id
    /// off on a device that is already activated (or turning either one off under the strict matching strategy) makes it stop
    /// matching (wrong_machine); deactivate first, then activate again. With the disk id off too, the device is identified only
    /// by machine id and host name (see `include_disk_id`). No effect when `fingerprint` is set. Default true.
    pub include_board_id: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            server_url: String::new(),
            vendor: String::new(),
            product: String::new(),
            public_key_pem: String::new(),
            app_version: String::new(),
            storage_dir: None,
            refresh_on_startup: false,
            timeout: Duration::from_secs(10),
            machine_name: None,
            fingerprint: None,
            key_id: None,
            virtual_machine: None,
            detect_virtual_machine: true,
            suppress_test_license_warning: false,
            send_machine_name: true,
            include_disk_id: true,
            include_board_id: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActivationResult {
    pub success: bool,
    pub error_code: Option<String>,
    pub message: String,
}

/// Result of `consume`: the license's uses so far and its limit.
#[derive(Debug, Clone)]
pub struct UseResult {
    pub success: bool,
    pub error_code: Option<String>,
    pub message: String,
    pub uses: Option<i64>,
    pub max_uses: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub status: Status,
    pub license: Option<Payload>,
}

impl CheckResult {
    pub fn is_valid(&self) -> bool {
        self.status == Status::Valid
    }
}

/// Fallback texts for error codes (the server's own message is used when it sends one): every server code, then the codes the
/// client returns itself. The same English text in every LicenseRail SDK (test-vectors/error-messages.json).
pub const ERROR_MESSAGES: &[(&str, &str)] = &[
    ("license_not_found", "The license key was not found."),
    ("wrong_product", "This license key is not for this product."),
    ("wrong_environment", "This license key doesn't work with this build of the app: one is for testing, the other for release. Contact your software vendor."),
    ("license_suspended", "The license has been suspended."),
    ("license_expired", "The license has expired."),
    ("license_in_use", "The license is already in use on another device."),
    ("activation_revoked", "The license was removed from this device."),
    ("wrong_machine", "The license belongs to another device."),
    ("invalid_token", "The license file is invalid. Activate it again."),
    ("bad_request", "The request was incomplete or invalid."),
    ("license_revoked", "The license has been revoked."),
    ("seat_limit_reached", "The license is already in use on its maximum number of devices."),
    ("lease_expired", "The floating license lease has expired."),
    ("tenant_suspended", "This software can't be licensed right now. Contact your software vendor."),
    ("insufficient_balance", "This software can't be activated right now. Contact your software vendor."),
    ("rate_limited", "Too many requests. Try again later."),
    ("device_not_identified", "This device can't be identified, so a license can't be activated on it."),
    ("host_user_limit_exceeded", "This installation has more users than the license allows. Contact your software vendor."),
    ("trial_unavailable", "This software has no trial. Contact your software vendor."),
    ("trial_host_unverified", "This installation couldn't be confirmed, so a trial can't start. Contact your software vendor."),
    ("ip_blocked", "Requests from this network are blocked."),
    ("deactivation_limit_reached", "This license can't be removed from more devices. Contact your software vendor."),
    ("device_banned", "This device is not allowed to use the license."),
    ("license_locked", "The license is locked after too many activation attempts. Contact your software vendor."),
    ("clock_offset", "This device's date or time is wrong. Correct it and try again."),
    ("app_version_not_allowed", "This license doesn't cover this version of the app."),
    ("location_not_allowed", "The license can't be used from this location or network."),
    ("portal_disabled", "The customer portal is turned off. Contact your software vendor."),
    ("borrow_not_allowed", "This license can't be borrowed for offline use."),
    ("seat_cooling_down", "A seat was released recently. Try again in a few minutes."),
    ("use_limit_reached", "All uses of this license are used up."),
    ("virtual_machine_not_allowed", "The license can't be used on a virtual machine."),
    ("trial_ended", "The trial has ended."),
    ("network", "Could not connect to the license server."),
    ("no_license", "There is no license on this device."),
];

/// The server's message, or the fallback text for `code`.
pub fn error_message(code: &str, server_message: Option<&str>) -> String {
    match server_message.filter(|m| !m.is_empty()) {
        Some(m) => m.to_string(),
        None => ERROR_MESSAGES.iter().find(|(c, _)| *c == code).map_or("Server error.", |(_, m)| *m).to_string(),
    }
}

/// Licensing for a vendor's app (desktop, Tauri). Needs only the public key; never ship an API key.
pub struct LicenseClient {
    opts: Options,
    key: VerifyingKey,
    dir: PathBuf,
    fp: Option<Fingerprint>,
    /// Collects the fingerprint when `Options::fingerprint` is None: (vendor, product, include_disk_id, include_board_id).
    collect: fn(&str, &str, bool, bool) -> Fingerprint,
    agent: ureq::Agent,
    /// Why the server removed the license (or refused it with `license_expired`), if it did.
    pub last_server_message: Option<String>,
    /// The token the server last refused with `license_expired`: kept, but `Expired` until a fresh token replaces it.
    expired_token: Option<String>,
    /// When that `license_expired` answer came (also kept in `license.expired`, so a restart remembers it).
    expired_at: Option<DateTime<Utc>>,
    /// Why the last refresh failed: `network` when the server couldn't be reached, else the server's code; None after a success.
    last_error_code: Option<String>,
}

/// After `license_expired`, `check()` asks the server again for the same token at most this often; an explicit `refresh()` or
/// `activate()` always asks.
pub const EXPIRED_RETRY: Duration = Duration::from_secs(3600);

fn fail(code: &str, message: &str) -> ActivationResult {
    ActivationResult { success: false, error_code: Some(code.to_string()), message: message.to_string() }
}

fn server_fail(v: &Value) -> ActivationResult {
    let code = v["code"].as_str().unwrap_or("error");
    fail(code, &error_message(code, v["message"].as_str()))
}

fn ok(message: &str) -> ActivationResult {
    ActivationResult { success: true, error_code: None, message: message.to_string() }
}

fn use_fail(code: &str, message: &str) -> UseResult {
    UseResult { success: false, error_code: Some(code.to_string()), message: message.to_string(), uses: None, max_uses: None }
}

impl LicenseClient {
    pub fn new(opts: Options) -> Result<Self, String> {
        if opts.server_url.is_empty() || opts.vendor.is_empty() || opts.product.is_empty() || opts.public_key_pem.is_empty() {
            return Err("server_url, product and public_key_pem are required".into());
        }
        let key = parse_public_key(&opts.public_key_pem)?;
        let dir = opts.storage_dir.clone().unwrap_or_else(|| {
            let base = std::env::var_os("LOCALAPPDATA")
                .or_else(|| std::env::var_os("XDG_DATA_HOME"))
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))
                .unwrap_or_else(std::env::temp_dir);
            base.join("licenserail").join(&opts.product)
        });
        let agent = ureq::AgentBuilder::new().timeout(opts.timeout).build();
        // The virtual machine probe is not started here (never at app start): see warm_up_virtual_machine_detection.
        Ok(LicenseClient { fp: opts.fingerprint.clone(), collect: crate::collect_fingerprint_with, opts, key, dir, agent, last_server_message: None, expired_token: None, expired_at: None,
            last_error_code: None })
    }

    fn fingerprint(&mut self) -> Fingerprint {
        if self.fp.is_none() {
            self.fp = Some((self.collect)(&self.opts.vendor, &self.opts.product, self.opts.include_disk_id, self.opts.include_board_id));
        }
        self.fp.clone().unwrap()
    }

    /// Starts virtual machine detection on a background thread now and returns at once. `LicenseClient::new` never starts
    /// it; without this call it starts at the first activation (or floating checkout) or trial, which then wait for it (at
    /// most until its 5-second timeout). Call it when the app is about to ask for a key or start a trial. Once per process;
    /// does nothing when detection is off or `Options::virtual_machine` fixes the answer.
    pub fn warm_up_virtual_machine_detection(&self) {
        if self.opts.virtual_machine.is_none() && self.opts.detect_virtual_machine {
            crate::virtualization::start_probe();
        }
    }

    /// Whether this device is a virtual machine or container, as sent with activations and trials (None: not sent). Starts
    /// the once-per-process probe if needed and waits for it at most until its 5-second timeout.
    pub fn virtual_machine(&mut self) -> Option<bool> {
        if self.opts.virtual_machine.is_some() {
            return self.opts.virtual_machine;
        }
        if !self.opts.detect_virtual_machine {
            return None;
        }
        crate::virtualization::detect_cached()
    }

    pub fn license(&self) -> Option<Payload> {
        self.read("license.lic").and_then(|t| verify_token(&t, &self.key))
    }

    pub fn evaluate_local(&mut self) -> CheckResult {
        let Some(token) = self.read("license.lic") else { return CheckResult { status: Status::Missing, license: None } };
        let payload = verify_token(&token, &self.key);
        let fp = self.fingerprint();
        let last = self.read("license.seen").and_then(|v| self.decode_history(&v, &fp));
        let now = Utc::now();
        if self.expired_token.is_none() {
            if let Some(at) = self.stored_expired_refusal(&token) {
                // refused as expired before this process started
                self.expired_token = Some(token.clone());
                self.expired_at = Some(at);
            }
        }
        let app = Some(self.opts.app_version.as_str()).filter(|v| !v.is_empty());
        let mut status = evaluate_app(payload.as_ref(), &self.opts.product, &fp, now, last, app);
        if status == Status::Valid && self.expired_token.as_deref() == Some(token.as_str()) {
            status = Status::Expired; // the server said license_expired: valid again only after a renewal
        }
        if matches!(status, Status::Valid | Status::Expired | Status::OfflineTooLong) && last.map_or(true, |l| now > l) {
            let h = self.encode_history(now, &fp);
            self.write("license.seen", &h);
        }
        CheckResult { status, license: payload }
    }

    /// Call on startup: evaluates offline, refreshes online when due or when only the server can clear the state.
    pub fn check(&mut self) -> CheckResult {
        let mut r = self.evaluate_local();
        if r.license.as_ref().map_or(false, |l| l.trial == Some(true)) {
            return r; // a keyless trial is never refreshed: it is valid until it expires
        }
        if r.status == Status::Expired && self.expired_recently() {
            return r; // the server said license_expired for this token less than EXPIRED_RETRY ago
        }
        let due = r.is_valid() && (self.opts.refresh_on_startup || Utc::now() >= r.license.as_ref().unwrap().refresh_after);
        if due
            || matches!(
                r.status,
                Status::Expired | Status::Suspended | Status::OfflineTooLong | Status::ClockTampered | Status::Unverified | Status::AppVersionNotAllowed
            )
        {
            let anomalies = match r.status {
                Status::ClockTampered => Some(vec!["clock_rollback"]),
                Status::Unverified => Some(vec!["history_missing"]),
                _ => None,
            };
            let _ = self.refresh(anomalies);
            r = self.evaluate_local();
        }
        if r.license.as_ref().map_or(false, |l| l.is_test()) && !self.opts.suppress_test_license_warning
            && !TEST_LICENSE_WARNED.swap(true, Ordering::Relaxed)
        {
            eprintln!("[licenserail] Test license: not for production use.");
        }
        r
    }

    /// Why the last refresh (also the one inside `check()`) failed: `network` when the license server couldn't be reached,
    /// otherwise the server's code (e.g. `clock_offset`); None after a successful refresh.
    pub fn last_error_code(&self) -> Option<&str> {
        self.last_error_code.as_deref()
    }

    pub fn activate(&mut self, license_key: &str, machine_name: Option<&str>) -> ActivationResult {
        let key = license_key.trim();
        if key.is_empty() {
            return fail("bad_request", "Enter the license key.");
        }
        let fp = self.fingerprint();
        if !fp.matches(&fp) {
            // It would only use up a seat.
            return fail("device_not_identified", &error_message("device_not_identified", None));
        }
        let mut body = json!({ "licenseKey": key, "product": self.opts.product, "fingerprint": fp, "appVersion": self.opts.app_version });
        self.add_machine_name(&mut body, machine_name);
        self.add_device_facts(&mut body);
        body["publicKey"] = json!(public_key_text(&self.key));
        let mut res = self.post("/api/client/v2/activate", &body);
        let floating = matches!(&res, Ok((false, v)) if v["code"] == "bad_request"
            && v["message"].as_str().unwrap_or("").to_lowercase().contains("floating"));
        if floating {
            res = self.post("/api/client/v2/floating/checkout", &body);
        }
        match res {
            Err(_) => fail("network", &error_message("network", None)),
            Ok((success, v)) => self.accept(success, &v, "The license has been activated."),
        }
    }

    /// Starts (or gets back) this device's keyless trial (`key_id` option required). The trial token is stored and checked like
    /// a license (kind "trial") and is never refreshed.
    pub fn start_trial(&mut self, machine_name: Option<&str>) -> ActivationResult {
        let Some(key_id) = self.opts.key_id.clone().filter(|k| !k.is_empty()) else {
            return fail("bad_request", "key_id is required to start a trial.");
        };
        let fp = self.fingerprint();
        if !fp.matches(&fp) {
            return fail("device_not_identified", &error_message("device_not_identified", None));
        }
        let mut body = json!({ "keyId": key_id, "product": self.opts.product, "fingerprint": fp, "appVersion": self.opts.app_version });
        self.add_machine_name(&mut body, machine_name);
        self.add_device_facts(&mut body);
        match self.post("/api/client/v2/trial", &body) {
            Err(_) => fail("network", &error_message("network", None)),
            Ok((success, v)) => self.accept(success, &v, "The trial has started."),
        }
    }

    /// Floating: keeps this device's seat for offline use for `hours` (up to the license's limit); stores the new token.
    /// Checked locally first: no license gives `no_license`, a keyless trial or 0 hours `bad_request`, a license that isn't
    /// floating `borrow_not_allowed` (the server enforces the license's maximum). Only revoking codes remove the local license.
    pub fn borrow(&mut self, hours: u32) -> ActivationResult {
        let Some(token) = self.read("license.lic") else { return fail("no_license", &error_message("no_license", None)) };
        let payload = verify_token(&token, &self.key);
        if payload.as_ref().map_or(false, |p| p.is_trial()) {
            // A keyless trial isn't an activation: its token is never sent to the server.
            return fail("bad_request", "A trial can't be borrowed.");
        }
        if hours < 1 {
            return fail("bad_request", "Borrow for at least one hour.");
        }
        if !payload.map_or(false, |p| p.is_floating()) {
            return fail("borrow_not_allowed", &error_message("borrow_not_allowed", None));
        }
        let body = json!({ "token": token, "fingerprint": self.fingerprint(), "hours": hours, "appVersion": self.opts.app_version,
            "clientTime": client_time() });
        match self.post("/api/client/v2/floating/borrow", &body) {
            Err(_) => fail("network", &error_message("network", None)),
            Ok((false, v)) => {
                self.forget_if_revoked(&v, &token);
                server_fail(&v)
            }
            Ok((true, v)) => {
                if self.save_if_valid(v["token"].as_str().unwrap_or("")) {
                    ok("The license is borrowed for offline use.")
                } else {
                    fail("invalid_token", "The server returned an invalid license.")
                }
            }
        }
    }

    /// Gives a floating seat back early (releases it, like `deactivate`). With no license it succeeds; a token that doesn't
    /// verify, a node-locked license or a keyless trial gives `borrow_not_allowed` without a request (so it never uses up a
    /// move).
    pub fn return_borrow(&mut self) -> ActivationResult {
        let Some(token) = self.read("license.lic") else { return ok("There is no license on this device.") };
        match verify_token(&token, &self.key) {
            Some(p) if p.is_floating() && !p.is_trial() => self.deactivate(),
            _ => fail("borrow_not_allowed", "Only a floating license's seat can be returned."),
        }
    }

    /// Use counting: records `count` uses of the license; error code `use_limit_reached` when they're used up, `bad_request`
    /// (without a request) for a count of 0 or a keyless trial. Only revoking codes remove the local license.
    pub fn consume(&mut self, count: u32) -> UseResult {
        let Some(token) = self.read("license.lic") else { return use_fail("no_license", &error_message("no_license", None)) };
        if verify_token(&token, &self.key).map_or(false, |p| p.is_trial()) {
            // A keyless trial isn't an activation: its token is never sent to the server (/use would answer invalid_token).
            return use_fail("bad_request", "A trial has no uses to record.");
        }
        if count < 1 {
            return use_fail("bad_request", "count must be at least 1.");
        }
        let body = json!({ "token": token, "fingerprint": self.fingerprint(), "count": count });
        match self.post("/api/client/v2/use", &body) {
            Err(_) => use_fail("network", &error_message("network", None)),
            Ok((false, v)) => {
                self.forget_if_revoked(&v, &token);
                let code = v["code"].as_str().unwrap_or("error");
                use_fail(code, &error_message(code, v["message"].as_str()))
            }
            Ok((true, v)) => UseResult {
                success: true,
                error_code: None,
                message: "The use has been recorded.".into(),
                uses: v["uses"].as_i64(),
                max_uses: v["maxUses"].as_i64(),
            },
        }
    }

    pub fn deactivate(&mut self) -> ActivationResult {
        let Some(token) = self.read("license.lic") else {
            return ok("There is no license on this device.");
        };
        let payload = verify_token(&token, &self.key);
        if payload.as_ref().map_or(false, |p| p.trial == Some(true)) {
            // A keyless trial has no seat to free.
            self.remove("license.lic");
            self.remove("license.expired");
            return ok("The license has been removed from this device.");
        }
        let floating = payload.map_or(false, |p| p.is_floating());
        let path = if floating { "/api/client/v2/floating/release" } else { "/api/client/v2/deactivate" };
        let body = json!({ "token": token, "fingerprint": self.fingerprint() });
        match self.post(path, &body) {
            Err(_) => fail("network", "Removing the license needs an internet connection."),
            Ok((success, v)) => {
                let code = v["code"].as_str().unwrap_or("").to_string();
                if !success && !REVOKING_CODES.contains(&code.as_str()) {
                    return fail(&code, &error_message(&code, v["message"].as_str()));
                }
                self.remove("license.lic");
                self.remove("license.expired");
                if !success && code == "wrong_machine" {
                    return fail(&code, v["message"].as_str().unwrap_or(""));
                }
                ok("The license has been removed from this device.")
            }
        }
    }

    /// Fresh token now (floating: a heartbeat; call every lease/2 while the app runs).
    pub fn refresh(&mut self, anomalies: Option<Vec<&str>>) -> Result<(), String> {
        let Some(token) = self.read("license.lic") else { return Ok(()) };
        let payload = verify_token(&token, &self.key);
        if payload.as_ref().map_or(false, |p| p.trial == Some(true)) {
            // A keyless trial is never refreshed: the server would refuse its token with invalid_token, a revoking code.
            return Ok(());
        }
        let floating = payload.map_or(false, |p| p.is_floating());
        let path = if floating { "/api/client/v2/floating/heartbeat" } else { "/api/client/v2/refresh" };
        let body = json!({ "token": token, "fingerprint": self.fingerprint(), "appVersion": self.opts.app_version, "anomalies": anomalies,
            "clientTime": client_time() });
        let (success, v) = match self.post(path, &body) {
            Ok(answer) => answer,
            Err(e) => {
                self.last_error_code = Some("network".to_string());
                return Err(e);
            }
        };
        if success {
            let fresh = v["token"].as_str().unwrap_or("");
            self.save_if_valid(fresh);
            // A suspension comes as a signed token, not an error: name it, so the app can say why (both were empty), and clear
            // an older message once the license is fine again (it stayed after a successful refresh).
            let suspended = verify_token(fresh, &self.key).map_or(false, |p| p.suspended);
            self.last_error_code = suspended.then(|| "license_suspended".to_string());
            self.last_server_message = suspended.then(|| error_message("license_suspended", None));
        } else {
            self.last_error_code = Some(v["code"].as_str().filter(|c| !c.is_empty()).unwrap_or("network").to_string());
            self.forget_if_revoked(&v, &token);
        }
        Ok(())
    }

    /// Adds `machineName` to an activation, checkout or trial body: the name passed per call, else `machine_name`, else the host
    /// name; with `send_machine_name` off and no name from the app the field is left out.
    fn add_machine_name(&self, body: &mut Value, machine_name: Option<&str>) {
        let name = machine_name.map(str::to_string).or_else(|| self.opts.machine_name.clone());
        if let Some(name) = name.or_else(|| self.opts.send_machine_name.then(host_name)) {
            body["machineName"] = json!(name);
        }
    }

    /// Adds `virtualMachine` (when known) and `clientTime` to an activation, checkout or trial body.
    fn add_device_facts(&mut self, body: &mut Value) {
        if let Some(vm) = self.virtual_machine() {
            body["virtualMachine"] = json!(vm);
        }
        body["clientTime"] = json!(client_time());
    }

    fn accept(&mut self, success: bool, v: &Value, message: &str) -> ActivationResult {
        if !success {
            return server_fail(v);
        }
        if !self.save_if_valid(v["token"].as_str().unwrap_or("")) {
            return fail("invalid_token", "The server returned an invalid license.");
        }
        let r = self.evaluate_local();
        if r.is_valid() {
            ok(message)
        } else {
            fail(r.status.as_str(), r.status.as_str())
        }
    }

    /// The one rule refresh, heartbeat, consume and borrow share: a revoking code or `lease_expired` removes the local license.
    /// `license_expired` keeps it (the device stays activated on the server) but marks this token `Expired`, so the app is told
    /// and `check()` refreshes again (for the same token at most every `EXPIRED_RETRY`); a renewal is picked up by that refresh
    /// without entering the key.
    fn forget_if_revoked(&mut self, v: &Value, token: &str) {
        let code = v["code"].as_str().unwrap_or("");
        if REVOKING_CODES.contains(&code) || code == "lease_expired" {
            self.remove("license.lic");
            self.remove("license.expired");
            self.last_server_message = v["message"].as_str().map(str::to_string);
        } else if code == "license_expired" {
            let at = Utc::now();
            self.expired_token = Some(token.to_string());
            self.expired_at = Some(at);
            self.last_server_message = Some(error_message(code, v["message"].as_str()));
            // Kept next to the license, so a restart doesn't turn the refused token Valid again until refreshAfter (2026-12-04).
            self.write("license.expired", &json!({ "token": token_hash(token), "at": at.timestamp() }).to_string());
        }
    }

    /// When the stored token was refused with `license_expired`, from `license.expired`; None for another token or an unreadable record.
    fn stored_expired_refusal(&self, token: &str) -> Option<DateTime<Utc>> {
        let v: Value = serde_json::from_str(&self.read("license.expired")?).ok()?;
        if v["token"].as_str()? != token_hash(token) {
            return None;
        }
        Utc.timestamp_opt(v["at"].as_i64()?, 0).single()
    }

    /// The stored token is the one the server refused with `license_expired` less than `EXPIRED_RETRY` ago.
    fn expired_recently(&self) -> bool {
        match (&self.expired_token, self.expired_at, self.read("license.lic")) {
            (Some(t), Some(at), Some(token)) => *t == token && (Utc::now() - at).num_seconds() < EXPIRED_RETRY.as_secs() as i64,
            _ => false,
        }
    }

    /// Tests only: moves the time of the last `license_expired` answer back by `by`.
    #[doc(hidden)]
    pub fn backdate_expired_refusal(&mut self, by: chrono::Duration) {
        if let Some(at) = self.expired_at.as_mut() {
            *at = *at - by;
        }
    }

    fn post(&self, path: &str, body: &Value) -> Result<(bool, Value), String> {
        let url = format!("{}{}", self.opts.server_url.trim_end_matches('/'), path);
        match self.agent.post(&url).send_json(body.clone()) {
            Ok(r) => {
                let text = r.into_string().map_err(|e| e.to_string())?;
                Ok((true, if text.is_empty() { Value::Null } else { serde_json::from_str(&text).map_err(|e| e.to_string())? }))
            }
            Err(ureq::Error::Status(_, r)) => Ok((false, r.into_json::<Value>().unwrap_or(Value::Null))),
            Err(e) => Err(e.to_string()),
        }
    }

    fn save_if_valid(&mut self, token: &str) -> bool {
        match verify_token(token, &self.key) {
            Some(p) if p.product.eq_ignore_ascii_case(&self.opts.product) => {
                self.write("license.lic", token);
                let fp = self.fingerprint();
                let h = self.encode_history(Utc::now(), &fp);
                self.write("license.seen", &h);
                true
            }
            _ => false,
        }
    }

    fn encode_history(&self, at: DateTime<Utc>, fp: &Fingerprint) -> String {
        let ms = at.timestamp_millis().to_string();
        format!("{ms}.{}", history_mac(&ms, &self.opts.vendor, &self.opts.product, fp))
    }

    fn decode_history(&self, v: &str, fp: &Fingerprint) -> Option<DateTime<Utc>> {
        let (ms, mac) = v.trim().split_once('.')?;
        let n: i64 = ms.parse().ok()?;
        if mac != history_mac(ms, &self.opts.vendor, &self.opts.product, fp) {
            return None;
        }
        Utc.timestamp_millis_opt(n).single()
    }

    fn read(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.join(name)).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    }

    /// Only this user can read the files (the license key is in them): the folder 0700, each file written 0600 to a new name and
    /// moved into place, so an existing file's wider mode, or a link planted under its name, is replaced rather than followed.
    fn write(&self, name: &str, value: &str) {
        use std::io::Write;
        let mut dir = std::fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        let _ = dir.create(&self.dir);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let temp = self.dir.join(format!("{name}.{}.{nanos:x}.tmp", std::process::id()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options.open(&temp).and_then(|mut f| f.write_all(value.as_bytes()));
        if written.and_then(|_| std::fs::rename(&temp, self.dir.join(name))).is_err() {
            let _ = std::fs::remove_file(&temp);
        }
    }

    fn remove(&self, name: &str) {
        let _ = std::fs::remove_file(self.dir.join(name));
    }
}

/// The public key in base64 (DER): with it the server refuses a key of the other environment before it takes a seat.
fn public_key_text(key: &VerifyingKey) -> Option<String> {
    key.to_public_key_der().ok().map(|der| STANDARD.encode(der.as_bytes()))
}

/// Lowercase hex SHA-256 of a token: `license.expired` names the refused token without storing it twice.
fn token_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Current UTC time, ISO 8601 with milliseconds ("2026-12-01T12:00:00.000Z"), sent as `clientTime`.
fn client_time() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn host_name() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| {
        std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "Unknown".into())
    })
}

#[cfg(test)]
mod tests {
    use super::{LicenseClient, Options};
    use crate::fingerprint::{collect_from, tests::Fake};
    use crate::{Fingerprint, UNAVAILABLE};
    use std::cell::RefCell;

    thread_local! {
        /// The (include_disk_id, include_board_id) pairs the fake collector was called with, and what the fake sources saw.
        static CALLS: RefCell<Vec<(bool, bool, Option<String>)>> = RefCell::new(Vec::new());
    }

    /// Collects from fake Linux sources and records the options it got and any disk or board source it read.
    fn fake_collect(vendor: &str, product: &str, disk: bool, board: bool) -> Fingerprint {
        let fake = Fake::new("linux");
        let fp = collect_from(&fake, vendor, product, disk, board);
        CALLS.with(|c| c.borrow_mut().push((disk, board, fake.disk_or_board_touched())));
        fp
    }

    #[test]
    fn client_passes_disk_and_board_options_to_collection() {
        let pem = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVInx6mJYsTolYTr6UtiPd6XuJ02w\nu19uq9BZMMxOsT6SWjvwcvOEVDFBQoxd4r3OWgW92LmEIV2td/gauOpJMw==\n-----END PUBLIC KEY-----\n";
        for (disk, board) in [(true, true), (false, true), (true, false), (false, false)] {
            CALLS.with(|c| c.borrow_mut().clear());
            let opts = Options { server_url: "http://127.0.0.1:9".into(), vendor: "ten_x".into(), product: "app".into(), public_key_pem: pem.into(),
                include_disk_id: disk, include_board_id: board, storage_dir: Some(std::env::temp_dir().join("lr-rust-wiring")), ..Options::default() };
            let mut client = match LicenseClient::new(opts) {
                Ok(c) => c,
                Err(e) => panic!("client: {e}"),
            };
            client.collect = fake_collect;
            let fp = client.fingerprint();
            let calls = CALLS.with(|c| c.borrow().clone());
            assert_eq!(calls.len(), 1, "collected once");
            assert_eq!((calls[0].0, calls[0].1), (disk, board), "the options reach the collector");
            if !disk && !board {
                assert_eq!(calls[0].2, None, "an excluded id was read");
            }
            assert_eq!(fp.disk_id == UNAVAILABLE, !disk, "disk {disk}");
            assert_eq!(fp.board_id == UNAVAILABLE, !board, "board {board}");
        }
    }
}
