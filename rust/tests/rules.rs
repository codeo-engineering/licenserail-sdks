use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use licenserail::virtualization::{
    cgroup_is_container, cpuinfo_has_hypervisor, is_vm_vendor, is_wsl, linux_is_virtual, parse_windows_system, sysctl_is_vm,
};
use licenserail::{compare_versions, evaluate, evaluate_app, is_version, Fingerprint, LicenseClient, Options, Payload, Status, ERROR_MESSAGES, error_message};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

// A fixed P-256 test key pair (test only).
const PRIVATE_KEY: &str = "1d3f5a7b9c2e4f6a8b0c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708";
const PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVInx6mJYsTolYTr6UtiPd6XuJ02w
u19uq9BZMMxOsT6SWjvwcvOEVDFBQoxd4r3OWgW92LmEIV2td/gauOpJMw==
-----END PUBLIC KEY-----
";

fn fp() -> Fingerprint {
    Fingerprint { machine_id: "m".into(), disk_id: "d".into(), host_name: "h".into(), board_id: "b".into(), os: Some("windows".into()) }
}

fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// A payload as JSON; `extra` overrides or adds fields.
fn payload_json(now: DateTime<Utc>, extra: Value) -> Value {
    let mut p = json!({
        "licenseId": "l", "activationId": "a", "licenseKey": "K", "product": "app", "customer": "C", "kind": "full",
        "issuedAt": ts(now - Duration::days(1)), "refreshAfter": ts(now + Duration::days(9)), "offlineUntil": ts(now + Duration::days(19)),
        "fingerprint": fp(), "suspended": false
    });
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    p
}

fn payload(now: DateTime<Utc>, extra: Value) -> Payload {
    serde_json::from_value(payload_json(now, extra)).unwrap()
}

fn sign(p: &Value) -> String {
    let key = SigningKey::from_slice(&hex::decode(PRIVATE_KEY).unwrap()).unwrap();
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(p).unwrap());
    let sig: Signature = key.sign(body.as_bytes());
    format!("{body}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

#[test]
fn detection_parsing() {
    for (maker, model) in [
        ("VMware, Inc.", "VMware Virtual Platform"),
        ("innotek GmbH", "VirtualBox"),
        ("QEMU", "Standard PC (Q35 + ICH9, 2009)"),
        ("Red Hat", "KVM"),
        ("Xen", "HVM domU"),
        ("Parallels Software International Inc.", "Parallels Virtual Platform"),
        ("Microsoft Corporation", "Virtual Machine"),
        ("QEMU", "KVM Virtual Machine"),
        ("BHYVE", "BHYVE"),
        ("Bochs", "Bochs"),
        ("vmware, inc.", "vmware7,1"),
    ] {
        assert!(is_vm_vendor(maker, model), "{maker} {model}");
    }
    for (maker, model) in [
        ("Dell Inc.", "XPS 15 9530"),
        ("Microsoft Corporation", "Surface Laptop 5"),
        ("LENOVO", "20XW"),
        ("", ""),
        // Hyper-V / VBS hosts report their real hardware; cloud vendors also sell bare metal
        ("Microsoft Corporation", "Surface Pro 9"),
        ("ASUSTeK COMPUTER INC.", "ROG Strix"),
        ("Amazon EC2", "m5.metal"),
        ("Google", "Google Compute Engine"),
        ("DigitalOcean", "Droplet"),
        ("Hetzner", "AX41"),
        ("Contoso", "Virtual Machine"),
        ("Xenon Systems", "Kvmark 3"),
        ("Fooqemu", "parallelsx"),
    ] {
        assert!(!is_vm_vendor(maker, model), "{maker} {model}");
    }
    assert_eq!(parse_windows_system("\r\nMicrosoft Corporation|Virtual Machine\r\n"), ("Microsoft Corporation".to_string(), "Virtual Machine".to_string()));
    assert!(cpuinfo_has_hypervisor("processor\t: 0\nflags\t\t: fpu vme hypervisor lahf_lm\n"));
    assert!(!cpuinfo_has_hypervisor("flags\t: fpu vme\nmodel name\t: hypervisor-free\n"));
    assert!(cgroup_is_container("12:pids:/docker/3f2a\n"));
    assert!(cgroup_is_container("0::/kubepods/pod1"));
    assert!(!cgroup_is_container("0::/init.scope\n"));
    assert!(cgroup_is_container("0::/system.slice/containerd.service"));
    assert!(cgroup_is_container("0::/lxc.payload.c1"));
    assert!(sysctl_is_vm("1\n"));
    assert!(!sysctl_is_vm("0\n"));
    assert!(!sysctl_is_vm(""));
}

#[test]
fn detection_linux_and_wsl() {
    assert!(is_wsl("5.15.153.1-microsoft-standard-WSL2\n"));
    assert!(is_wsl("4.4.0-19041-Microsoft"));
    assert!(!is_wsl("6.8.0-45-generic"));
    assert!(!is_wsl(""));
    let wsl_cpu = "flags\t\t: fpu vme hypervisor\n";
    let generic = "6.8.0-45-generic";
    // WSL2 sets the hypervisor flag, but it is not reported as virtual; a container on a WSL2 host (Docker Desktop) is
    let wsl = "5.15.153.1-microsoft-standard-WSL2";
    assert!(!linux_is_virtual(wsl, false, "0::/", "Microsoft Corporation", "Virtual Machine", wsl_cpu));
    assert!(linux_is_virtual(wsl, true, "0::/", "", "", wsl_cpu));
    assert!(linux_is_virtual(wsl, false, "0::/docker/1", "", "", wsl_cpu));
    assert!(linux_is_virtual(generic, false, "0::/init.scope", "QEMU", "Standard PC", ""));
    assert!(linux_is_virtual(generic, false, "0::/", "", "", wsl_cpu));
    assert!(linux_is_virtual(generic, true, "0::/", "", "", ""));
    assert!(linux_is_virtual(generic, false, "0::/kubepods/besteffort/pod1", "", "", ""));
    assert!(!linux_is_virtual(generic, false, "0::/init.scope", "Dell Inc.", "PowerEdge R650", "flags\t: fpu vme\n"));
    assert!(!linux_is_virtual("", false, "", "Amazon EC2", "m5.metal", ""));
}

#[test]
fn versions() {
    assert_eq!(compare_versions("1.10.2", "1.9"), Ordering::Greater);
    assert_eq!(compare_versions("2.0", "2.0.0"), Ordering::Equal);
    assert_eq!(compare_versions("2.0-beta", "2.0"), Ordering::Equal);
    assert_eq!(compare_versions("1.2", "1.2.1"), Ordering::Less);
    assert!(is_version("1.0"));
    assert!(!is_version("beta"));
    assert!(!is_version(""));
}

#[test]
fn evaluate_rules() {
    let now = Utc::now();
    let p = payload(now, json!({ "maxAppVersion": "2.3" }));
    assert_eq!(evaluate_app(Some(&p), "app", &fp(), now, Some(now), Some("2.3.0")), Status::Valid);
    assert_eq!(evaluate_app(Some(&p), "app", &fp(), now, Some(now), Some("2.2.9")), Status::Valid);
    assert_eq!(evaluate_app(Some(&p), "app", &fp(), now, Some(now), Some("2.4")), Status::AppVersionNotAllowed);
    assert_eq!(evaluate_app(Some(&p), "app", &fp(), now, Some(now), None), Status::Valid);

    let mut moved = fp();
    moved.host_name = "other".into();
    assert_eq!(evaluate(Some(&payload(now, json!({}))), "app", &moved, now, Some(now)), Status::Valid);
    assert_eq!(evaluate(Some(&payload(now, json!({ "matching": "strict" }))), "app", &moved, now, Some(now)), Status::WrongMachine);

    let expired = payload(now, json!({ "expired": true }));
    assert_eq!(evaluate(Some(&expired), "app", &fp(), now, Some(now)), Status::Valid);
    assert!(expired.is_expired() && expired.expires_at.is_none());

    let end = ts(now + Duration::days(4));
    let grace = payload(now, json!({ "expiresAt": end, "graceUntil": end }));
    assert_eq!(evaluate(Some(&grace), "app", &fp(), now, Some(now)), Status::Valid);
    assert!(grace.in_grace());
    assert_eq!(evaluate(Some(&grace), "app", &fp(), now + Duration::days(5), Some(now)), Status::Expired);

    let p = payload(now, json!({ "borrowedUntil": end, "maxUses": 10, "uses": 4, "overage": true, "kind": "trial", "trial": true }));
    assert!(p.is_borrowed() && p.has_overage() && p.is_trial());
    assert!(!payload(now, json!({ "kind": "trial" })).is_trial(), "a keyed license of kind trial is an ordinary license");
    assert_eq!((p.max_uses, p.uses), (Some(10), Some(4)));
}

// ------------------------------------------------------------------ requests against a local server

type Responses = Arc<Mutex<HashMap<String, (u16, String)>>>;
type Requests = Arc<Mutex<Vec<(String, Value)>>>;

struct MockServer {
    url: String,
    responses: Responses,
    requests: Requests,
}

impl MockServer {
    fn start() -> MockServer {
        MockServer::start_on("127.0.0.1:0")
    }

    fn start_on(addr: &str) -> MockServer {
        let listener = TcpListener::bind(addr).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let responses: Responses = Arc::default();
        let requests: Requests = Arc::default();
        let (res, req) = (responses.clone(), requests.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let (mut length, mut chunked) = (0usize, false);
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    let h = h.trim().to_lowercase();
                    if h.is_empty() {
                        break;
                    }
                    if let Some(v) = h.strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                    if h.starts_with("transfer-encoding:") && h.contains("chunked") {
                        chunked = true;
                    }
                }
                let mut body = Vec::new();
                if chunked {
                    loop {
                        let mut size = String::new();
                        reader.read_line(&mut size).unwrap();
                        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
                        let mut chunk = vec![0u8; n + 2];
                        reader.read_exact(&mut chunk).unwrap();
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }
                } else {
                    body.resize(length, 0);
                    reader.read_exact(&mut body).unwrap();
                }
                req.lock().unwrap().push((path.clone(), serde_json::from_slice(&body).unwrap_or(Value::Null)));
                let (status, text) = res.lock().unwrap().get(&path).cloned().unwrap_or((500, r#"{"code":"error","message":"no response"}"#.into()));
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
        });
        MockServer { url, responses, requests }
    }

    fn respond(&self, path: &str, status: u16, body: Value) {
        self.responses.lock().unwrap().insert(path.to_string(), (status, body.to_string()));
    }

    fn last(&self, path: &str) -> Value {
        self.requests.lock().unwrap().iter().rev().find(|(p, _)| p == path).map(|(_, b)| b.clone()).expect("no request")
    }

    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("licenserail-rust-test-{name}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn client(server: &MockServer, name: &str, edit: impl FnOnce(&mut Options)) -> LicenseClient {
    let mut o = Options {
        server_url: server.url.clone(),
        vendor: "ten_x".into(),
        product: "app".into(),
        public_key_pem: PUBLIC_KEY.into(),
        app_version: "1.2.0".into(),
        storage_dir: Some(temp_dir(name)),
        machine_name: Some("PC".into()),
        fingerprint: Some(fp()),
        key_id: Some("kid_1".into()),
        virtual_machine: Some(true),
        ..Options::default()
    };
    edit(&mut o);
    LicenseClient::new(o).unwrap()
}

fn assert_client_time(v: &Value) {
    let t = DateTime::parse_from_rfc3339(v.as_str().expect("clientTime")).unwrap().with_timezone(&Utc);
    assert!(v.as_str().unwrap().ends_with('Z'));
    assert!((Utc::now() - t).num_seconds().abs() < 60);
}

fn message(code: &str) -> &'static str {
    ERROR_MESSAGES.iter().find(|(c, _)| *c == code).unwrap().1
}

/// Every server code and client code has exactly the shared English text (test-vectors/error-messages.json), and nothing else.
#[test]
fn error_messages_match_the_shared_table() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors/error-messages.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let server = v["serverCodes"].as_object().unwrap();
    assert_eq!(server.len(), 33);
    let mut expected: HashMap<String, String> = HashMap::new();
    for (c, m) in server.iter().chain(v["clientCodes"].as_object().unwrap().iter()) {
        expected.insert(c.clone(), m.as_str().unwrap().to_string());
    }
    let actual: HashMap<String, String> = ERROR_MESSAGES.iter().map(|(c, m)| (c.to_string(), m.to_string())).collect();
    assert_eq!(actual.len(), ERROR_MESSAGES.len(), "duplicate code");
    assert_eq!(actual, expected);
    for (c, m) in &expected {
        assert_eq!(&error_message(c, None), m, "{c}");
        assert_eq!(&error_message(c, Some("")), m, "{c}");
    }
    assert_eq!(error_message("license_expired", Some("From the server.")), "From the server.");
    assert_eq!(error_message("something_new", None), v["unknownMessage"].as_str().unwrap());
}

#[test]
fn activate_and_checkout_bodies() {
    let now = Utc::now();
    let server = MockServer::start();
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    let mut c = client(&server, "activate", |_| {});
    let r = c.activate("K-1", None);
    assert!(r.success, "{}", r.message);
    let b = server.last("/api/client/v2/activate");
    assert_eq!(b["virtualMachine"], json!(true));
    let key: String = PUBLIC_KEY.lines().map(str::trim).filter(|l| !l.contains("-----")).collect();
    assert_eq!(b["publicKey"], json!(key));
    assert_eq!((b["licenseKey"].as_str(), b["appVersion"].as_str(), b["machineName"].as_str()), (Some("K-1"), Some("1.2.0"), Some("PC")));
    assert_client_time(&b["clientTime"]);

    let server = MockServer::start();
    server.respond("/api/client/v2/activate", 400, json!({ "code": "bad_request", "message": "This is a floating license." }));
    server.respond("/api/client/v2/floating/checkout", 409, json!({ "code": "seat_cooling_down" }));
    let mut c = client(&server, "checkout", |o| {
        o.virtual_machine = None;
        o.detect_virtual_machine = false;
    });
    let r = c.activate("K-1", None);
    assert_eq!(r.error_code.as_deref(), Some("seat_cooling_down"));
    assert_eq!(r.message, message("seat_cooling_down"));
    let b = server.last("/api/client/v2/floating/checkout");
    assert!(b.get("virtualMachine").is_none());
    assert_client_time(&b["clientTime"]);
}

#[test]
fn send_machine_name_off() {
    let now = Utc::now();
    let server = MockServer::start();
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    let trial = payload_json(now, json!({ "kind": "trial", "trial": true, "licenseKey": "", "expiresAt": ts(now + Duration::days(14)) }));
    server.respond("/api/client/v2/trial", 200, json!({ "token": sign(&trial) }));

    // Off and no name from the app: no machineName in activate and trial bodies.
    let mut c = client(&server, "no-name", |o| {
        o.machine_name = None;
        o.send_machine_name = false;
    });
    assert!(c.activate("K-1", None).success);
    assert!(server.last("/api/client/v2/activate").get("machineName").is_none());
    assert!(c.start_trial(None).success);
    assert!(server.last("/api/client/v2/trial").get("machineName").is_none());

    // Off, but the app passes a name: it is sent (per call, or the machine_name option).
    assert!(c.activate("K-1", Some("Desk")).success);
    assert_eq!(server.last("/api/client/v2/activate")["machineName"], json!("Desk"));
    let mut named = client(&server, "named", |o| o.send_machine_name = false);
    assert!(named.start_trial(None).success);
    assert_eq!(server.last("/api/client/v2/trial")["machineName"], json!("PC"));

    // Default (on) without a name: the host name is sent.
    assert!(Options::default().send_machine_name);
    let mut host = client(&server, "host-name", |o| o.machine_name = None);
    assert!(host.activate("K-1", None).success);
    assert!(server.last("/api/client/v2/activate")["machineName"].as_str().map_or(false, |n| !n.is_empty()));
}

#[test]
fn disk_and_board_ids_can_be_left_out() {
    let d = Options::default();
    assert!(d.include_disk_id && d.include_board_id, "defaults on");
    let off = licenserail::collect_fingerprint_with("ten_x", "app", false, false);
    assert_eq!((off.disk_id.as_str(), off.board_id.as_str()), (licenserail::UNAVAILABLE, licenserail::UNAVAILABLE));
    let on = licenserail::collect_fingerprint("ten_x", "app");
    assert_eq!(on, licenserail::collect_fingerprint_with("ten_x", "app", true, true), "defaults read every part");
    assert_eq!((off.machine_id.as_str(), off.host_name.as_str()), (on.machine_id.as_str(), on.host_name.as_str()));
    let disk_only = licenserail::collect_fingerprint_with("ten_x", "app", false, true);
    assert_eq!((disk_only.disk_id.as_str(), disk_only.board_id.as_str()), (licenserail::UNAVAILABLE, on.board_id.as_str()));
    let board_only = licenserail::collect_fingerprint_with("ten_x", "app", true, false);
    assert_eq!((board_only.disk_id.as_str(), board_only.board_id.as_str()), (on.disk_id.as_str(), licenserail::UNAVAILABLE));
}

#[test]
fn start_trial() {
    let now = Utc::now();
    let server = MockServer::start();
    let trial = payload_json(now, json!({ "kind": "trial", "trial": true, "licenseKey": "", "expiresAt": ts(now + Duration::days(14)) }));
    server.respond("/api/client/v2/trial", 200, json!({ "token": sign(&trial) }));
    let mut c = client(&server, "trial", |_| {});
    let r = c.start_trial(None);
    assert!(r.success, "{}", r.message);
    let b = server.last("/api/client/v2/trial");
    assert_eq!(b["keyId"], json!("kid_1"));
    assert_eq!(b["product"], json!("app"));
    assert_eq!(b["machineName"], json!("PC"));
    assert_eq!(b["appVersion"], json!("1.2.0"));
    assert_eq!(b["virtualMachine"], json!(true));
    assert_eq!(b["fingerprint"], serde_json::to_value(fp()).unwrap());
    assert_client_time(&b["clientTime"]);

    let r = c.check();
    assert!(r.is_valid());
    assert!(r.license.unwrap().is_trial());
    assert_eq!(server.count(), 1, "a trial is never refreshed");
    assert!(c.deactivate().success);
    assert_eq!(server.count(), 1, "removing a trial is local");

    let mut no_key = client(&server, "trial-no-key", |o| o.key_id = None);
    assert_eq!(no_key.start_trial(None).error_code.as_deref(), Some("bad_request"));
}

#[test]
fn refresh_borrow_and_use() {
    let now = Utc::now();
    let server = MockServer::start();
    let token = sign(&payload_json(now, json!({ "floating": true })));
    server.respond("/api/client/v2/activate", 200, json!({ "token": token }));
    let mut c = client(&server, "borrow", |_| {});
    assert!(c.activate("K-1", None).success);

    server.respond("/api/client/v2/floating/heartbeat", 403, json!({ "code": "clock_offset", "message": "Wrong clock." }));
    c.refresh(None).unwrap();
    let b = server.last("/api/client/v2/floating/heartbeat");
    assert_client_time(&b["clientTime"]);
    assert_eq!(b["appVersion"], json!("1.2.0"));
    assert!(c.license().is_some(), "clock_offset keeps the license");

    let borrowed = sign(&payload_json(now, json!({ "floating": true, "borrowedUntil": ts(now + Duration::days(1)) })));
    server.respond("/api/client/v2/floating/borrow", 200, json!({ "token": borrowed }));
    assert!(c.borrow(24).success);
    let b = server.last("/api/client/v2/floating/borrow");
    assert_eq!(b["token"], json!(token));
    assert_eq!(b["hours"], json!(24));
    assert_eq!(b["appVersion"], json!("1.2.0"));
    assert_eq!(b["fingerprint"], serde_json::to_value(fp()).unwrap());
    assert_client_time(&b["clientTime"]);
    assert!(c.license().unwrap().is_borrowed());

    server.respond("/api/client/v2/floating/heartbeat", 200, json!({ "token": borrowed }));
    c.refresh(None).unwrap();
    assert_client_time(&server.last("/api/client/v2/floating/heartbeat")["clientTime"]);

    server.respond("/api/client/v2/use", 200, json!({ "uses": 3, "maxUses": 5 }));
    let u = c.consume(2);
    assert!(u.success);
    assert_eq!((u.uses, u.max_uses), (Some(3), Some(5)));
    assert_eq!(server.last("/api/client/v2/use"), json!({ "token": borrowed, "fingerprint": fp(), "count": 2 }));
    server.respond("/api/client/v2/use", 403, json!({ "code": "use_limit_reached", "message": "All uses of this license are used up." }));
    let u = c.consume(1);
    assert_eq!(u.error_code.as_deref(), Some("use_limit_reached"));
    assert!(c.license().is_some());

    server.respond("/api/client/v2/floating/borrow", 403, json!({ "code": "borrow_not_allowed" }));
    let r = c.borrow(8);
    assert_eq!(r.error_code.as_deref(), Some("borrow_not_allowed"));
    assert_eq!(r.message, message("borrow_not_allowed"));
}

#[test]
fn local_refusals() {
    let now = Utc::now();
    let server = MockServer::start();
    let mut c = client(&server, "local", |_| {});
    assert_eq!(c.borrow(8).error_code.as_deref(), Some("no_license"));
    assert_eq!(c.consume(1).error_code.as_deref(), Some("no_license"));
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    assert!(c.activate("K-1", None).success);
    assert_eq!(c.borrow(8).error_code.as_deref(), Some("borrow_not_allowed"), "not floating");

    let server2 = MockServer::start();
    server2.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({ "floating": true }))) }));
    let mut c2 = client(&server2, "local-floating", |_| {});
    assert!(c2.activate("K-1", None).success);
    assert_eq!(c2.borrow(0).error_code.as_deref(), Some("bad_request"));
    assert_eq!(c2.consume(0).error_code.as_deref(), Some("bad_request"));
    assert_eq!((server.count(), server2.count()), (1, 1), "local refusals send no request");

    server2.respond("/api/client/v2/floating/borrow", 403, json!({ "code": "borrow_not_allowed" }));
    assert_eq!(c2.borrow(500).error_code.as_deref(), Some("borrow_not_allowed"), "the server enforces the maximum");
    assert!(c2.license().is_some(), "not a revoking code");
    server2.respond("/api/client/v2/use", 403, json!({ "code": "license_revoked", "message": "Revoked." }));
    assert_eq!(c2.consume(1).error_code.as_deref(), Some("license_revoked"));
    assert!(c2.license().is_none(), "a revoking code removes the license");
}

#[test]
fn trial_refresh_is_local_and_keyed_trial_is_ordinary() {
    let now = Utc::now();
    let server = MockServer::start();
    let trial = payload_json(now, json!({ "kind": "trial", "trial": true, "licenseKey": "" }));
    server.respond("/api/client/v2/trial", 200, json!({ "token": sign(&trial) }));
    let mut c = client(&server, "trial-refresh", |_| {});
    assert!(c.start_trial(None).success);
    c.refresh(None).unwrap();
    assert_eq!(server.count(), 1, "a keyless trial is never sent to /refresh");
    assert!(c.license().is_some());

    let server = MockServer::start();
    let keyed = sign(&payload_json(now, json!({ "kind": "trial" })));
    server.respond("/api/client/v2/activate", 200, json!({ "token": keyed }));
    server.respond("/api/client/v2/refresh", 200, json!({ "token": keyed }));
    server.respond("/api/client/v2/deactivate", 200, json!({}));
    let mut c = client(&server, "keyed-trial", |_| {});
    assert!(c.activate("K-1", None).success);
    c.refresh(None).unwrap();
    assert!(c.deactivate().success);
    assert_eq!(server.count(), 3, "a keyed trial license refreshes and deactivates on the server");
    server.last("/api/client/v2/refresh");
    server.last("/api/client/v2/deactivate");
}

#[test]
fn newer_app_version() {
    let now = Utc::now();
    let server = MockServer::start();
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({ "maxAppVersion": "1.1" }))) }));
    let mut c = client(&server, "newer", |_| {});
    assert_eq!(c.activate("K-1", None).error_code.as_deref(), Some("AppVersionNotAllowed"));
    // T-S1: check() refreshes at once on AppVersionNotAllowed (refreshAfter isn't due), and the new cap clears it
    server.respond("/api/client/v2/refresh", 200, json!({ "token": sign(&payload_json(now, json!({ "maxAppVersion": "1.2.0" }))) }));
    assert_eq!(c.check().status, Status::Valid);
    server.last("/api/client/v2/refresh");
}

#[test]
fn keyless_trial_is_never_sent_by_consume_borrow_or_refresh() {
    let now = Utc::now();
    let server = MockServer::start();
    let trial = sign(&payload_json(now, json!({ "kind": "trial", "trial": true, "licenseKey": "", "floating": true })));
    server.respond("/api/client/v2/trial", 200, json!({ "token": trial }));
    server.respond("/api/client/v2/use", 403, json!({ "code": "invalid_token" }));
    server.respond("/api/client/v2/floating/borrow", 403, json!({ "code": "invalid_token" }));
    server.respond("/api/client/v2/floating/heartbeat", 403, json!({ "code": "invalid_token" }));
    let mut c = client(&server, "trial-local", |_| {});
    assert!(c.start_trial(None).success);
    assert_eq!(c.consume(1).error_code.as_deref(), Some("bad_request"));
    assert_eq!(c.borrow(8).error_code.as_deref(), Some("bad_request"));
    c.refresh(None).unwrap();
    assert_eq!(server.count(), 1, "only the trial request was sent");
    let kept = c.license().expect("the trial is kept");
    assert!(kept.is_trial());
    assert_eq!(kept.issued_at.timestamp(), payload(now, json!({})).issued_at.timestamp(), "refresh returns the trial unchanged");
    assert!(c.check().is_valid());
}

#[test]
fn license_expires_at_is_shown_but_not_enforced() {
    let now = Utc::now();
    let past = now - Duration::days(3);
    let p = payload(now, json!({ "licenseExpiresAt": ts(past), "expired": true }));
    assert_eq!(p.license_expires_at.map(|t| t.timestamp()), Some(past.timestamp()));
    assert_eq!(evaluate(Some(&p), "app", &fp(), now, Some(now - Duration::hours(1))), Status::Valid, "display only");
    assert!(payload(now, json!({})).license_expires_at.is_none(), "absent: perpetual");

    let server = MockServer::start();
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({ "licenseExpiresAt": ts(past), "expired": true }))) }));
    let mut c = client(&server, "license-expires-at", |_| {});
    assert!(c.activate("K-1", None).success);
    assert!(c.check().license.unwrap().license_expires_at.is_some());
}

#[test]
fn return_borrow_and_revoking_codes() {
    let now = Utc::now();
    let server = MockServer::start();
    let token = sign(&payload_json(now, json!({ "floating": true })));
    server.respond("/api/client/v2/activate", 200, json!({ "token": token }));
    server.respond("/api/client/v2/floating/release", 200, json!({}));
    let mut c = client(&server, "return-borrow", |_| {});
    assert!(c.activate("K-1", None).success);
    assert!(c.return_borrow().success);
    server.last("/api/client/v2/floating/release");
    assert!(c.license().is_none());
    let before = server.count();
    assert!(c.return_borrow().success, "no license: success");
    assert_eq!(server.count(), before);

    // Node-locked, keyless trial and a token that doesn't verify: borrow_not_allowed without a request.
    let local = MockServer::start();
    local.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    let mut n = client(&local, "return-borrow-node", |_| {});
    assert!(n.activate("K-1", None).success);
    assert_eq!(n.return_borrow().error_code.as_deref(), Some("borrow_not_allowed"));
    assert!(n.license().is_some(), "a node-locked license is kept");
    local.respond("/api/client/v2/trial", 200, json!({ "token": sign(&payload_json(now, json!({ "kind": "trial", "trial": true, "licenseKey": "", "floating": true }))) }));
    let modes = temp_dir("return-borrow-trial-modes");
    let mut t = client(&local, "return-borrow-trial", |o| o.storage_dir = Some(modes.clone()));
    assert!(t.start_trial(None).success);
    #[cfg(unix)]
    {
        // The license file: this user only (26007-312).
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(modes.join("license.lic")).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(std::fs::read_dir(&modes).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
    }
    assert_eq!(t.return_borrow().error_code.as_deref(), Some("borrow_not_allowed"));
    assert!(t.license().is_some(), "a trial is kept");
    let dir = temp_dir("return-borrow-bad-token");
    std::fs::write(dir.join("license.lic"), "not.a-token").unwrap();
    let mut bad = client(&local, "return-borrow-bad", |o| o.storage_dir = Some(dir.clone()));
    assert_eq!(bad.return_borrow().error_code.as_deref(), Some("borrow_not_allowed"));
    assert_eq!(local.count(), 2, "only the activation and the trial were sent");

    assert!(c.activate("K-1", None).success);
    for code in ["rate_limited", "seat_cooling_down", "clock_offset"] {
        server.respond("/api/client/v2/floating/borrow", 403, json!({ "code": code }));
        server.respond("/api/client/v2/use", 403, json!({ "code": code }));
        assert_eq!(c.borrow(4).error_code.as_deref(), Some(code));
        assert_eq!(c.consume(1).error_code.as_deref(), Some(code));
        assert!(c.license().is_some(), "{code} keeps the license");
    }
    server.respond("/api/client/v2/floating/borrow", 403, json!({ "code": "activation_revoked", "message": "Removed." }));
    assert_eq!(c.borrow(4).error_code.as_deref(), Some("activation_revoked"));
    assert!(c.license().is_none(), "a revoking code removes the license");
    assert_eq!(c.last_server_message.as_deref(), Some("Removed."));

    // One shared rule: lease_expired removes the license in borrow, consume and refresh alike.
    assert!(c.activate("K-1", None).success);
    server.respond("/api/client/v2/floating/borrow", 403, json!({ "code": "lease_expired" }));
    assert_eq!(c.borrow(4).error_code.as_deref(), Some("lease_expired"));
    assert!(c.license().is_none(), "borrow: lease_expired removes the license");
    assert!(c.activate("K-1", None).success);
    server.respond("/api/client/v2/use", 403, json!({ "code": "lease_expired" }));
    assert_eq!(c.consume(1).error_code.as_deref(), Some("lease_expired"));
    assert!(c.license().is_none(), "consume: lease_expired removes the license");
    assert!(c.activate("K-1", None).success);
    server.respond("/api/client/v2/floating/heartbeat", 403, json!({ "code": "lease_expired" }));
    c.refresh(None).unwrap();
    assert!(c.license().is_none(), "refresh: lease_expired removes the license");
}

#[test]
fn license_expired_keeps_the_license_and_a_renewal_is_picked_up() {
    let now = Utc::now();
    let expired = json!({ "code": "license_expired", "message": "The license has expired." });
    // Expired offline and due: check() still asks the server.
    let server = MockServer::start();
    let old = payload_json(now, json!({ "expiresAt": ts(now - Duration::hours(1)), "refreshAfter": ts(now - Duration::hours(2)) }));
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&old) }));
    let mut c = client(&server, "license-expired", |_| {});
    c.activate("K-1", None);
    server.respond("/api/client/v2/refresh", 403, expired.clone());
    let r = c.check();
    server.last("/api/client/v2/refresh");
    assert_eq!(r.status, Status::Expired);
    assert!(r.license.is_some() && c.license().is_some(), "license_expired keeps the license");
    assert_eq!(c.last_server_message.as_deref(), Some("The license has expired."));
    let before = server.count();
    assert_eq!(c.check().status, Status::Expired);
    assert_eq!(server.count(), before, "within EXPIRED_RETRY check() doesn't ask again");
    c.backdate_expired_refusal(Duration::minutes(61));
    assert_eq!(c.check().status, Status::Expired);
    assert_eq!(server.count(), before + 1, "after EXPIRED_RETRY check() asks again");
    c.refresh(None).unwrap();
    assert_eq!(server.count(), before + 2, "an explicit refresh() is never held back");
    // The vendor renews: the next check after the hour is valid, without the key.
    let renewed = payload_json(now, json!({ "expiresAt": ts(now + Duration::days(365)) }));
    server.respond("/api/client/v2/refresh", 200, json!({ "token": sign(&renewed) }));
    c.backdate_expired_refusal(Duration::minutes(61));
    assert!(c.check().is_valid());

    // A token that is still valid locally (refreshAfter passed) is Expired once the server says so, and retried.
    let server2 = MockServer::start();
    server2.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({ "refreshAfter": ts(now - Duration::hours(1)) }))) }));
    let mut d = client(&server2, "license-expired-local", |_| {});
    assert!(d.activate("K-1", None).success);
    server2.respond("/api/client/v2/refresh", 403, expired.clone());
    assert_eq!(d.check().status, Status::Expired);
    assert_eq!(d.evaluate_local().status, Status::Expired);
    assert!(d.license().is_some());
    server2.respond("/api/client/v2/refresh", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    d.refresh(None).unwrap();
    assert!(d.check().is_valid(), "a later successful refresh makes it valid");
    // consume keeps it too
    server2.respond("/api/client/v2/use", 403, expired);
    assert_eq!(d.consume(1).error_code.as_deref(), Some("license_expired"));
    assert!(d.license().is_some(), "consume: license_expired keeps the license");
    assert_eq!(d.evaluate_local().status, Status::Expired);
}

#[test]
fn license_expired_survives_a_restart() {
    // The refused token is still locally valid: a restart used to turn it Valid again until refreshAfter.
    let now = Utc::now();
    let expired = json!({ "code": "license_expired", "message": "The license has expired." });
    let server = MockServer::start();
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({ "refreshAfter": ts(now - Duration::hours(1)) }))) }));
    let dir = temp_dir("license-expired-restart");
    let mut c = client(&server, "unused", |o| o.storage_dir = Some(dir.clone()));
    assert!(c.activate("K-1", None).success);
    server.respond("/api/client/v2/refresh", 403, expired.clone());
    assert_eq!(c.check().status, Status::Expired);
    let before = server.count();
    let mut restarted = client(&server, "unused", |o| o.storage_dir = Some(dir.clone()));
    assert_eq!(restarted.evaluate_local().status, Status::Expired);
    assert_eq!(restarted.check().status, Status::Expired);
    assert_eq!(server.count(), before, "within the hour: no request from the new process either");
    restarted.backdate_expired_refusal(Duration::minutes(61));
    assert_eq!(restarted.check().status, Status::Expired);
    assert_eq!(server.count(), before + 1, "asked again");
    server.respond("/api/client/v2/refresh", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    restarted.backdate_expired_refusal(Duration::minutes(61));
    assert!(restarted.check().is_valid(), "renewed: the fresh token ends it");
    let mut again = client(&server, "unused", |o| o.storage_dir = Some(dir.clone()));
    assert!(again.evaluate_local().is_valid());
}

#[test]
fn check_reports_network_and_a_success_clears_it() {
    let now = Utc::now();
    // A port nobody listens on (bound, then freed): the refresh inside check() can't reach the server.
    let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let dir = temp_dir("network");
    let server = MockServer::start();
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({ "refreshAfter": ts(now - Duration::hours(1)) }))) }));
    let mut a = client(&server, "network-a", |o| o.storage_dir = Some(dir.clone()));
    assert!(a.activate("K-1", None).success);
    let mut c = client(&server, "network", |o| {
        o.storage_dir = Some(dir.clone());
        o.server_url = format!("http://{addr}");
    });
    assert!(c.check().is_valid(), "the check() result itself is unchanged: the local license stands");
    assert_eq!(c.last_error_code(), Some("network"));
    // The server answers again: a refused refresh gives its code, a successful one clears it.
    let back = MockServer::start_on(&addr.to_string());
    back.respond("/api/client/v2/refresh", 403, json!({ "code": "clock_offset", "message": "Wrong clock." }));
    c.refresh(None).unwrap();
    assert_eq!(c.last_error_code(), Some("clock_offset"));
    back.respond("/api/client/v2/refresh", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    c.refresh(None).unwrap();
    assert_eq!(c.last_error_code(), None);
}

#[test]
fn a_suspension_is_named_and_cleared_when_resumed() {
    let now = Utc::now();
    let server = MockServer::start();
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    let mut c = client(&server, "suspended", |_| {});
    assert!(c.activate("K-1", None).success);
    server.respond("/api/client/v2/refresh", 200, json!({ "token": sign(&payload_json(now, json!({ "suspended": true }))) }));
    c.refresh(None).unwrap();
    assert_eq!(c.evaluate_local().status, Status::Suspended);
    assert_eq!(c.last_error_code(), Some("license_suspended"));
    assert_eq!(c.last_server_message.as_deref(), Some(message("license_suspended")));
    server.respond("/api/client/v2/refresh", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    c.refresh(None).unwrap();
    assert!(c.evaluate_local().is_valid());
    assert_eq!(c.last_error_code(), None);
    assert_eq!(c.last_server_message, None);
}

#[test]
fn version_length_and_whitespace() {
    assert!(is_version("\u{a0}2.0\u{a0}"), "NBSP is trimmed");
    assert!(is_version("\t3.1\n"));
    assert!(is_version("\u{2003}4\u{3000}"), "other Unicode spaces are trimmed");
    let fifty = format!("1{}", "é".repeat(49)); // 50 UTF-16 units, 99 bytes
    assert!(is_version(&fifty));
    let emoji = format!("1{}", "\u{1F600}".repeat(25)); // 26 code points, 51 UTF-16 units
    assert!(!is_version(&emoji));
    let emoji_ok = format!("1{}", "\u{1F600}".repeat(24)); // 49 UTF-16 units
    assert!(is_version(&emoji_ok));
}

#[test]
fn vm_probe_is_lazy_warmed_up_and_cached() {
    // The only test that lets the client detect (the probe is once per process), so the order below is deterministic.
    let now = Utc::now();
    let server = MockServer::start();
    server.respond("/api/client/v2/activate", 200, json!({ "token": sign(&payload_json(now, json!({}))) }));
    let fixed = client(&server, "vm-fixed", |_| {});
    fixed.warm_up_virtual_machine_detection();
    let off = client(&server, "vm-off", |o| {
        o.virtual_machine = None;
        o.detect_virtual_machine = false;
    });
    off.warm_up_virtual_machine_detection();
    let mut c = client(&server, "vm-probe", |o| o.virtual_machine = None);
    assert!(!licenserail::virtualization::probe_started(), "neither the constructor nor a fixed/disabled warm-up starts it");
    let started = std::time::Instant::now();
    c.warm_up_virtual_machine_detection();
    c.warm_up_virtual_machine_detection();
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "warm-up returns at once");
    assert!(licenserail::virtualization::probe_started(), "warm-up starts the probe");
    let first = c.virtual_machine();
    assert!(started.elapsed() < std::time::Duration::from_millis(6000), "waits at most until the probe's timeout");
    let again = std::time::Instant::now();
    assert_eq!(c.virtual_machine(), first);
    if licenserail::virtualization::probe_finished() {
        assert!(again.elapsed() < std::time::Duration::from_millis(100), "cached once per process");
    }
    assert!(c.activate("K-1", None).success);
    assert_eq!(server.last("/api/client/v2/activate").get("virtualMachine").and_then(|v| v.as_bool()), first, "activation sends the probe's answer");
    let mut c2 = client(&server, "vm-probe-2", |o| o.virtual_machine = None);
    assert_eq!(c2.virtual_machine(), first);
}
