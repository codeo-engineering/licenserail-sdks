use chrono::{DateTime, Utc};
use licenserail::{compare_versions, evaluate, hash_component, is_version, parse_public_key, verify_token, Fingerprint};
use std::cmp::Ordering;
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors").join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn time(v: &Value) -> Option<DateTime<Utc>> {
    v.as_str().map(|s| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc))
}

#[test]
fn tokens() {
    let v = load("tokens.json");
    let key = parse_public_key(v["publicKeyPem"].as_str().unwrap()).unwrap();
    for c in v["cases"].as_array().unwrap() {
        let p = verify_token(c["token"].as_str().unwrap(), &key);
        assert_eq!(p.is_some(), c["expect"]["signatureValid"].as_bool().unwrap(), "{}", c["name"]);
        if let (Some(p), Some(exp)) = (p, c["expect"]["payload"].as_object()) {
            let actual = serde_json::to_value(&p).unwrap();
            for k in ["licenseKey", "product", "customer", "kind", "suspended", "entitlements", "metadata"] {
                if let Some(e) = exp.get(k) {
                    assert_eq!(&actual[k], e, "{}: {}", c["name"], k);
                }
            }
        }
    }
}

#[test]
fn fingerprint_hashing() {
    for c in load("fingerprint.json")["cases"].as_array().unwrap() {
        let got = hash_component(c["vendor"].as_str().unwrap(), c["product"].as_str().unwrap(), c["part"].as_str().unwrap(), c["raw"].as_str());
        assert_eq!(got, c["hash"].as_str().unwrap(), "{}", c);
    }
}

#[test]
fn matching() {
    for c in load("match.json")["cases"].as_array().unwrap() {
        let r: Fingerprint = serde_json::from_value(c["registered"].clone()).unwrap();
        let p: Fingerprint = serde_json::from_value(c["presented"].clone()).unwrap();
        assert_eq!(r.matches(&p), c["matches"].as_bool().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn matching_strategies() {
    let cases = load("match-strategies.json");
    let cases = cases["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let r: Fingerprint = serde_json::from_value(c["registered"].clone()).unwrap();
        let p: Fingerprint = serde_json::from_value(c["presented"].clone()).unwrap();
        assert_eq!(r.matches_with(&p, c["strategy"].as_str()), c["matches"].as_bool().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn versions() {
    let v = load("versions.json");
    let valid = v["isVersion"].as_array().unwrap();
    let compare = v["compare"].as_array().unwrap();
    assert!(!valid.is_empty() && !compare.is_empty());
    for c in valid {
        let version = c["version"].as_str().unwrap();
        assert_eq!(is_version(version), c["valid"].as_bool().unwrap(), "isVersion({version:?})");
    }
    let sign = |o: Ordering| match o {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    };
    for c in compare {
        let (a, b, want) = (c["a"].as_str().unwrap(), c["b"].as_str().unwrap(), c["sign"].as_i64().unwrap());
        assert_eq!(sign(compare_versions(a, b)), want, "compare({a:?}, {b:?})");
        assert_eq!(sign(compare_versions(b, a)), -want, "compare({b:?}, {a:?})");
    }
}

#[test]
fn evaluation() {
    let v = load("evaluate.json");
    let key = parse_public_key(v["publicKeyPem"].as_str().unwrap()).unwrap();
    for c in v["cases"].as_array().unwrap() {
        let p = verify_token(c["token"].as_str().unwrap(), &key);
        let m: Fingerprint = serde_json::from_value(c["machine"].clone()).unwrap();
        let s = evaluate(p.as_ref(), c["product"].as_str().unwrap(), &m, time(&c["now"]).unwrap(), time(&c["lastSeen"]));
        assert_eq!(s.as_str(), c["status"].as_str().unwrap(), "{}", c["name"]);
    }
}
