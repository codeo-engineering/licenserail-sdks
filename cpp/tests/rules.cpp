// License rules (docs/saas/license-rules.md): virtual machine detection parsing, app versions, new token fields, and the request
// bodies of trial, activate, borrow, use, refresh and deactivate through a mock transport, with tokens signed by a test key.
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <nlohmann/json.hpp>
#include <regex>
#include <string>
#include <vector>

#include "licenserail/client.hpp"
#include "licenserail/licenserail_c.h"
#include "../src/fingerprint_sources.hpp"

using nlohmann::json;
using namespace licenserail;

static int failures = 0, checks = 0;
static void check(bool ok, const std::string& what) {
    checks++;
    if (!ok) { failures++; std::cout << "FAIL: " << what << "\n"; }
}

static void detection() {
    check(vm::from_windows("VMware, Inc.\r\nVMware7,1\r\n"), "windows vmware");
    check(vm::from_windows("innotek GmbH\nVirtualBox\n"), "windows virtualbox");
    check(vm::from_windows("Microsoft Corporation\nVirtual Machine\n"), "windows hyper-v guest");
    check(!vm::from_windows("Microsoft Corporation\nSurface Laptop 5\n"), "windows surface (hyper-v host)");
    check(!vm::from_windows("Dell Inc.\nXPS 15 9520\n"), "windows dell (host with Hyper-V/VBS reports its own hardware)");
    check(vm::from_windows("QEMU\nStandard PC (Q35 + ICH9, 2009)"), "windows qemu");
    check(!vm::from_windows(""), "windows empty");
    check(!vm::is_virtual_hardware("Amazon EC2", "m5.metal"), "amazon: cloud vendor names don't count");
    check(!vm::is_virtual_hardware("Google", "Google Compute Engine"), "google: cloud vendor names don't count");
    check(!vm::is_virtual_hardware("DigitalOcean", "Droplet") && !vm::is_virtual_hardware("Hetzner", "vServer"), "digitalocean/hetzner");
    check(vm::is_virtual_hardware("Amazon EC2", "KVM"), "amazon with a hypervisor name");
    check(vm::is_virtual_hardware("Xen", "HVM domU"), "xen");
    check(vm::is_virtual_hardware("Parallels International GmbH.", "Parallels ARM Virtual Machine"), "parallels");
    check(!vm::is_virtual_hardware("Contoso", "Virtual Machine"), "virtual machine without microsoft");
    check(vm::is_virtual_hardware("microsoft corporation", "VIRTUAL MACHINE"), "hyper-v guest case-insensitive");
    check(!vm::is_virtual_hardware("Xenon Systems", "Kvmax 3") && !vm::is_virtual_hardware("ACME", "QEMUX"), "whole words only");
    check(vm::is_virtual_hardware("BOCHS", "bochs") && vm::is_virtual_hardware("FreeBSD", "BHYVE"), "bochs/bhyve");
    check(!vm::is_virtual_hardware("LENOVO", "20XW0026GE") && !vm::is_virtual_hardware("", ""), "lenovo/empty");
    std::string host = "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu vme de pse tsc msr pae\n";
    std::string guest = "processor\t: 0\nflags\t\t: fpu vme de pse tsc hypervisor lahf_lm\n";
    check(!vm::has_hypervisor_flag(host), "cpuinfo host");
    check(vm::has_hypervisor_flag(guest), "cpuinfo hypervisor");
    check(!vm::has_hypervisor_flag("flags : fpu hypervisorx\n"), "cpuinfo partial word");
    check(vm::is_container(true, ""), "dockerenv");
    check(vm::is_container(false, "12:memory:/docker/3f1a2b\n"), "cgroup docker");
    check(vm::is_container(false, "1:name=systemd:/kubepods/burstable/pod1\n"), "cgroup kubepods");
    check(vm::is_container(false, "0::/system.slice/containerd.service\n") && vm::is_container(false, "5:cpu:/lxc/web\n"), "cgroup containerd/lxc");
    check(!vm::is_container(false, "0::/init.scope\n"), "cgroup host");
    check(vm::from_linux("QEMU", "Standard PC (i440FX + PIIX, 1996)", host, false, "0::/"), "linux qemu");
    check(!vm::from_linux("Dell Inc.", "OptiPlex 7090", host, false, "0::/init.scope", "6.5.0-generic"), "linux host");
    check(vm::from_linux("", "", guest, false, "", "6.5.0-generic"), "linux hypervisor flag only");
    std::string wsl = "5.15.153.1-microsoft-standard-WSL2\n";
    check(vm::is_wsl(wsl) && vm::is_wsl("4.4.0-19041-Microsoft") && !vm::is_wsl("6.5.0-generic"), "wsl osrelease");
    check(root_device("22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n23 22 0:21 / /proc rw - proc proc rw\n") == "/dev/sda2",
          "linux root device from mountinfo");
    check(root_device("23 22 0:21 / /proc rw - proc proc rw\n").empty(), "linux: no root mount, no device");
    check(!vm::from_linux("Microsoft Corporation", "Virtual Machine", guest, false, "0::/", wsl), "wsl2: not virtual (hypervisor flag)");
    check(vm::from_linux("", "", guest, true, "0::/", wsl), "wsl2 host, container file: virtual (Docker Desktop)");
    check(vm::from_linux("", "", guest, false, "12:memory:/docker/1", wsl), "wsl2 host, container cgroup: virtual");
    check(vm::from_linux("Microsoft Corporation", "Virtual Machine", host, false, "0::/", "6.5.0-azure"), "linux hyper-v guest");
    check(vm::from_sysctl("1\n") && !vm::from_sysctl("0\n") && vm::from_sysctl("kern.hv_vmm_present: 1") && !vm::from_sysctl(""), "sysctl");
}

static void versions() {
    check(compare_versions("1.10.2", "1.9") > 0, "1.10.2 > 1.9");
    check(compare_versions("2.0", "2.0.0") == 0, "2.0 == 2.0.0");
    check(compare_versions("v2.1", "2.1.0-beta") == 0, "v2.1 == 2.1.0-beta");
    check(compare_versions("2.0.1", "2.1") < 0, "2.0.1 < 2.1");
    check(is_version("3.4") && !is_version("beta") && !is_version(""), "is_version");
    check(compare_versions("1.0\n", "\t1.0 ") == 0 && is_version("\n2.0\r\n"), "trims newlines and tabs");
    // UTF-8: U+00A0, U+2007, U+202F, U+3000, U+2028, U+2029, U+0085 are trimmed; U+200B (zero-width space) and U+001C are not.
    check(is_version("\xC2\xA0\xE2\x80\x87\xE2\x80\xAF\xE3\x80\x80\xE2\x80\xA8" "1.0" "\xE2\x80\xA9\xC2\x85") &&
              compare_versions("\xC2\xA0v1.2\xC2\xA0", "1.2") == 0,
          "trims Unicode whitespace");
    check(!is_version("\xE2\x80\x8B" "1.0") && !is_version("\x1C" "1.0"), "zero-width space and U+001C are not whitespace");
    std::string e49, smile25;
    for (int i = 0; i < 49; i++) e49 += "\xC3\xA9";       // é: 1 UTF-16 unit, 2 bytes
    for (int i = 0; i < 25; i++) smile25 += "\xF0\x9F\x98\x80";  // U+1F600: 2 UTF-16 units, 4 bytes
    check(is_version("1" + e49) && !is_version("1" + e49 + "x") && !is_version("1" + smile25) && is_version("1" + smile25.substr(4)),
          "50 UTF-16 code units, not bytes");
    check(is_version("1.0\xC2") && !is_version("\xC2\xA0"), "invalid UTF-8 is not trimmed away");
    check(compare_versions("1.0.2147483647", "1.0.2147483646") > 0 && compare_versions("1.0.2147483648", "1.0") == 0, "int32 edge");
    check(compare_versions("1.000000000000000000002", "1.2") == 0, "leading zeros");
    check(app_version_allowed("2.0", "2.0.0") && !app_version_allowed("2.0", "2.0.1") && app_version_allowed("2.0", "") && app_version_allowed("", "9.9"),
          "app_version_allowed");
    check(format_time(*parse_time("2026-12-01T10:20:30.456+00:00")) == "2026-12-01T10:20:30Z", "format_time");
    check(format_time(0) == "1970-01-01T00:00:00Z", "format_time epoch");
}

static void vectors(const std::string& dir) {
    auto load = [&](const char* name) { std::ifstream f(dir + "/" + name); return json::parse(f); };
    auto fp = [](const json& j) {
        return Fingerprint{j["machineId"], j["diskId"], j["hostName"], j["boardId"], j.contains("os") && j["os"].is_string() ? j["os"].get<std::string>() : ""};
    };
    for (const auto& c : load("match-strategies.json")["cases"])
        check(fp(c["registered"]).matches(fp(c["presented"]), c["strategy"].is_string() ? c["strategy"].get<std::string>() : "") == c["matches"].get<bool>(),
              "match-strategies " + c["name"].get<std::string>());
    json v = load("versions.json");
    for (const auto& c : v["isVersion"])
        check(is_version(c["version"].get<std::string>()) == c["valid"].get<bool>(), "versions isVersion '" + c["version"].get<std::string>() + "'");
    for (const auto& c : v["compare"]) {
        int sign = c["sign"].get<int>(), got = compare_versions(c["a"], c["b"]), back = compare_versions(c["b"], c["a"]);
        check((got > 0) - (got < 0) == sign && (back > 0) - (back < 0) == -sign,
              "versions compare " + c["a"].get<std::string>() + " vs " + c["b"].get<std::string>());
    }
}

static std::string payload_json(const json& extra) {
    json p = {{"licenseKey", "LR-TEST"}, {"product", "app"}, {"customer", "Acme"}, {"kind", "full"}, {"issuedAt", "2026-11-30T00:00:00Z"},
              {"refreshAfter", "2026-12-02T00:00:00Z"}, {"offlineUntil", "2026-12-30T00:00:00Z"},
              {"fingerprint", {{"machineId", "m"}, {"diskId", "d"}, {"hostName", "h"}, {"boardId", "b"}, {"os", "linux"}}}, {"suspended", false}};
    for (auto it = extra.begin(); it != extra.end(); ++it) p[it.key()] = it.value();
    return p.dump();
}

static void tokens() {
    const Fingerprint device{"m", "d", "h", "b", "linux"}, other_host{"m", "d", "x", "b", "linux"};
    int64_t now = *parse_time("2026-12-01T00:00:00Z"), seen = now - 60000;
    check(evaluate(parse_payload(payload_json(json::object())), "app", other_host, now, seen) == Status::Valid, "default matching");
    auto strict = parse_payload(payload_json({{"matching", "strict"}}));
    check(strict && strict->matching == "strict", "matching parsed");
    check(evaluate(strict, "app", other_host, now, seen) == Status::WrongMachine, "strict: one part changed");
    check(evaluate(strict, "app", device, now, seen) == Status::Valid, "strict: same device");
    check(evaluate(parse_payload(payload_json({{"matching", "loose"}})), "app", Fingerprint{"z", "z", "h", "z", "linux"}, now, seen) == Status::Valid,
          "loose");

    auto capped = parse_payload(payload_json({{"maxAppVersion", "2.0"}}));
    check(evaluate(capped, "app", device, now, seen, "2.1") == Status::AppVersionNotAllowed, "maxAppVersion: newer app");
    check(evaluate(capped, "app", device, now, seen, "2.0.0") == Status::Valid, "maxAppVersion: same version");
    check(evaluate(capped, "app", device, now, seen) == Status::Valid, "maxAppVersion: not given");
    check(std::string(to_string(Status::AppVersionNotAllowed)) == "AppVersionNotAllowed", "status name");

    auto expired = parse_payload(payload_json({{"expired", true}}));
    check(expired && expired->expired && !expired->expires_at_ms && evaluate(expired, "app", device, now, seen) == Status::Valid, "expired stays valid");
    auto grace = parse_payload(payload_json({{"graceUntil", "2026-12-04T00:00:00Z"}, {"expiresAt", "2026-12-04T00:00:00Z"}}));
    check(grace && grace->in_grace() && evaluate(grace, "app", device, now, seen) == Status::Valid, "grace: valid");
    check(evaluate(grace, "app", device, *parse_time("2026-12-05T00:00:00Z"), seen) == Status::Expired, "grace: expired after");
    auto extra = parse_payload(payload_json({{"borrowedUntil", "2026-12-01T08:00:00Z"}, {"maxUses", 10}, {"uses", 4}, {"overage", true}}));
    check(extra && extra->borrowed_until_ms == parse_time("2026-12-01T08:00:00Z") && extra->max_uses == 10 && extra->uses == 4 && extra->overage,
          "borrowedUntil/maxUses/uses/overage");
    auto trial = parse_payload(payload_json({{"kind", "trial"}, {"trial", true}}));
    check(trial && trial->is_trial(), "keyless trial");
    auto dated = parse_payload(payload_json({{"expired", true}, {"licenseExpiresAt", "2026-11-20T00:00:00Z"}}));
    check(dated && dated->license_expires_at_ms == parse_time("2026-11-20T00:00:00Z") && !dated->expires_at_ms &&
              evaluate(dated, "app", device, now, seen) == Status::Valid,
          "licenseExpiresAt parsed, never enforced");
    check(!parse_payload(payload_json(json::object()))->license_expires_at_ms, "licenseExpiresAt absent = perpetual");
    auto keyed = parse_payload(payload_json({{"kind", "trial"}}));
    check(keyed && !keyed->is_trial() && keyed->kind == "trial", "keyed license of kind trial is not a keyless trial");
}

// ------------------------------------------------------------------ a test signing key

struct Signer {
    mbedtls_pk_context pk;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    std::string pem;

    Signer() {
        mbedtls_pk_init(&pk);
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_init(&drbg);
        mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, reinterpret_cast<const unsigned char*>("lr-rules"), 8);
        mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk), mbedtls_ctr_drbg_random, &drbg);
        unsigned char buf[1024] = {0};
        mbedtls_pk_write_pubkey_pem(&pk, buf, sizeof(buf));
        pem = reinterpret_cast<const char*>(buf);
    }
    ~Signer() {
        mbedtls_pk_free(&pk);
        mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&entropy);
    }

    static std::string b64url(const std::string& in) {
        static const char* chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        std::string out;
        int val = 0, bits = -6;
        for (unsigned char c : in) {
            val = (val << 8) + c;
            bits += 8;
            while (bits >= 0) { out.push_back(chars[(val >> bits) & 0x3F]); bits -= 6; }
        }
        if (bits > -6) out.push_back(chars[((val << 8) >> (bits + 8)) & 0x3F]);
        return out;
    }

    /// DER ECDSA signature → IEEE P1363 r||s (32 + 32 bytes).
    static std::string p1363(const unsigned char* der, size_t len) {
        std::string out;
        size_t i = 2;
        if (len > 1 && (der[1] & 0x80)) i += der[1] & 0x7F;
        for (int k = 0; k < 2 && i + 2 <= len; k++) {
            size_t n = der[i + 1];
            std::string v(reinterpret_cast<const char*>(der + i + 2), n);
            while (v.size() > 32 && v[0] == '\0') v.erase(0, 1);
            out += std::string(32 - v.size(), '\0') + v;
            i += 2 + n;
        }
        return out;
    }

    std::string sign(const std::string& payload) {
        std::string body = b64url(payload);
        unsigned char hash[32], sig[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
        size_t len = 0;
        mbedtls_sha256(reinterpret_cast<const unsigned char*>(body.data()), body.size(), hash, 0);
        mbedtls_pk_sign(&pk, MBEDTLS_MD_SHA256, hash, 32, sig, sizeof(sig), &len, mbedtls_ctr_drbg_random, &drbg);
        return body + "." + b64url(p1363(sig, len));
    }
};

/// A payload valid now (the client uses the real clock).
static std::string live_payload(json extra) {
    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    json base = {{"issuedAt", format_time(now - 60000)}, {"refreshAfter", format_time(now + 86400000LL)},
                 {"offlineUntil", format_time(now + 30LL * 86400000LL)}};
    for (auto it = extra.begin(); it != extra.end(); ++it) base[it.key()] = it.value();
    return payload_json(base);
}

struct Call {
    std::string url;
    json body;
};

static bool is_client_time(const json& v) {
    return v.is_string() && std::regex_match(v.get<std::string>(), std::regex(R"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"));
}

static bool ends_with(const std::string& s, const std::string& tail) { return s.size() >= tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0; }

static void client() {
    Signer signer;
    std::vector<Call> calls;
    std::vector<HttpResponse> replies;
    auto dir = std::filesystem::temp_directory_path() /
               ("licenserail-rules-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    auto token_reply = [&](json extra) { return HttpResponse{200, json{{"token", signer.sign(live_payload(std::move(extra)))}}.dump()}; };
    Options o;
    o.server_url = "https://licensing.test/";
    o.vendor = "ten_x";
    o.product = "app";
    o.public_key_pem = "Anahtar: \xC7" "a\xF0" "atay\n" + signer.pem;
    o.app_version = "1.2.0";
    o.storage_dir = dir.string();
    o.fingerprint = Fingerprint{"m", "d", "h", "b", "linux"};
    o.key_id = "key_1";
    o.virtual_machine = true;
    o.transport = [&](const std::string& url, const std::string& body, int) {
        calls.push_back({url, json::parse(body)});
        HttpResponse r = replies.empty() ? HttpResponse{500, R"({"code":"error","message":"no reply"})"} : replies.front();
        if (!replies.empty()) replies.erase(replies.begin());
        return r;
    };
    Client c(o);

    replies.push_back({403, R"({"code":"virtual_machine_not_allowed","message":"No trials on virtual machines."})"});
    auto t = c.start_trial();
    check(!t.success && t.error_code == "virtual_machine_not_allowed", "trial refusal surfaced");
    const json& tb = calls.back().body;
    check(calls.back().url == "https://licensing.test/api/client/v2/trial", "trial url");
    check(tb["keyId"] == "key_1" && tb["product"] == "app" && tb["appVersion"] == "1.2.0" && tb["fingerprint"].is_object() && tb["machineName"].is_string(),
          "trial body");
    check(tb["virtualMachine"] == true && is_client_time(tb["clientTime"]), "trial virtualMachine/clientTime");

    replies.push_back({403, R"({"code":"device_banned","message":"This device may not use the license."})"});
    auto a = c.activate("LR-TEST");
    check(!a.success && a.error_code == "device_banned", "device_banned surfaced");
    check(calls.back().body["virtualMachine"] == true && is_client_time(calls.back().body["clientTime"]), "activate virtualMachine/clientTime");
    // A comment around the key that isn't UTF-8 (options above) must not break the request.
    check(calls.back().body["publicKey"].is_string() && calls.back().body["publicKey"].get<std::string>().size() == 124, "activate publicKey");

    // No license / an unverifiable one: refused locally.
    size_t n = calls.size();
    check(c.borrow(2).error_code == "no_license" && c.consume().error_code == "no_license" && calls.size() == n, "no license: no_license, no request");
    std::filesystem::create_directories(dir);
    std::ofstream(dir / "license.lic") << "e30.e30";
    check(c.borrow(2).error_code == "borrow_not_allowed" && calls.size() == n, "unverifiable token: borrow refused locally");

    // Use counting (floating license).
    replies.push_back(token_reply({{"floating", true}}));
    check(c.activate("LR-TEST").success, "floating activated");
    replies.push_back({200, R"({"uses":3,"maxUses":10})"});
    auto u = c.consume(3);
    check(u.success && u.uses == 3 && u.max_uses == 10, "consume result");
    check(ends_with(calls.back().url, "/api/client/v2/use") && calls.back().body["count"] == 3 && calls.back().body["token"].is_string(), "use body");
    replies.push_back({403, R"({"code":"use_limit_reached","message":"All uses of this license are used up."})"});
    auto full = c.consume();
    check(!full.success && full.error_code == "use_limit_reached" && calls.back().body["count"] == 1 && c.evaluate_local().license, "use_limit_reached keeps the license");

    replies.push_back({400, R"({"code":"borrow_not_allowed","message":"Up to 4 hours."})"});
    auto b = c.borrow(8);
    const json& bb = calls.back().body;
    check(!b.success && b.error_code == "borrow_not_allowed", "borrow_not_allowed surfaced");
    check(ends_with(calls.back().url, "/api/client/v2/floating/borrow") && bb["hours"] == 8 && bb["appVersion"] == "1.2.0" && is_client_time(bb["clientTime"]),
          "borrow body");
    check(std::filesystem::exists(dir / "license.lic"), "borrow refusal keeps the license");
    n = calls.size();
    check(c.borrow(0).error_code == "bad_request" && c.borrow(-2).error_code == "bad_request" && c.consume(0).error_code == "bad_request" &&
              c.consume(-1).error_code == "bad_request" && calls.size() == n,
          "borrow(hours < 1), consume(count < 1): bad_request, no request");

    replies.push_back({403, R"({"code":"clock_offset","message":"Wrong clock."})"});
    c.refresh();
    check(ends_with(calls.back().url, "/api/client/v2/floating/heartbeat") && is_client_time(calls.back().body["clientTime"]), "heartbeat clientTime");
    check(c.last_error_code() == "clock_offset" && std::filesystem::exists(dir / "license.lic"), "clock_offset keeps the license");

    // return_borrow = release of the floating seat; revoking codes from use/borrow remove the license.
    replies.push_back({204, ""});
    check(c.return_borrow().success && ends_with(calls.back().url, "/api/client/v2/floating/release") && !std::filesystem::exists(dir / "license.lic"),
          "return_borrow releases the floating seat");
    replies.push_back(token_reply({{"floating", true}}));
    c.activate("LR-TEST");
    replies.push_back({403, R"({"code":"license_revoked","message":"Revoked."})"});
    check(c.consume().error_code == "license_revoked" && !std::filesystem::exists(dir / "license.lic"), "consume: a revoking code removes the license");
    replies.push_back(token_reply({{"floating", true}}));
    c.activate("LR-TEST");
    replies.push_back({403, R"({"code":"license_suspended","message":"Suspended."})"});
    check(c.borrow(2).error_code == "license_suspended" && std::filesystem::exists(dir / "license.lic"), "borrow: a suspension keeps the license (it is temporary)");

    Options off = o;
    off.virtual_machine.reset();
    off.detect_virtual_machine = false;
    Client d(off);
    replies.push_back({403, R"({"code":"license_locked","message":"Locked."})"});
    auto locked = d.activate("LR-TEST");
    check(locked.error_code == "license_locked" && !calls.back().body.contains("virtualMachine") && !d.virtual_machine(), "detection off");

    // A keyed license of kind "trial" (no trial flag) is an ordinary license: it refreshes and deactivates on the server.
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    Options ko = off;
    ko.refresh_on_startup = true;
    Client k(ko);
    replies.push_back(token_reply({{"kind", "trial"}}));
    check(k.activate("LR-TRIAL").success && k.license() && !k.license()->is_trial(), "keyed trial: activated, not a keyless trial");
#ifndef _WIN32
    using perms = std::filesystem::perms;
    check((std::filesystem::status(dir).permissions() & perms::all) == perms::owner_all
              && (std::filesystem::status(dir / "license.lic").permissions() & perms::all) == (perms::owner_read | perms::owner_write),
          "the folder is 0700 and license.lic 0600 (26007-312)");
#endif
    replies.push_back(token_reply({{"kind", "trial"}}));
    n = calls.size();
    check(k.check().valid() && calls.size() == n + 1 && ends_with(calls.back().url, "/api/client/v2/refresh"), "keyed trial: check() refreshes");
    replies.push_back({403, R"({"code":"license_suspended","message":"Suspended."})"});
    k.refresh();
    check(std::filesystem::exists(dir / "license.lic") && k.last_error_code() == "license_suspended", "keyed trial: refresh picks up a suspension and keeps the license");
    replies.push_back(token_reply({{"kind", "trial"}}));
    k.activate("LR-TRIAL");
    replies.push_back({204, ""});
    n = calls.size();
    check(k.deactivate().success && calls.size() == n + 1 && ends_with(calls.back().url, "/api/client/v2/deactivate") &&
              !std::filesystem::exists(dir / "license.lic"),
          "keyed trial: deactivate frees the seat on the server");
    // A keyless trial (trial: true) is removed locally only and never refreshed.
    replies.push_back(token_reply({{"kind", "trial"}, {"trial", true}}));
    k.activate("LR-TRIAL");
    n = calls.size();
    check(k.check().valid() && calls.size() == n, "keyless trial: check() never refreshes");
    replies.push_back({403, R"({"code":"invalid_token","message":"Not an activation."})"});
    check(k.refresh() && calls.size() == n && std::filesystem::exists(dir / "license.lic") && k.last_error_code().empty(),
          "keyless trial: refresh() sends nothing and keeps the trial");
    replies.clear();
    check(k.consume().error_code == "bad_request" && k.borrow(2).error_code == "bad_request" && k.return_borrow().error_code == "borrow_not_allowed" &&
              calls.size() == n && std::filesystem::exists(dir / "license.lic"),
          "keyless trial: consume/borrow bad_request, return_borrow refused, no request");
    check(k.deactivate().success && calls.size() == n && !std::filesystem::exists(dir / "license.lic"), "keyless trial: deactivate is local");
    replies.push_back(token_reply(json::object()));
    k.activate("LR-TEST");
    n = calls.size();
    check(k.return_borrow().error_code == "borrow_not_allowed" && calls.size() == n && std::filesystem::exists(dir / "license.lic"),
          "return_borrow on a node-locked license: refused, no request");

    // An app update refused offline (AppVersionNotAllowed, e.g. a maintain license capped at the version it ran): check() refreshes
    // online at once, though the refresh isn't due yet.
    std::filesystem::remove_all(dir, ec);
    Options vo = off;
    vo.app_version = "1.2";
    Client v12(vo);
    replies.push_back(token_reply({{"maxAppVersion", "1.2"}}));
    check(v12.activate("LR-TEST").success, "maintain: activated at 1.2");
    vo.app_version = "1.3";
    Client v13(vo);
    check(v13.evaluate_local().status == Status::AppVersionNotAllowed, "maintain: 1.3 refused offline");
    replies.push_back(token_reply({{"maxAppVersion", "1.3"}}));
    n = calls.size();
    check(v13.check().valid() && calls.size() == n + 1 && ends_with(calls.back().url, "/api/client/v2/refresh"),
          "AppVersionNotAllowed: check() refreshes at once and gets the new cap");

    // license_expired keeps the license (the device stays activated); check() reports Expired, asks again, and a renewal is picked up.
    std::filesystem::remove_all(dir, ec);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const HttpResponse expired_reply{403, R"({"code":"license_expired","message":"The license has expired."})"};
    Client e(off);
    replies.push_back(token_reply({{"expiresAt", format_time(ms - 3600000LL)}, {"refreshAfter", format_time(ms - 7200000LL)}}));
    e.activate("LR-TEST");  // stored, already expired offline
    replies.push_back(expired_reply);
    n = calls.size();
    CheckResult er = e.check();
    check(calls.size() == n + 1 && ends_with(calls.back().url, "/api/client/v2/refresh"), "license_expired: an expired token is still refreshed");
    check(er.status == Status::Expired && er.license && std::filesystem::exists(dir / "license.lic") && e.last_error_code() == "license_expired" &&
              e.last_server_message() == "The license has expired.",
          "license_expired: the license is kept and reported Expired");
    check(e.check().status == Status::Expired && calls.size() == n + 1, "license_expired: a second check() within the hour sends nothing");
    e.backdate_expired_refusal(Client::kExpiredRetryMs + 60000);
    replies.push_back(expired_reply);
    check(e.check().status == Status::Expired && calls.size() == n + 2, "license_expired: after the hour check() asks again");
    replies.push_back(expired_reply);
    e.refresh();
    check(calls.size() == n + 3, "license_expired: an explicit refresh() is never held back");
    e.backdate_expired_refusal(Client::kExpiredRetryMs + 60000);
    replies.push_back(token_reply({{"expiresAt", format_time(ms + 365LL * 86400000LL)}}));
    check(e.check().valid() && calls.size() == n + 4, "license_expired: a renewal is picked up by the next check, without the key");
    // A token still valid locally is Expired once the server says so, and retried.
    replies.push_back(token_reply({{"refreshAfter", format_time(ms - 3600000LL)}}));
    check(e.activate("LR-TEST").success, "license_expired: due token activated");
    replies.push_back(expired_reply);
    check(e.check().status == Status::Expired && e.evaluate_local().status == Status::Expired && std::filesystem::exists(dir / "license.lic"),
          "license_expired on a locally valid token: Expired, kept");
    n = calls.size();
    check(e.check().status == Status::Expired && calls.size() == n, "license_expired: the next check within the hour sends nothing");
    replies.push_back(token_reply(json::object()));
    check(e.refresh() && e.check().valid(), "license_expired: a later successful refresh makes it valid");
    replies.push_back(expired_reply);
    check(e.consume().error_code == "license_expired" && std::filesystem::exists(dir / "license.lic") && e.evaluate_local().status == Status::Expired,
          "consume: license_expired keeps the license");
    // A check() that can't reach the server: last_error_code() is "network" and the result is the local one; a success clears it.
    replies.push_back(token_reply({{"refreshAfter", format_time(ms - 3600000LL)}}));
    check(e.activate("LR-TEST").success, "network: due token activated");
    replies.push_back(HttpResponse{});  // status 0: not reached
    check(e.check().valid() && e.last_error_code() == "network", "network: check() reports it; the result is unchanged");
    replies.push_back(token_reply(json::object()));
    check(e.refresh() && e.last_error_code().empty(), "network: a successful refresh clears it");
    // A suspension comes as a signed token, not an error: it is named in last_error_code/last_server_message; resumed, both cleared.
    replies.push_back(token_reply({{"suspended", true}}));
    e.refresh();
    check(e.evaluate_local().status == Status::Suspended && e.last_error_code() == "license_suspended" &&
              e.last_server_message() == error_message("license_suspended"),
          "suspended: status, code and message");
    // A field of its own: an identical token would be the one consume() above was refused for (license_expired), so Expired.
    replies.push_back(token_reply({{"customer", "Resumed"}}));
    check(e.refresh() && e.evaluate_local().valid() && e.last_error_code().empty() && e.last_server_message().empty(), "resumed: valid, both cleared");
    // license_expired survives a restart: the refused token is still locally valid, and a new process used to report it Valid
    // again until refreshAfter.
    std::filesystem::remove_all(dir, ec);
    {
        Client first(off);
        replies.push_back(token_reply({{"refreshAfter", format_time(ms - 3600000LL)}}));
        first.activate("LR-TEST");
        replies.push_back(expired_reply);
        check(first.check().status == Status::Expired, "restart: license_expired -> Expired");
    }
    Client restarted(off);
    n = calls.size();
    check(restarted.evaluate_local().status == Status::Expired, "restart: the new process is Expired offline");
    check(restarted.check().status == Status::Expired && calls.size() == n, "restart: no request within the hour from the new process");
    restarted.backdate_expired_refusal(Client::kExpiredRetryMs + 60000);
    replies.push_back(expired_reply);
    check(restarted.check().status == Status::Expired && calls.size() == n + 1, "restart: asked again after the hour");
    restarted.backdate_expired_refusal(Client::kExpiredRetryMs + 60000);
    replies.push_back(token_reply(json::object()));
    check(restarted.check().valid(), "restart: a renewal token ends it");
    check(Client(off).evaluate_local().valid(), "restart: a later process is Valid with the renewed token");
    std::filesystem::remove_all(dir, ec);
}

/// Virtual machine detection never starts at construction; the warm-up starts it in the background and returns at once.
static void warm_up() {
    check(!virtual_machine_detection_started(), "no probe started by constructors, fixed answers or detection off");
    Signer signer;
    Options o;
    o.server_url = "https://licensing.test/";
    o.vendor = "ten_x";
    o.product = "app";
    o.public_key_pem = signer.pem;
    o.storage_dir = (std::filesystem::temp_directory_path() / "licenserail-warm-up").string();
    o.fingerprint = Fingerprint{"m", "d", "h", "b", "linux"};
    o.virtual_machine = false;
    Client fixed(o);
    fixed.warm_up_virtual_machine_detection();
    o.virtual_machine.reset();
    o.detect_virtual_machine = false;
    Client off(o);
    off.warm_up_virtual_machine_detection();
    licenserail_client* c = licenserail_create("http://127.0.0.1:9", "ten_x", "app", signer.pem.c_str(), "1.0", o.storage_dir.c_str());
    licenserail_set_virtual_machine(c, 0);
    licenserail_warm_up_virtual_machine_detection(c);
    check(!virtual_machine_detection_started(), "warm-up: no-op when detection is off or the answer is set");
    o.detect_virtual_machine = true;
    Client on(o);
    check(!virtual_machine_detection_started(), "constructor with detection on: no probe yet");
    auto t0 = std::chrono::steady_clock::now();
    on.warm_up_virtual_machine_detection();
    on.warm_up_virtual_machine_detection();
    licenserail_client* c2 = licenserail_create("http://127.0.0.1:9", "ten_x", "app", signer.pem.c_str(), "1.0", o.storage_dir.c_str());
    licenserail_warm_up_virtual_machine_detection(c2);
    check(virtual_machine_detection_started() && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(1),
          "warm-up starts the probe in the background and returns at once");
    auto v = on.virtual_machine();
    check(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(7) && v == detect_virtual_machine(), "virtual_machine() gets the probe's answer");
    licenserail_destroy(c);
    licenserail_destroy(c2);
}

/// Canned command output and files (every platform's); records every command run and file read.
struct FakeSources {
    std::vector<std::string> touched;

    /// The first command or file only the disk or board id needs; empty when none was touched.
    std::string disk_or_board_touched() const {
        static const std::vector<std::string> disk_or_board = {"cmd /c vol", "powershell", "diskutil", "blkid", "/proc/self/mountinfo",
                                                               "/sys/class/dmi/id/product_uuid"};
        for (const auto& t : touched)
            for (const auto& d : disk_or_board)
                if (t.rfind(d, 0) == 0) return t;
        return "";
    }

    detail::FingerprintSources sources() {
        detail::FingerprintSources s;
        s.run = [this](const std::string& command) -> std::string {
            touched.push_back(command);
            if (command.rfind("reg ", 0) == 0) return "    MachineGuid    REG_SZ    abc-123";
            if (command.rfind("cmd /c vol", 0) == 0) return " Volume Serial Number is ABCD-1234";
            if (command.rfind("powershell", 0) == 0) return "4C4C4544-0031-3510-8052-B4C04F333232";
            if (command.rfind("ioreg", 0) == 0) return "\"IOPlatformSerialNumber\" = \"C02X\"\n\"IOPlatformUUID\" = \"4C4C4544-0031-3510-8052-B4C04F333232\"";
            if (command.rfind("diskutil", 0) == 0) return "Volume UUID: 1234ABCD-0000-1111-2222-333344445555";
            if (command.rfind("scutil", 0) == 0) return "mac";
            return "";
        };
        s.read_file = [this](const std::string& path) -> std::optional<std::string> {
            touched.push_back(path);
            if (path == "/etc/machine-id") return "mid";
            if (path == "/etc/hostname") return "host-1";
            if (path == "/proc/self/mountinfo") return "36 35 98:0 / / rw - ext4 /dev/sda1 rw";
            if (path == "/sys/class/dmi/id/product_uuid") return "4C4C4544-0031-3510-8052-B4C04F333232";
            return std::nullopt;
        };
        s.blkid = [this](const std::string& device) -> std::optional<std::string> {
            touched.push_back("blkid " + device);
            return "1234abcd-0000";
        };
        s.env = [](const std::string& name) -> std::optional<std::string> {
            if (name == "COMPUTERNAME") return "host-1";
            return std::nullopt;
        };
        return s;
    }
};

/// send_machine_name, include_disk_id and include_board_id (all default true).
static void privacy_options() {
    Options defaults;
    check(defaults.send_machine_name && defaults.include_disk_id && defaults.include_board_id, "privacy options default on");
    std::vector<json> bodies;
    Options o;
    o.server_url = "https://licensing.test";
    o.vendor = "ten_x";
    o.product = "app";
    o.public_key_pem = Signer().pem;
    o.storage_dir = (std::filesystem::temp_directory_path() /
                     ("licenserail-privacy-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))).string();
    o.fingerprint = Fingerprint{"m", "d", "h", "b", "linux"};
    o.key_id = "key_1";
    o.detect_virtual_machine = false;
    o.transport = [&](const std::string&, const std::string& body, int) {
        bodies.push_back(json::parse(body));
        return HttpResponse{403, R"({"code":"device_banned","message":"No."})"};
    };
    Client on(o);
    on.activate("LR-TEST");
    check(bodies.back()["machineName"] == "Device", "default: Device when no name is passed");

    o.send_machine_name = false;
    Client off(o);
    off.activate("LR-TEST");
    check(!bodies.back().contains("machineName"), "send_machine_name off: no machineName in activate");
    off.start_trial();
    check(!bodies.back().contains("machineName"), "send_machine_name off: no machineName in trial");
    off.activate("LR-TEST", "Desk");
    check(bodies.back()["machineName"] == "Desk", "send_machine_name off: a name passed per call is sent");
    Options named = o;
    named.machine_name = "PC";
    Client n(named);
    n.start_trial();
    check(bodies.back()["machineName"] == "PC", "send_machine_name off: Options::machine_name is sent");
    Client later(o);
    later.set_send_machine_name(true);
    later.activate("LR-TEST");
    check(bodies.back()["machineName"] == "Device", "set_send_machine_name (C ABI) turns it back on");

    // A custom fingerprint is sent as it is: include_* change nothing.
    o.include_disk_id = o.include_board_id = false;
    Client custom(o);
    custom.activate("LR-TEST", "Desk");
    check(bodies.back()["fingerprint"]["diskId"] == "d" && bodies.back()["fingerprint"]["boardId"] == "b", "include_* off: custom fingerprint unchanged");

    // Collection (this platform's branch, with fake commands and files): excluded parts are the placeholder and nothing is run or
    // read just for them; the defaults read every part.
    {
        FakeSources fake_all, fake_none, fake_disk, fake_board;
        Fingerprint all = detail::collect_fingerprint_from(fake_all.sources(), "ten_x", "app", true, true);
        check(all.disk_id != kUnavailable && all.board_id != kUnavailable, "defaults read disk and board ids");
        Fingerprint none = detail::collect_fingerprint_from(fake_none.sources(), "ten_x", "app", false, false);
        check(none.disk_id == kUnavailable && none.board_id == kUnavailable, "include_disk_id/include_board_id off: placeholder");
        check(none.machine_id == all.machine_id && none.host_name == all.host_name, "machine id and host name still read");
        check(fake_none.disk_or_board_touched().empty(), "include_* off: nothing read for disk or board (" + fake_none.disk_or_board_touched() + ")");
        Fingerprint no_disk = detail::collect_fingerprint_from(fake_disk.sources(), "ten_x", "app", false, true);
        Fingerprint no_board = detail::collect_fingerprint_from(fake_board.sources(), "ten_x", "app", true, false);
        check(no_disk.disk_id == kUnavailable && no_disk.board_id == all.board_id, "disk only left out");
        check(no_board.board_id == kUnavailable && no_board.disk_id == all.disk_id, "board only left out");
    }

    // The client passes include_disk_id / include_board_id to collection (no custom fingerprint).
    {
        FakeSources fake;
        detail::set_fingerprint_sources(fake.sources());
        Options bare = o;
        bare.fingerprint.reset();
        bare.include_disk_id = bare.include_board_id = false;
        Client c(bare);
        c.activate("LR-TEST", "Desk");
        check(bodies.back()["fingerprint"]["diskId"] == kUnavailable && bodies.back()["fingerprint"]["boardId"] == kUnavailable &&
                  bodies.back()["fingerprint"]["machineId"] != kUnavailable, "client: include_* off reach collection");
        check(fake.disk_or_board_touched().empty(), "client: nothing read for disk or board (" + fake.disk_or_board_touched() + ")");
        FakeSources fake_on;
        detail::set_fingerprint_sources(fake_on.sources());
        bare.include_disk_id = bare.include_board_id = true;
        Client on_client(bare);
        on_client.activate("LR-TEST", "Desk");
        check(bodies.back()["fingerprint"]["diskId"] != kUnavailable && bodies.back()["fingerprint"]["boardId"] != kUnavailable,
              "client: defaults collect disk and board");
        detail::set_fingerprint_sources(std::nullopt);
    }
    std::error_code ec;
    std::filesystem::remove_all(o.storage_dir, ec);
}

/// The C ABI sets licenserail_last_error_code on check and refresh refusals too (no server here: the transport is the default).
static void c_api() {
    auto dir = std::filesystem::temp_directory_path() /
               ("licenserail-capi-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Signer signer;
    licenserail_client* c = licenserail_create("http://127.0.0.1:9", "ten_x", "app", signer.pem.c_str(), "1.0", dir.string().c_str());
    check(c != nullptr, "c api create");
    licenserail_set_virtual_machine(c, -1);
    // The privacy setters (their effect is tested through Client in privacy_options); NULL is ignored.
    licenserail_set_send_machine_name(nullptr, 0);
    licenserail_set_include_disk_id(nullptr, 0);
    licenserail_set_include_board_id(nullptr, 0);
    licenserail_set_send_machine_name(c, 0);
    licenserail_set_include_disk_id(c, 0);
    licenserail_set_include_board_id(c, 0);
    {
        // The setters reach collection: the activation (refused: no server) collects without reading disk or board.
        FakeSources fake;
        detail::set_fingerprint_sources(fake.sources());
        licenserail_activate(c, "LR-TEST");
        check(!fake.touched.empty() && fake.disk_or_board_touched().empty(),
              "c api include_* 0: nothing read for disk or board (" + fake.disk_or_board_touched() + ")");
        detail::set_fingerprint_sources(std::nullopt);
    }
    check(licenserail_refresh(c) == 0 && std::string(licenserail_last_error_code(c)) == "no_license", "c api refresh without a license: no_license");
    check(licenserail_check(c) == LICENSERAIL_MISSING && std::string(licenserail_last_error_code(c)).empty(), "c api check missing: no refresh, no code");
    std::filesystem::create_directories(dir);
    std::ofstream(dir / "license.lic") << "e30.e30";
    // Nothing listens on port 9 (and without libcurl there is no transport): the refresh fails with "network".
    check(licenserail_refresh(c) == 0 && std::string(licenserail_last_error_code(c)) == "network", "c api refresh offline: network");
    // check() replaces the stale code with its own result (no refresh for an invalid signature: "").
    check(licenserail_check(c) == LICENSERAIL_INVALID_SIGNATURE && std::string(licenserail_last_error_code(c)).empty(), "c api check sets the error code");
    check(licenserail_return_borrow(c) == 0 && std::string(licenserail_last_error_code(c)) == "borrow_not_allowed", "c api return_borrow: not floating");
    check(licenserail_license_expires_at(c) == 0, "c api license_expires_at: none");
    std::filesystem::remove(dir / "license.lic");
    check(licenserail_return_borrow(c) == 1, "c api return_borrow without a license");
    licenserail_destroy(c);
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// Every server code and client code has exactly the shared English text (test-vectors/error-messages.json), and nothing else.
static void error_messages_table(const std::string& dir) {
    std::ifstream f(dir + "/error-messages.json");
    json v = json::parse(f);
    check(v["serverCodes"].size() == 33, "33 server codes");
    std::map<std::string, std::string> expected;
    for (auto& [c, m] : v["serverCodes"].items()) expected[c] = m.get<std::string>();
    for (auto& [c, m] : v["clientCodes"].items()) expected[c] = m.get<std::string>();
    std::map<std::string, std::string> actual(error_messages().begin(), error_messages().end());
    check(actual.size() == error_messages().size(), "no duplicate codes");
    check(actual == expected, "table equals error-messages.json");
    for (auto& [c, m] : expected) check(error_message(c) == m && error_message(c, "") == m, "message for " + c);
    check(error_message("license_expired", "From the server.") == "From the server.", "server message wins");
    check(error_message("something_new") == v["unknownMessage"].get<std::string>(), "unknown code");
}

int main(int argc, char** argv) {
    std::string dir = argc > 1 ? argv[1] : "../test-vectors";
    detection();
    versions();
    vectors(dir);
    error_messages_table(dir);
    tokens();
    client();
    privacy_options();
    c_api();
    warm_up();
    std::cout << (failures == 0 ? "All " + std::to_string(checks) + " rule checks passed.\n"
                                : std::to_string(failures) + " of " + std::to_string(checks) + " rule check(s) failed.\n");
    return failures == 0 ? 0 : 1;
}
