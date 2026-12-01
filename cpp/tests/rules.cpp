// License rules (docs/saas/license-rules.md): virtual machine detection parsing, app versions, new token fields, and the request
// bodies of trial, activate, borrow, use and refresh through a mock transport.
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <regex>
#include <string>
#include <vector>

#include "licenserail/client.hpp"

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
    check(vm::from_windows("Microsoft Corporation\nVirtual Machine\n"), "windows hyper-v");
    check(!vm::from_windows("Microsoft Corporation\nSurface Laptop 5\n"), "windows surface");
    check(!vm::from_windows("Dell Inc.\nXPS 15 9520\n"), "windows dell");
    check(vm::from_windows("QEMU\nStandard PC (Q35 + ICH9, 2009)"), "windows qemu");
    check(!vm::from_windows(""), "windows empty");
    check(vm::is_virtual_hardware("Amazon EC2", "m5.large"), "amazon");
    check(vm::is_virtual_hardware("Google", "Google Compute Engine"), "google");
    check(vm::is_virtual_hardware("Xen", "HVM domU"), "xen");
    check(vm::is_virtual_hardware("Parallels International GmbH.", "Parallels ARM Virtual Machine"), "parallels");
    check(!vm::is_virtual_hardware("LENOVO", "20XW0026GE"), "lenovo");
    std::string host = "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu vme de pse tsc msr pae\n";
    std::string guest = "processor\t: 0\nflags\t\t: fpu vme de pse tsc hypervisor lahf_lm\n";
    check(!vm::has_hypervisor_flag(host), "cpuinfo host");
    check(vm::has_hypervisor_flag(guest), "cpuinfo hypervisor");
    check(!vm::has_hypervisor_flag("flags : fpu hypervisorx\n"), "cpuinfo partial word");
    check(vm::is_container(true, ""), "dockerenv");
    check(vm::is_container(false, "12:memory:/docker/3f1a2b\n"), "cgroup docker");
    check(vm::is_container(false, "1:name=systemd:/kubepods/burstable/pod1\n"), "cgroup kubepods");
    check(!vm::is_container(false, "0::/init.scope\n"), "cgroup host");
    check(vm::from_linux("QEMU", "Standard PC (i440FX + PIIX, 1996)", host, false, "0::/"), "linux qemu");
    check(!vm::from_linux("Dell Inc.", "OptiPlex 7090", host, false, "0::/init.scope"), "linux host");
    check(vm::from_linux("", "", guest, false, ""), "linux hypervisor flag only");
    check(vm::from_sysctl("1\n") && !vm::from_sysctl("0\n") && vm::from_sysctl("kern.hv_vmm_present: 1") && !vm::from_sysctl(""), "sysctl");
}

static void versions() {
    check(compare_versions("1.10.2", "1.9") > 0, "1.10.2 > 1.9");
    check(compare_versions("2.0", "2.0.0") == 0, "2.0 == 2.0.0");
    check(compare_versions("v2.1", "2.1.0-beta") == 0, "v2.1 == 2.1.0-beta");
    check(compare_versions("2.0.1", "2.1") < 0, "2.0.1 < 2.1");
    check(is_version("3.4") && !is_version("beta") && !is_version(""), "is_version");
    check(app_version_allowed("2.0", "2.0.0") && !app_version_allowed("2.0", "2.0.1") && app_version_allowed("2.0", "") && app_version_allowed("", "9.9"),
          "app_version_allowed");
    check(format_time(*parse_time("2026-12-01T10:20:30.456+00:00")) == "2026-12-01T10:20:30Z", "format_time");
    check(format_time(0) == "1970-01-01T00:00:00Z", "format_time epoch");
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
    check(trial && trial->is_trial(), "trial");
}

struct Call {
    std::string url;
    json body;
};

static bool is_client_time(const json& v) {
    return v.is_string() && std::regex_match(v.get<std::string>(), std::regex(R"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"));
}

static void client() {
    std::vector<Call> calls;
    std::vector<HttpResponse> replies;
    auto dir = std::filesystem::temp_directory_path() /
               ("licenserail-rules-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Options o;
    o.server_url = "https://licensing.test/";
    o.vendor = "ten_x";
    o.product = "app";
    o.public_key_pem = "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n";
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

    std::filesystem::create_directories(dir);
    std::ofstream(dir / "license.lic") << "e30.e30";
    replies.push_back({200, R"({"uses":3,"maxUses":10})"});
    auto u = c.consume(3);
    check(u.success && u.uses == 3 && u.max_uses == 10, "consume result");
    check(calls.back().url.find("/api/client/v2/use") != std::string::npos && calls.back().body["count"] == 3 && calls.back().body["token"] == "e30.e30",
          "use body");
    replies.push_back({403, R"({"code":"use_limit_reached","message":"All uses of this license are used up."})"});
    auto full = c.consume();
    check(!full.success && full.error_code == "use_limit_reached" && calls.back().body["count"] == 1, "use_limit_reached surfaced");

    replies.push_back({400, R"({"code":"borrow_not_allowed","message":"Up to 4 hours."})"});
    auto b = c.borrow(8);
    const json& bb = calls.back().body;
    check(!b.success && b.error_code == "borrow_not_allowed", "borrow_not_allowed surfaced");
    check(calls.back().url.find("/api/client/v2/floating/borrow") != std::string::npos && bb["hours"] == 8 && bb["appVersion"] == "1.2.0" &&
              is_client_time(bb["clientTime"]),
          "borrow body");
    check(std::filesystem::exists(dir / "license.lic"), "borrow refusal keeps the license");

    replies.push_back({403, R"({"code":"clock_offset","message":"Wrong clock."})"});
    c.refresh();
    check(calls.back().url.find("/api/client/v2/refresh") != std::string::npos && is_client_time(calls.back().body["clientTime"]), "refresh clientTime");
    check(c.last_error_code() == "clock_offset" && std::filesystem::exists(dir / "license.lic"), "clock_offset keeps the license");

    Options off = o;
    off.virtual_machine.reset();
    off.detect_virtual_machine = false;
    Client d(off);
    replies.push_back({403, R"({"code":"license_locked","message":"Locked."})"});
    auto locked = d.activate("LR-TEST");
    check(locked.error_code == "license_locked" && !calls.back().body.contains("virtualMachine") && !d.virtual_machine(), "detection off");

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

int main() {
    detection();
    versions();
    tokens();
    client();
    std::cout << (failures == 0 ? "All " + std::to_string(checks) + " rule checks passed.\n"
                                : std::to_string(failures) + " of " + std::to_string(checks) + " rule check(s) failed.\n");
    return failures == 0 ? 0 : 1;
}
