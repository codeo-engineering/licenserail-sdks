// LicenseRail client for native apps and plugins (C++17). Needs only the public key; never ship an API key.
#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "licenserail/core.hpp"

namespace licenserail {

/// HTTP POST of a JSON body; returns {status code, response body}. Status 0 = network failure.
struct HttpResponse {
    int status = 0;
    std::string body;
};
using Transport = std::function<HttpResponse(const std::string& url, const std::string& json_body, int timeout_seconds)>;

struct Options {
    std::string server_url;
    /// Your organization ID from the dashboard (ten_...; part of every device identity).
    std::string vendor;
    std::string product;
    std::string public_key_pem;
    std::string app_version;
    std::string storage_dir;  // default: per-user folder
    bool refresh_on_startup = false;
    int timeout_seconds = 10;
    std::string machine_name;
    std::optional<Fingerprint> fingerprint;  // default: collected from the OS
    Transport transport;                     // default: libcurl (when built with LICENSERAIL_WITH_CURL)
    /// The environment's signing key id (public; from the dashboard or `licenserail init`); needed by start_trial().
    std::string key_id;
    /// Sent as virtualMachine with activations, checkouts and trials instead of detecting it.
    std::optional<bool> virtual_machine;
    /// false: no detection and no virtualMachine field (the server treats it as not checked).
    bool detect_virtual_machine = true;
};

struct ActivationResult {
    bool success = false;
    std::string error_code;
    std::string message;
};

/// consume(): the license's use counter after the use (0 when the server wasn't reached or refused).
struct UseResult {
    bool success = false;
    int uses = 0, max_uses = 0;
    std::string error_code;
    std::string message;
};

struct CheckResult {
    Status status = Status::Missing;
    std::optional<Payload> license;
    bool valid() const { return status == Status::Valid; }
};

/// Hashed device fingerprint (Windows, macOS, Linux).
Fingerprint collect_fingerprint(const std::string& vendor, const std::string& product);

/// Best effort, no admin rights: Windows Win32_ComputerSystem manufacturer/model (PowerShell without a console window, killed after
/// 5 s), Linux DMI vendor/product, the cpuinfo hypervisor flag and container markers (WSL is not virtual), macOS kern.hv_vmm_present.
/// Runs once per process on its own thread (Client starts it); empty when it fails or times out. See the vm:: parsers in core.hpp.
std::optional<bool> detect_virtual_machine();

class Client {
public:
    explicit Client(Options options);

    /// Call on startup: evaluates offline, refreshes online when due or when only the server can clear the state.
    CheckResult check();
    CheckResult evaluate_local();
    ActivationResult activate(const std::string& license_key, const std::string& machine_name = "");
    ActivationResult deactivate();
    /// Fresh token now (floating: a heartbeat; call every lease/2 while running). On failure last_error_code() says why (the
    /// server's code, "network" or "no_license").
    bool refresh(const std::vector<std::string>& anomalies = {});
    /// Starts (or gets back) this device's keyless trial; key_id empty = Options::key_id. Stored and checked like a license
    /// (Payload::is_trial(), the token's trial: true), valid until expires_at and never refreshed. A keyed license of kind "trial"
    /// refreshes and deactivates like any license.
    ActivationResult start_trial(const std::string& key_id = "");
    /// Floating: keeps this device's seat for offline use for `hours` (Payload::borrowed_until_ms); deactivate() returns it early.
    /// Refused locally without a license (no_license) or without a valid floating one (borrow_not_allowed); server refusals keep the
    /// license unless the code revokes it.
    ActivationResult borrow(int hours);
    /// Licenses with a use limit: counts `count` uses on the server; error_code use_limit_reached once they're used up, no_license
    /// without a license. A refusal never removes the local license.
    UseResult consume(int count = 1);
    /// Whether the app runs on a virtual machine or in a container (detected once), as sent to the server; empty when turned off.
    std::optional<bool> virtual_machine();
    /// Overrides detection after construction (the C ABI uses it); empty = send nothing.
    void set_virtual_machine(std::optional<bool> value) { virtual_machine_ = value; virtual_machine_checked_ = true; }

    const std::optional<Payload>& license() const { return license_; }
    const std::string& last_server_message() const { return last_server_message_; }
    /// Error code of the last refused refresh/heartbeat (e.g. clock_offset, app_version_not_allowed, network); empty after a success
    /// and at the start of check().
    const std::string& last_error_code() const { return last_error_code_; }

private:
    HttpResponse post(const std::string& path, const std::string& body);
    bool save_if_valid(const std::string& token);
    std::string read(const std::string& name) const;
    void write(const std::string& name, const std::string& value) const;
    void remove(const std::string& name) const;
    std::string encode_history(int64_t ms) const;
    std::optional<int64_t> decode_history(const std::string& value) const;
    const Fingerprint& fp();

    Options options_;
    std::string dir_;
    std::optional<Fingerprint> fp_;
    std::optional<Payload> license_;
    std::string last_server_message_;
    std::string last_error_code_;
    std::optional<bool> virtual_machine_;
    bool virtual_machine_checked_ = false;
};

}  // namespace licenserail
