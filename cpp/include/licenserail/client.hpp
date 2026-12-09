// LicenseRail client for native apps and plugins (C++17). Needs only the public key; never ship an API key.
#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <utility>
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
    /// true: check() doesn't print the test-license warning (otherwise once per process, on stderr).
    bool suppress_test_license_warning = false;
    /// false: no device name is sent with activations, checkouts and trials unless the app passes one (activate()'s
    /// machine_name or Options::machine_name; start_trial() takes no name of its own); the dashboard then shows a new device as
    /// "Unknown" (a device already registered keeps the name it had). true: "Device" when none is passed.
    bool send_machine_name = true;
    /// false: the disk id is not read (no command runs and no file is read for it) and is sent as the placeholder "none"
    /// (kUnavailable). Decide before you ship: turning the board id off on a device that is already activated (or turning either
    /// one off under the strict matching strategy) makes it stop matching (wrong_machine); deactivate first, then activate again.
    /// With the disk id off and no board id (include_board_id false too, or one the device can't read, e.g. Linux without root),
    /// the device is identified only by machine id and host name; if either is missing, activation fails with
    /// device_not_identified. No effect when `fingerprint` is set.
    bool include_disk_id = true;
    /// false: the board (hardware) id isn't collected or sent (on macOS the system query that gives the serial number also returns
    /// it, and the SDK discards it) and is sent as "none". Decide before you ship: turning the board id off on a device that is
    /// already activated (or turning either one off under the strict matching strategy) makes it stop matching (wrong_machine);
    /// deactivate first, then activate again. With the disk id off too, the device is identified only by machine id and host name
    /// (see include_disk_id). No effect when `fingerprint` is set.
    bool include_board_id = true;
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

/// Fallback English texts for error codes, {code, text}: every server code, then the codes the client returns itself ("network",
/// "no_license"). The same text in every LicenseRail SDK; the server's own message is used when it sends one.
const std::vector<std::pair<std::string, std::string>>& error_messages();
/// `server_message` when it isn't empty, otherwise the fallback text for `code` ("Server error." for an unknown code).
std::string error_message(const std::string& code, const std::string& server_message = {});

/// Hashed device fingerprint (Windows, macOS, Linux).
Fingerprint collect_fingerprint(const std::string& vendor, const std::string& product);
/// The same, but with include_disk_id / include_board_id false that identifier isn't collected or sent (no command runs and no file
/// is read just for it; on macOS the system query that gives the serial number also returns the board id, and it is discarded) and
/// is sent as kUnavailable ("none"). See Options::include_disk_id.
Fingerprint collect_fingerprint(const std::string& vendor, const std::string& product, bool include_disk_id, bool include_board_id);

/// Best effort, no admin rights: Windows Win32_ComputerSystem manufacturer/model (PowerShell without a console window, killed after
/// 5 s), Linux DMI vendor/product, the cpuinfo hypervisor flag and container markers (WSL is not virtual), macOS kern.hv_vmm_present.
/// Runs once per process on its own thread, never at startup: started on the first call (Client calls it the first time an
/// activation, checkout or trial needs it) or by warm_up_virtual_machine_detection(); the call waits for the answer (at most about
/// 5 s, holding no lock other calls need). After a give-up the thread finishes on its own; nothing waits for it, not even at exit.
///
/// Careful with the result: it is a three-state value. has_value() says whether detection worked, and *value whether this is a
/// virtual machine or container. `if (detect_virtual_machine())` is true whenever detection worked, also when the answer is "not a
/// VM". Use `detect_virtual_machine().value_or(false)`, or is_virtual_machine() below. Empty (std::nullopt) = unknown (an error or
/// a timeout): send nothing then. See the vm:: parsers in core.hpp.
std::optional<bool> detect_virtual_machine();
/// true only when a virtual machine or container was detected; false when not, and also when it can't be told.
inline bool is_virtual_machine() { return detect_virtual_machine().value_or(false); }
/// Starts the probe in the background now (e.g. when the license screen opens) and returns at once; once per process.
void warm_up_virtual_machine_detection();
/// Whether the probe has been started in this process.
bool virtual_machine_detection_started();

class Client {
public:
    explicit Client(Options options);

    /// Call on startup: evaluates offline, refreshes online when due or when only the server can clear the state.
    CheckResult check();
    CheckResult evaluate_local();
    ActivationResult activate(const std::string& license_key, const std::string& machine_name = "");
    ActivationResult deactivate();
    /// Fresh token now (floating: a heartbeat; call every lease/2 while running). On failure last_error_code() says why (the
    /// server's code, "network" or "no_license"). A keyless trial is never sent to the server: it stays as it is (returns true).
    bool refresh(const std::vector<std::string>& anomalies = {});
    /// Starts (or gets back) this device's keyless trial; key_id empty = Options::key_id. Stored and checked like a license
    /// (Payload::is_trial(), the token's trial: true), valid until expires_at and never refreshed. A keyed license of kind "trial"
    /// refreshes and deactivates like any license.
    ActivationResult start_trial(const std::string& key_id = "");
    /// Floating: keeps this device's seat for offline use for `hours` (Payload::borrowed_until_ms); return_borrow() returns it early.
    /// Refused locally (no request) without a license (no_license), during a keyless trial or for hours below 1 (bad_request), or
    /// without a valid floating license (borrow_not_allowed); server refusals keep the license unless the code revokes it.
    ActivationResult borrow(int hours);
    /// Floating: returns the (borrowed) seat early, the same as deactivate() (release); the local license is removed.
    /// borrow_not_allowed (no request) when the license isn't floating, so a node-locked device is never deactivated by it.
    ActivationResult return_borrow();
    /// Licenses with a use limit: counts `count` uses on the server; error_code use_limit_reached once they're used up. Refused
    /// locally (no request) without a license (no_license), for a count below 1 or during a keyless trial (bad_request). A refusal
    /// keeps the local license unless the code revokes it.
    UseResult consume(int count = 1);
    /// Whether the app runs on a virtual machine or in a container (detected once), as sent to the server; empty when turned off or
    /// unknown (then nothing is sent). Three-state like detect_virtual_machine(): test the value, not the optional. The first call may
    /// wait up to about 5 s.
    std::optional<bool> virtual_machine();
    /// Starts virtual machine detection in the background now, so the first activation, checkout or trial doesn't wait for it.
    /// Returns at once; does nothing when detection is off or the answer is set (Options::virtual_machine, set_virtual_machine).
    void warm_up_virtual_machine_detection();
    /// Overrides detection after construction (the C ABI uses it); empty = send nothing.
    void set_virtual_machine(std::optional<bool> value) { virtual_machine_ = value; virtual_machine_checked_ = true; }
    /// Options::send_machine_name after construction (the C ABI uses it).
    void set_send_machine_name(bool value) { options_.send_machine_name = value; }
    /// Options::include_disk_id / include_board_id after construction (the C ABI uses them); the fingerprint is collected again on
    /// its next use. No effect when Options::fingerprint is set.
    void set_include_disk_id(bool value) { options_.include_disk_id = value; if (!options_.fingerprint) fp_.reset(); }
    void set_include_board_id(bool value) { options_.include_board_id = value; if (!options_.fingerprint) fp_.reset(); }

    const std::optional<Payload>& license() const { return license_; }
    const std::string& last_server_message() const { return last_server_message_; }
    /// Error code of the last refused refresh/heartbeat (e.g. clock_offset, app_version_not_allowed, network); empty after a success
    /// and at the start of check().
    const std::string& last_error_code() const { return last_error_code_; }
    /// After license_expired, check() asks the server again for the same token at most this often (milliseconds); an explicit
    /// refresh() or activate() always asks.
    static constexpr int64_t kExpiredRetryMs = 60LL * 60 * 1000;
    /// Tests only: moves the time of the last license_expired answer back by `ms`.
    void backdate_expired_refusal(int64_t ms) { expired_at_ms_ -= ms; }

private:
    HttpResponse post(const std::string& path, const std::string& body);
    bool save_if_valid(const std::string& token);
    /// Refresh, borrow and consume: removes the local license only on a revoking code (or an expired floating lease).
    /// license_expired keeps it but marks `token` Expired, so check() refreshes again (for the same token at most every
    /// kExpiredRetryMs) and a renewal needs no key.
    void forget_if_revoked(const std::string& code, const std::string& message, const std::string& token);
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
    /// The token the server last refused with license_expired: kept, but Expired until a fresh token replaces it.
    std::string expired_token_;
    /// When that license_expired answer came (also kept in license.expired, so a restart remembers it).
    int64_t expired_at_ms_ = 0;
    std::optional<bool> virtual_machine_;
    bool virtual_machine_checked_ = false;
};

}  // namespace licenserail
