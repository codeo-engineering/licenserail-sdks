// LicenseRail: offline license logic shared by every SDK (see the test vectors).
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace licenserail {

inline constexpr const char* kUnavailable = "none";

/// AppVersionNotAllowed: this app version is newer than the license's maxAppVersion.
enum class Status { Valid, Missing, InvalidSignature, WrongProduct, WrongMachine, Expired, OfflineTooLong, ClockTampered, Unverified, Suspended,
                    AppVersionNotAllowed };

const char* to_string(Status s);

/// Hashed device components.
struct Fingerprint {
    std::string machine_id, disk_id, host_name, board_id;
    std::string os;  // empty = not reported
    /// Whether `presented` is the device this (registered) fingerprint was issued for. `strategy` is the token's `matching`:
    /// empty/"default" (board id + one other, or 2 of 3), "strict" (every registered part equal) or "loose" (any one part).
    /// Host installations (os "youtrack") always match exactly.
    bool matches(const Fingerprint& presented, const std::string& strategy = "") const;
};

/// The signed license content. `json` is the raw payload (metadata and future fields).
struct Payload {
    std::string json;
    std::string license_key, product, customer, kind;
    std::optional<int64_t> expires_at_ms;
    int64_t issued_at_ms = 0, refresh_after_ms = 0, offline_until_ms = 0;
    Fingerprint fingerprint;
    bool suspended = false, test = false, floating = false;
    std::vector<std::string> entitlements;
    /// License rules (v2 tokens; absent = default). `matching`: "strict", "loose" or empty. `max_app_version`: newest app version
    /// allowed. `expired`: expired but kept working (maintain/allow; expires_at is then empty). `grace_until_ms`: expired, works until
    /// then. `borrowed_until_ms`: floating seat borrowed for offline use. `max_uses`/`uses`: use counting. `overage`: overdraft.
    std::string matching, max_app_version;
    bool expired = false, overage = false, trial = false;
    std::optional<int64_t> grace_until_ms, borrowed_until_ms;
    std::optional<int> max_uses, uses;
    /// The license's own expiry, for showing to the user (empty = perpetual or not sent). Never enforced: expires_at_ms is what the
    /// offline check uses (the end of grace with grace days; empty when maintain/allow keeps the license working).
    std::optional<int64_t> license_expires_at_ms;
    bool has_feature(const std::string& code) const;
    /// A keyless trial (start_trial; the token's `trial: true`): valid until expires_at, never refreshed. A keyed license of kind
    /// "trial" is not one: it refreshes and deactivates on the server like any license.
    bool is_trial() const { return trial; }
    bool in_grace() const { return grace_until_ms.has_value(); }
};

/// Reads a payload's JSON (what verify_token does after the signature check); empty when it isn't a payload.
std::optional<Payload> parse_payload(const std::string& json);

/// Verifies ECDSA P-256 / SHA-256 (IEEE P1363 r||s) over the ASCII encoded body with a SubjectPublicKeyInfo PEM.
std::optional<Payload> verify_token(const std::string& token, const std::string& public_key_pem);

/// hex(SHA256(vendor + ":" + product + ":" + part + ":" + upper(trim(raw)))); empty gives "none".
/// vendor is the organization ID (ten_..., never changes).
/// Uppercasing covers ASCII, Latin-1 and Latin Extended-A, like the other SDKs for typical host names.
std::string hash_component(const std::string& vendor, const std::string& product, const std::string& part, const std::optional<std::string>& raw);

/// The offline check. Times are Unix milliseconds; last_seen empty = run history missing. The token's `matching` is applied, and
/// `app_version` (empty = not checked) against its maxAppVersion.
Status evaluate(const std::optional<Payload>& payload, const std::string& product, const Fingerprint& machine, int64_t now_ms,
                std::optional<int64_t> last_seen_ms, const std::string& app_version = "");

/// "1.10.2" > "1.9"; missing parts are 0; a leading v and anything after the numbers (-beta, +build) are ignored; ASCII digits only,
/// and a part above 2147483647 counts as 0, as on the server (test-vectors/versions.json). <0, 0, >0.
int compare_versions(const std::string& a, const std::string& b);
/// A version the server compares (UTF-8 in): after trimming Unicode whitespace (incl. U+00A0), 1-50 UTF-16 code units and the first
/// is an ASCII digit.
bool is_version(const std::string& v);
/// False when app_version is newer than max_version (either not a version: allowed).
bool app_version_allowed(const std::string& max_version, const std::string& app_version);

/// ISO 8601 with offset → Unix milliseconds.
std::optional<int64_t> parse_time(const std::string& iso);
/// Unix milliseconds → "2026-12-01T10:00:00Z" (UTC, whole seconds), as sent in clientTime.
std::string format_time(int64_t ms);

/// Virtual machine and container detection from what the OS reports (pure functions; detect_virtual_machine() in client.hpp reads them).
/// The same rules in every SDK (docs/saas/license-rules.md, "Virtual machine detection").
namespace vm {
/// Manufacturer and model naming a hypervisor (case-insensitive whole words: VMware, VirtualBox, innotek, QEMU, KVM, Xen, HVM domU,
/// Parallels, Bochs, bhyve), or "Virtual Machine" by "Microsoft Corporation" (Hyper-V guest). Cloud vendor names don't count.
bool is_virtual_hardware(const std::string& manufacturer, const std::string& model);
/// PowerShell output: Win32_ComputerSystem Manufacturer on the first line, Model on the second.
bool from_windows(const std::string& output);
/// /proc/cpuinfo has the "hypervisor" flag.
bool has_hypervisor_flag(const std::string& cpuinfo);
/// /.dockerenv or /run/.containerenv exists, or /proc/1/cgroup contains docker, kubepods, containerd or lxc.
bool is_container(bool marker_file, const std::string& cgroup);
/// /proc/sys/kernel/osrelease contains "microsoft" or "WSL": Windows' own Linux, never reported as virtual.
bool is_wsl(const std::string& osrelease);
/// Linux: a container first (also on a WSL2 host, e.g. Docker Desktop); otherwise false under WSL, else a hypervisor name in DMI or
/// the hypervisor CPU flag.
bool from_linux(const std::string& sys_vendor, const std::string& product_name, const std::string& cpuinfo, bool marker_file, const std::string& cgroup,
                const std::string& osrelease = "");
/// `sysctl -n kern.hv_vmm_present`: 1 inside a virtual machine.
bool from_sysctl(const std::string& output);
}  // namespace vm

std::string sha256_hex(const std::string& data);
std::string hmac_sha256_hex_upper(const std::string& key_material, const std::string& data);

bool is_revoking_code(const std::string& code);

/// Linux: the source device of the root mount in /proc/self/mountinfo (mount point "/", the field two after "-"), as the Go and
/// .NET SDKs read it; empty when there is none. Its filesystem UUID (blkid) is the disk id.
std::string root_device(const std::string& mountinfo);

}  // namespace licenserail
