#include "licenserail/client.hpp"
#include "fingerprint_sources.hpp"

#include <array>
#include <cctype>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <regex>
#include <sstream>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#include <sys/types.h>
#endif
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef LICENSERAIL_WITH_CURL
#include <curl/curl.h>
#endif

namespace fs = std::filesystem;
using nlohmann::json;

namespace licenserail {

static int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

#ifdef _WIN32
/// Runs a command line without a console window (CREATE_NO_WINDOW) and returns its stdout; after `timeout_ms` the process and
/// everything it started are killed (a job object) and "" is returned. GUI apps and plugins must not flash a console.
/// - The child inherits only its own stdout pipe end and NUL (stdin, stderr: discarded), through an explicit handle list
///   (PROC_THREAD_ATTRIBUTE_HANDLE_LIST), so a child started at the same time (the probe thread runs beside the fingerprint calls)
///   can't inherit this pipe and keep it open.
/// - `exit_code` (optional) receives the process's exit code; it stays unset after a timeout or an error.
static std::string run(const std::string& cmd, unsigned timeout_ms = 5000, std::optional<DWORD>* exit_code = nullptr) {
    int n = MultiByteToWideChar(CP_UTF8, 0, cmd.c_str(), -1, nullptr, 0);
    if (n <= 0) return {};
    std::wstring wcmd(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, cmd.c_str(), -1, &wcmd[0], n);
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};  // inheritable, but passed to this child only (the handle list below)
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return {};
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    if (nul == INVALID_HANDLE_VALUE) nul = nullptr;
    HANDLE inherit[2] = {wr, nul};
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<char> attributes(size);
    auto list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
    bool have_list = size > 0 && InitializeProcThreadAttributeList(list, 1, 0, &size);
    bool listed = have_list && UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit, (nul ? 2 : 1) * sizeof(HANDLE),
                                                         nullptr, nullptr);
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = nul;
    si.StartupInfo.hStdOutput = wr;
    si.StartupInfo.hStdError = nul;  // PowerShell error text is not an answer
    si.lpAttributeList = listed ? list : nullptr;
    PROCESS_INFORMATION pi{};
    // Without the handle list (it can't fail on supported Windows) the child is not started: it could leak the pipe to others.
    BOOL ok = listed && CreateProcessW(nullptr, &wcmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
                                       nullptr, nullptr, &si.StartupInfo, &pi);
    if (have_list) DeleteProcThreadAttributeList(list);
    CloseHandle(wr);
    if (nul) CloseHandle(nul);
    if (!ok) { CloseHandle(rd); return {}; }
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
        limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limit, sizeof(limit));
        if (!AssignProcessToJobObject(job, pi.hProcess)) { CloseHandle(job); job = nullptr; }
    }
    ResumeThread(pi.hThread);
    std::string out;
    std::promise<void> read_done;
    auto reading = read_done.get_future();
    std::atomic<DWORD> reader_id{0};
    std::thread reader([&out, &read_done, &reader_id, rd] {
        reader_id = GetCurrentThreadId();
        char buf[512];
        DWORD got = 0;
        while (ReadFile(rd, buf, sizeof(buf), &got, nullptr) && got > 0) out.append(buf, got);
        read_done.set_value();
    });
    bool done = WaitForSingleObject(pi.hProcess, timeout_ms) == WAIT_OBJECT_0;
    if (!done) {
        if (job) TerminateJobObject(job, 1);
        else TerminateProcess(pi.hProcess, 1);
    } else if (exit_code) {
        DWORD code = 0;
        if (GetExitCodeProcess(pi.hProcess, &code)) *exit_code = code;
    }
    if (job) CloseHandle(job);  // kills anything left that still holds the pipe
    // The pipe ends when every writer is gone. Should anything else still hold it, cancel the read instead of waiting forever.
    // (std::thread::native_handle() is not a HANDLE with every toolchain, so the reader's handle is opened by its id.)
    if (reading.wait_for(std::chrono::seconds(1)) != std::future_status::ready) {
        do {
            if (HANDLE t = reader_id ? OpenThread(THREAD_TERMINATE, FALSE, reader_id) : nullptr) {
                CancelSynchronousIo(t);
                CloseHandle(t);
            }
        } while (reading.wait_for(std::chrono::milliseconds(100)) != std::future_status::ready);
    }
    reader.join();
    CloseHandle(rd);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return done ? out : std::string();
}
#else
static std::string run(const std::string& cmd) {
    std::string out;
    FILE* pipe = popen(cmd.c_str(), "r");
    if (!pipe) return out;
    std::array<char, 512> buf{};
    while (fgets(buf.data(), static_cast<int>(buf.size()), pipe)) out += buf.data();
    pclose(pipe);
    return out;
}
#endif

static std::optional<std::string> find(const std::string& text, const std::string& pattern) {
    std::smatch m;
    if (std::regex_search(text, m, std::regex(pattern, std::regex::icase)) && m.size() > 1) return m[1].str();
    return std::nullopt;
}

static std::optional<std::string> read_file(const std::string& path) {
    std::ifstream f(path);
    if (!f) return std::nullopt;
    std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    s.erase(s.find_last_not_of(" \t\r\n") + 1);
    return s.empty() ? std::nullopt : std::optional<std::string>(s);
}

#if !defined(_WIN32) && !defined(__APPLE__)
/// `blkid -s UUID -o value <device>` (stdout only; nothing on a failure exit), like Go and .NET.
static std::optional<std::string> blkid_uuid(const std::string& dev) {
    // The device goes through the shell: only plain paths (/dev/sda2, /dev/mapper/vg-root, UUID=...) are passed.
    if (dev.empty() || !std::regex_match(dev, std::regex("[A-Za-z0-9/._:=+-]+"))) return std::nullopt;
    FILE* pipe = popen(("blkid -s UUID -o value " + dev + " 2>/dev/null").c_str(), "r");
    if (!pipe) return std::nullopt;
    std::string out;
    std::array<char, 256> buf{};
    while (fgets(buf.data(), static_cast<int>(buf.size()), pipe)) out += buf.data();
    if (pclose(pipe) != 0) return std::nullopt;
    out.erase(out.find_last_not_of(" \t\r\n") + 1);
    out.erase(0, out.find_first_not_of(" \t\r\n"));
    return out.empty() ? std::nullopt : std::optional<std::string>(out);
}
#endif

namespace detail {

FingerprintSources system_fingerprint_sources() {
    FingerprintSources s;
    s.run = [](const std::string& command) { return run(command); };
    s.read_file = [](const std::string& path) { return read_file(path); };
#if !defined(_WIN32) && !defined(__APPLE__)
    s.blkid = [](const std::string& device) { return blkid_uuid(device); };
#else
    s.blkid = [](const std::string&) { return std::optional<std::string>(); };
#endif
    s.env = [](const std::string& name) -> std::optional<std::string> {
        const char* v = std::getenv(name.c_str());
        return v ? std::optional<std::string>(v) : std::nullopt;
    };
    return s;
}

static std::optional<FingerprintSources>& sources_override() {
    static std::optional<FingerprintSources> sources;
    return sources;
}

void set_fingerprint_sources(std::optional<FingerprintSources> sources) { sources_override() = std::move(sources); }

Fingerprint collect_fingerprint_from(const FingerprintSources& src, const std::string& vendor, const std::string& product, bool include_disk_id,
                                     bool include_board_id) {
    std::optional<std::string> machine, disk, host, board;
    std::string os;
#ifdef _WIN32
    os = "windows";
    machine = find(src.run("reg query HKLM\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid /reg:64"), "MachineGuid\\s+REG_SZ\\s+(\\S+)");
    auto serial = [&src](const std::string& drive) -> std::optional<std::string> {
        auto v = find(src.run("cmd /c vol " + drive), "([0-9A-F]{4}-[0-9A-F]{4})");
        if (!v) return std::nullopt;
        std::string s = *v;
        s.erase(4, 1);
        return s;
    };
    // C: first, so devices registered with it keep the same value; the system drive only when C: gives no serial.
    if (include_disk_id) disk = serial("C:");
    if (include_disk_id && !disk) {
        std::string system = src.env("SystemDrive").value_or("");
        if (system.size() == 2 && std::isalpha(static_cast<unsigned char>(system[0])) && system[1] == ':' &&
            std::toupper(static_cast<unsigned char>(system[0])) != 'C')
            disk = serial(system);
    }
    if (include_board_id) board = find(src.run("powershell -NoProfile -Command \"(Get-CimInstance Win32_ComputerSystemProduct).UUID\""), "([0-9A-F-]{36})");
    host = src.env("COMPUTERNAME");
#elif defined(__APPLE__)
    os = "macos";
    // Also gives the machine id (serial number), so it runs with the board id off too; the UUID in it is then discarded.
    std::string io = src.run("ioreg -rd1 -c IOPlatformExpertDevice");
    machine = find(io, "\"IOPlatformSerialNumber\"\\s*=\\s*\"([^\"]+)\"");
    if (include_board_id) board = find(io, "\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"");
    if (include_disk_id) disk = find(src.run("diskutil info /"), "Volume UUID:\\s*([0-9A-F-]+)");
    host = find(src.run("scutil --get LocalHostName"), "(\\S+)");
#else
    os = "linux";
    machine = src.read_file("/etc/machine-id");
    if (!machine) machine = src.read_file("/var/lib/dbus/machine-id");
    if (include_board_id) board = src.read_file("/sys/class/dmi/id/product_uuid");
    host = src.read_file("/etc/hostname");
    // Linux disk id: the filesystem UUID of the root device, like Go and .NET.
    if (include_disk_id) {
        std::string dev = root_device(src.read_file("/proc/self/mountinfo").value_or(""));
        if (!dev.empty()) disk = src.blkid(dev);
    }
#endif
    if (board && std::regex_match(std::regex_replace(*board, std::regex("-"), ""), std::regex("[0Ff]*"))) board.reset();
    return {hash_component(vendor, product, "machine", machine), hash_component(vendor, product, "disk", disk), hash_component(vendor, product, "host", host),
            hash_component(vendor, product, "board", board), os};
}

}  // namespace detail

Fingerprint collect_fingerprint(const std::string& vendor, const std::string& product) { return collect_fingerprint(vendor, product, true, true); }

Fingerprint collect_fingerprint(const std::string& vendor, const std::string& product, bool include_disk_id, bool include_board_id) {
    const auto& o = detail::sources_override();
    return detail::collect_fingerprint_from(o ? *o : detail::system_fingerprint_sources(), vendor, product, include_disk_id, include_board_id);
}

/// The probe itself; empty when nothing could be read (an error or a timeout).
static std::optional<bool> detect_now() {
#ifdef _WIN32
    std::optional<DWORD> exit_code;
    std::string out = run("powershell -NoProfile -NonInteractive -Command \"$c = Get-CimInstance Win32_ComputerSystem; $c.Manufacturer; $c.Model\"",
                          5000, &exit_code);
    // A failure (non-zero exit code, a timeout, nothing printed) is no answer, not "not virtual".
    if (exit_code.value_or(1) != 0 || out.find_first_not_of(" \t\r\n") == std::string::npos) return std::nullopt;
    return vm::from_windows(out);
#elif defined(__APPLE__)
    int value = 0;
    size_t size = sizeof(value);
    if (sysctlbyname("kern.hv_vmm_present", &value, &size, nullptr, 0) != 0) return std::nullopt;
    return value == 1;
#else
    std::error_code ec;
    bool marker = fs::exists("/.dockerenv", ec) || fs::exists("/run/.containerenv", ec);
    return vm::from_linux(read_file("/sys/class/dmi/id/sys_vendor").value_or(""), read_file("/sys/class/dmi/id/product_name").value_or(""),
                          read_file("/proc/cpuinfo").value_or(""), marker, read_file("/proc/1/cgroup").value_or(""),
                          read_file("/proc/sys/kernel/osrelease").value_or(""));
#endif
}

namespace {
/// The probe, once per process.
/// - Its state lives in a heap object that is intentionally never destroyed (leaked at exit): no static destructor ever waits for
///   the thread. Joining a still-running thread from a static destructor deadlocks in a DLL, where static destruction runs under
///   the loader lock.
/// - The first caller that gets the answer in time joins the thread (it has set the answer and is about to return). After the
///   give-up (no answer in 6 s) the thread is detached and finishes on its own; the process never waits for it. It touches only
///   memory it owns (the shared promise), so a late finish is safe.
/// - On Windows the give-up also pins the module that holds this code (GET_MODULE_HANDLE_EX_FLAG_PIN), so a plugin DLL unloaded
///   while the detached thread still runs stays mapped until the process ends. The pin happens only in that rare case.
struct Probe {
    std::once_flag once;
    std::mutex mutex;
    std::thread thread;
    std::atomic<bool> started{false};
    std::atomic<bool> gave_up{false};
    std::shared_future<std::optional<bool>> result;
};

#ifdef _WIN32
/// Any address inside this module, to find the module (a data address: casting a function pointer is not portable).
const char module_marker = 0;
#endif

Probe& probe() {
    static Probe* p = new Probe;  // never deleted: see above
    return *p;
}

void start_probe(Probe& p) {
    std::call_once(p.once, [&p] {
        auto promise = std::make_shared<std::promise<std::optional<bool>>>();
        p.result = promise->get_future().share();
        try {
            p.thread = std::thread([promise] {
                std::optional<bool> v;
                try { v = detect_now(); } catch (...) { v.reset(); }
                promise->set_value(v);
            });
        } catch (...) {
            promise->set_value(std::nullopt);
        }
        p.started = true;
    });
}
}  // namespace

void warm_up_virtual_machine_detection() { start_probe(probe()); }

bool virtual_machine_detection_started() { return probe().started; }

std::optional<bool> detect_virtual_machine() {
    Probe& p = probe();
    start_probe(p);
    // run() kills PowerShell after 5 s, so the answer is there by then; the extra second is only a guard. After a give-up later
    // callers don't wait again.
    bool ready = p.result.wait_for(p.gave_up ? std::chrono::seconds(0) : std::chrono::seconds(6)) == std::future_status::ready;
    std::lock_guard<std::mutex> lock(p.mutex);
    if (!ready) {
        if (p.thread.joinable()) {
            p.gave_up = true;
            p.thread.detach();
#ifdef _WIN32
            HMODULE self = nullptr;
            GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                               reinterpret_cast<LPCWSTR>(&module_marker), &self);
#endif
        }
        return std::nullopt;
    }
    if (p.thread.joinable()) p.thread.join();  // the answer is set: the thread is returning
    return p.result.get();
}

#ifdef LICENSERAIL_WITH_CURL
static size_t collect(char* ptr, size_t size, size_t n, void* user) {
    static_cast<std::string*>(user)->append(ptr, size * n);
    return size * n;
}

static HttpResponse curl_post(const std::string& url, const std::string& body, int timeout) {
    HttpResponse r;
    CURL* c = curl_easy_init();
    if (!c) return r;
    curl_slist* headers = curl_slist_append(nullptr, "Content-Type: application/json");
    curl_easy_setopt(c, CURLOPT_URL, url.c_str());
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(c, CURLOPT_TIMEOUT, static_cast<long>(timeout));
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, collect);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &r.body);
    if (curl_easy_perform(c) == CURLE_OK) {
        long code = 0;
        curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
        r.status = static_cast<int>(code);
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(c);
    return r;
}
#endif

Client::Client(Options o) : options_(std::move(o)) {
    if (!options_.transport) {
#ifdef LICENSERAIL_WITH_CURL
        options_.transport = curl_post;
#else
        options_.transport = [](const std::string&, const std::string&, int) { return HttpResponse{}; };
#endif
    }
    dir_ = options_.storage_dir;
    if (dir_.empty()) {
#ifdef _WIN32
        const char* base = std::getenv("LOCALAPPDATA");
#else
        const char* base = std::getenv("HOME");
#endif
        dir_ = (fs::path(base ? base : ".") / ".licenserail" / options_.product).string();
    }
    fp_ = options_.fingerprint;
    // Never probes here (docs/saas/license-rules.md, "When"): the virtual machine probe starts the first time virtual_machine() is
    // needed (activate, checkout, trial) or at warm_up_virtual_machine_detection(), once per process.
}

void Client::warm_up_virtual_machine_detection() {
    if (!virtual_machine_checked_ && !options_.virtual_machine && options_.detect_virtual_machine) licenserail::warm_up_virtual_machine_detection();
}

std::optional<bool> Client::virtual_machine() {
    if (!virtual_machine_checked_) {
        virtual_machine_ = options_.virtual_machine ? options_.virtual_machine
                           : options_.detect_virtual_machine ? detect_virtual_machine() : std::nullopt;
        virtual_machine_checked_ = true;
    }
    return virtual_machine_;
}

const Fingerprint& Client::fp() {
    if (!fp_) fp_ = collect_fingerprint(options_.vendor, options_.product, options_.include_disk_id, options_.include_board_id);
    return *fp_;
}

/// The name passed per call, else Options::machine_name, else "Device"; with send_machine_name off and no name from the app the field
/// is left out.
static void add_machine_name(json& body, const Options& o, const std::string& machine_name) {
    std::string name = !machine_name.empty() ? machine_name : o.machine_name;
    if (name.empty() && o.send_machine_name) name = "Device";
    if (!name.empty()) body["machineName"] = name;
}

static json fp_json(const Fingerprint& f) {
    json j = {{"machineId", f.machine_id}, {"diskId", f.disk_id}, {"hostName", f.host_name}, {"boardId", f.board_id}};
    if (!f.os.empty()) j["os"] = f.os;
    return j;
}

std::string Client::encode_history(int64_t ms) const {
    std::string s = std::to_string(ms);
    return s + "." + hmac_sha256_hex_upper(options_.vendor + ":run-history:" + options_.product + ":" + fp_->machine_id + ":" + fp_->board_id, s).substr(0, 32);
}

std::optional<int64_t> Client::decode_history(const std::string& v) const {
    auto dot = v.find('.');
    if (dot == std::string::npos) return std::nullopt;
    std::string ms = v.substr(0, dot);
    if (ms.empty() || ms.find_first_not_of("0123456789") != std::string::npos || ms.size() > 15) return std::nullopt;
    if (v.substr(dot + 1) != encode_history(std::stoll(ms)).substr(dot + 1)) return std::nullopt;
    return std::stoll(ms);
}

/// A string member of a response, whatever the server sent.
static std::string text(const json& j, const char* name, const char* fallback = "") {
    if (!j.is_object()) return fallback;
    auto v = j.find(name);
    return v != j.end() && v->is_string() ? v->get<std::string>() : fallback;
}

const std::vector<std::pair<std::string, std::string>>& error_messages() {
    static const std::vector<std::pair<std::string, std::string>> table = {
        {"license_not_found", "The license key was not found."},
        {"wrong_product", "This license key is not for this product."},
        {"wrong_environment", "This license key doesn't work with this build of the app: one is for testing, the other for release. Contact your software vendor."},
        {"license_suspended", "The license has been suspended."},
        {"license_expired", "The license has expired."},
        {"license_in_use", "The license is already in use on another device."},
        {"activation_revoked", "The license was removed from this device."},
        {"wrong_machine", "The license belongs to another device."},
        {"invalid_token", "The license file is invalid. Activate it again."},
        {"bad_request", "The request was incomplete or invalid."},
        {"license_revoked", "The license has been revoked."},
        {"seat_limit_reached", "The license is already in use on its maximum number of devices."},
        {"lease_expired", "The floating license lease has expired."},
        {"tenant_suspended", "This software can't be licensed right now. Contact your software vendor."},
        {"insufficient_balance", "This software can't be activated right now. Contact your software vendor."},
        {"rate_limited", "Too many requests. Try again later."},
        {"device_not_identified", "This device can't be identified, so a license can't be activated on it."},
        {"host_user_limit_exceeded", "This installation has more users than the license allows. Contact your software vendor."},
        {"trial_unavailable", "This software has no trial. Contact your software vendor."},
        {"trial_host_unverified", "This installation couldn't be confirmed, so a trial can't start. Contact your software vendor."},
        {"ip_blocked", "Requests from this network are blocked."},
        {"deactivation_limit_reached", "This license can't be removed from more devices. Contact your software vendor."},
        {"device_banned", "This device is not allowed to use the license."},
        {"license_locked", "The license is locked after too many activation attempts. Contact your software vendor."},
        {"clock_offset", "This device's date or time is wrong. Correct it and try again."},
        {"app_version_not_allowed", "This license doesn't cover this version of the app."},
        {"location_not_allowed", "The license can't be used from this location or network."},
        {"portal_disabled", "The customer portal is turned off. Contact your software vendor."},
        {"borrow_not_allowed", "This license can't be borrowed for offline use."},
        {"seat_cooling_down", "A seat was released recently. Try again in a few minutes."},
        {"use_limit_reached", "All uses of this license are used up."},
        {"virtual_machine_not_allowed", "The license can't be used on a virtual machine."},
        {"trial_ended", "The trial has ended."},
        {"network", "Could not connect to the license server."},
        {"no_license", "There is no license on this device."},
    };
    return table;
}

std::string error_message(const std::string& code, const std::string& server_message) {
    if (!server_message.empty()) return server_message;
    for (const auto& [c, m] : error_messages())
        if (c == code) return m;
    return "Server error.";
}

/// The server's message, or the fallback text for its code.
static std::string refusal_message(const json& j, const std::string& code) { return error_message(code, text(j, "message")); }

static bool is_ok(int status) { return status >= 200 && status < 300; }

/// The base64 between the PEM lines, without anything around them (it may not even be valid UTF-8, which JSON needs); empty when there is none.
static std::string public_key_text(const std::string& pem) {
    const std::string begin = "-----BEGIN PUBLIC KEY-----";
    auto from = pem.find(begin);
    if (from == std::string::npos) return "";
    from += begin.size();
    auto to = pem.find("-----END PUBLIC KEY-----", from);
    if (to == std::string::npos) return "";
    std::string out;
    for (auto i = from; i < to; ++i) {
        auto c = static_cast<unsigned char>(pem[i]);
        if (std::isspace(c)) continue;
        if (c > 127 || !(std::isalnum(c) || c == '+' || c == '/' || c == '=')) return "";
        out += pem[i];
    }
    return out;
}

/// When `token` was refused with license_expired (ms), from the license.expired record; nullopt for another token or an unreadable record.
static std::optional<int64_t> stored_expired_refusal(const std::string& raw, const std::string& token) {
    json j = json::parse(raw, nullptr, false);
    if (!j.is_object() || !j["token"].is_string() || j["token"].get<std::string>() != sha256_hex(token) || !j["at"].is_number_integer())
        return std::nullopt;
    return j["at"].get<int64_t>() * 1000;
}

CheckResult Client::evaluate_local() {
    std::string token = read("license.lic");
    if (token.empty()) { license_.reset(); return {Status::Missing, std::nullopt}; }
    fp();
    license_ = verify_token(token, options_.public_key_pem);
    auto last = decode_history(read("license.seen"));
    int64_t now = now_ms();
    if (expired_token_.empty()) {
        if (auto at = stored_expired_refusal(read("license.expired"), token)) {  // refused as expired before this process started
            expired_token_ = token;
            expired_at_ms_ = *at;
        }
    }
    Status s = evaluate(license_, options_.product, *fp_, now, last, options_.app_version);
    if (s == Status::Valid && token == expired_token_) s = Status::Expired;  // the server said license_expired: valid only after a renewal
    if ((s == Status::Valid || s == Status::Expired || s == Status::OfflineTooLong) && (!last || now > *last)) write("license.seen", encode_history(now));
    return {s, license_};
}

CheckResult Client::check() {
    last_error_code_.clear();
    CheckResult r = evaluate_local();
    // The server said license_expired for this very token less than kExpiredRetryMs ago: don't ask again yet.
    if (r.status == Status::Expired && !expired_token_.empty() && read("license.lic") == expired_token_ &&
        now_ms() - expired_at_ms_ < kExpiredRetryMs)
        return r;
    bool due = r.valid() && (options_.refresh_on_startup || now_ms() >= r.license->refresh_after_ms);
    if (r.license && r.license->is_trial()) {
        // A trial is never refreshed: its token is valid until it ends. Only the run history needs the server: ask for the trial again.
        if (r.status == Status::Unverified || r.status == Status::ClockTampered) {
            start_trial();
            r = evaluate_local();
        }
    } else if (due || r.status == Status::Expired || r.status == Status::Suspended || r.status == Status::OfflineTooLong ||
               r.status == Status::ClockTampered || r.status == Status::Unverified || r.status == Status::AppVersionNotAllowed) {
        std::vector<std::string> anomalies;
        if (r.status == Status::ClockTampered) anomalies.push_back("clock_rollback");
        if (r.status == Status::Unverified) anomalies.push_back("history_missing");
        refresh(anomalies);
        r = evaluate_local();
    }
    static std::atomic<bool> warned{false};  // once per process
    if (r.license && r.license->test && !options_.suppress_test_license_warning && !warned.exchange(true))
        std::cerr << "[licenserail] Test license: not for production use.\n";
    return r;
}

HttpResponse Client::post(const std::string& path, const std::string& body) {
    std::string base = options_.server_url;
    while (!base.empty() && base.back() == '/') base.pop_back();
    HttpResponse r = options_.transport(base + path, body, options_.timeout_seconds);
    // Not our server (a captive portal, a proxy): the same as being offline. Ours answers 204 or a JSON object.
    if (is_ok(r.status) && r.status != 204 && !json::parse(r.body, nullptr, false).is_object()) return {};
    return r;
}

ActivationResult Client::activate(const std::string& key, const std::string& machine_name) {
    if (key.empty()) return {false, "bad_request", "Enter the license key."};
    // It would only use up a seat.
    if (!fp().matches(fp())) return {false, "device_not_identified", error_message("device_not_identified")};
    json body = {{"licenseKey", key}, {"product", options_.product}, {"fingerprint", fp_json(fp())}, {"appVersion", options_.app_version}};
    add_machine_name(body, options_, machine_name);
    if (auto v = virtual_machine()) body["virtualMachine"] = *v;
    body["clientTime"] = format_time(now_ms());
    // With it the server refuses a key of the other environment (Test or Live) before it takes a seat.
    if (auto k = public_key_text(options_.public_key_pem); !k.empty()) body["publicKey"] = k;
    HttpResponse r = post("/api/client/v2/activate", body.dump());
    json j = json::parse(r.body, nullptr, false);
    if (r.status == 400 && text(j, "message").find("floating") != std::string::npos) {
        r = post("/api/client/v2/floating/checkout", body.dump());
        j = json::parse(r.body, nullptr, false);
    }
    if (r.status == 0) return {false, "network", error_message("network")};
    if (!is_ok(r.status)) return {false, text(j, "code"), refusal_message(j, text(j, "code"))};
    if (!save_if_valid(text(j, "token"))) return {false, "invalid_token", "The server returned an invalid license."};
    CheckResult c = evaluate_local();
    return c.valid() ? ActivationResult{true, "", "The license has been activated."} : ActivationResult{false, to_string(c.status), to_string(c.status)};
}

ActivationResult Client::deactivate() {
    std::string token = read("license.lic");
    if (token.empty()) return {true, "", "There is no license on this device."};
    auto p = verify_token(token, options_.public_key_pem);
    if (p && p->is_trial()) {  // a trial has no seat to free
        remove("license.lic");
        remove("license.expired");
        return {true, "", "The license has been removed from this device."};
    }
    json body = {{"token", token}, {"fingerprint", fp_json(fp())}};
    HttpResponse r = post(p && p->floating ? "/api/client/v2/floating/release" : "/api/client/v2/deactivate", body.dump());
    if (r.status == 0) return {false, "network", "Removing the license needs an internet connection."};
    json j = json::parse(r.body, nullptr, false);
    std::string code = text(j, "code");
    if (!is_ok(r.status) && !is_revoking_code(code)) return {false, code, refusal_message(j, code)};
    remove("license.lic");
    remove("license.expired");
    return {true, "", "The license has been removed from this device."};
}

bool Client::refresh(const std::vector<std::string>& anomalies) {
    std::string token = read("license.lic");
    if (token.empty()) { last_error_code_ = "no_license"; return false; }
    auto p = verify_token(token, options_.public_key_pem);
    // A keyless trial is never refreshed: it isn't an activation, so the server would refuse its token with invalid_token (a revoking
    // code) and the trial would be deleted. It stays as it is.
    if (p && p->is_trial()) { last_error_code_.clear(); return true; }
    json body = {{"token", token}, {"fingerprint", fp_json(fp())}, {"appVersion", options_.app_version}};
    body["anomalies"] = anomalies.empty() ? json(nullptr) : json(anomalies);
    body["clientTime"] = format_time(now_ms());
    HttpResponse r = post(p && p->floating ? "/api/client/v2/floating/heartbeat" : "/api/client/v2/refresh", body.dump());
    if (r.status == 0) { last_error_code_ = "network"; return false; }
    json j = json::parse(r.body, nullptr, false);
    last_error_code_ = is_ok(r.status) ? "" : text(j, "code", "error");
    if (is_ok(r.status)) {
        std::string fresh = text(j, "token");
        bool saved = save_if_valid(fresh);
        // A suspension comes as a signed token, not an error: name it, so the app can say why (both were empty), and clear an older
        // message once the license is fine again (it stayed after a successful refresh).
        auto fresh_payload = verify_token(fresh, options_.public_key_pem);
        bool suspended = fresh_payload && fresh_payload->suspended;
        last_error_code_ = suspended ? "license_suspended" : "";
        last_server_message_ = suspended ? error_message("license_suspended") : "";
        return saved;
    }
    forget_if_revoked(text(j, "code"), text(j, "message"), token);
    return false;
}

void Client::forget_if_revoked(const std::string& code, const std::string& message, const std::string& token) {
    last_server_message_ = message;
    if (is_revoking_code(code) || code == "lease_expired") {
        remove("license.lic");
        remove("license.expired");
    } else if (code == "license_expired") {  // the device stays activated: kept, Expired, refreshed again
        expired_token_ = token;
        expired_at_ms_ = now_ms();
        // Kept next to the license, so a restart doesn't turn the refused token Valid again until refreshAfter (2026-12-04).
        write("license.expired", json{{"token", sha256_hex(token)}, {"at", expired_at_ms_ / 1000}}.dump());
    }
}

ActivationResult Client::start_trial(const std::string& key_id) {
    std::string id = !key_id.empty() ? key_id : options_.key_id;
    if (id.empty()) return {false, "bad_request", "Set key_id in the options to start a trial."};
    if (!fp().matches(fp())) return {false, "device_not_identified", "This device can't be identified, so a trial can't start on it."};
    json body = {{"keyId", id}, {"product", options_.product}, {"fingerprint", fp_json(fp())}, {"appVersion", options_.app_version}};
    add_machine_name(body, options_, "");
    if (auto v = virtual_machine()) body["virtualMachine"] = *v;
    body["clientTime"] = format_time(now_ms());
    HttpResponse r = post("/api/client/v2/trial", body.dump());
    if (r.status == 0) return {false, "network", error_message("network")};
    json j = json::parse(r.body, nullptr, false);
    if (!is_ok(r.status)) return {false, text(j, "code", "error"), refusal_message(j, text(j, "code"))};
    if (!save_if_valid(text(j, "token"))) return {false, "invalid_token", "The server returned an invalid license."};
    CheckResult c = evaluate_local();
    return c.valid() ? ActivationResult{true, "", "The trial has started."} : ActivationResult{false, to_string(c.status), to_string(c.status)};
}

ActivationResult Client::borrow(int hours) {
    std::string token = read("license.lic");
    if (token.empty()) return {false, "no_license", error_message("no_license")};
    auto p = verify_token(token, options_.public_key_pem);
    if (p && p->is_trial()) return {false, "bad_request", "A trial can't be borrowed."};
    if (!p || !p->floating) return {false, "borrow_not_allowed", "Only a floating license can be borrowed."};
    if (hours < 1) return {false, "bad_request", "Borrow for at least one hour."};
    json body = {{"token", token}, {"fingerprint", fp_json(fp())}, {"hours", hours}, {"appVersion", options_.app_version},
                 {"clientTime", format_time(now_ms())}};
    HttpResponse r = post("/api/client/v2/floating/borrow", body.dump());
    if (r.status == 0) return {false, "network", "Borrowing the license needs an internet connection."};
    json j = json::parse(r.body, nullptr, false);
    if (!is_ok(r.status)) {
        std::string code = text(j, "code", "error");
        forget_if_revoked(code, text(j, "message"), token);
        return {false, code, refusal_message(j, code)};
    }
    if (!save_if_valid(text(j, "token"))) return {false, "invalid_token", "The server returned an invalid license."};
    return {true, "", "The license is borrowed for offline use."};
}

ActivationResult Client::return_borrow() {
    std::string token = read("license.lic");
    if (token.empty()) return {true, "", "There is no license on this device."};
    auto p = verify_token(token, options_.public_key_pem);
    if (!p || !p->floating || p->is_trial()) return {false, "borrow_not_allowed", "Only a floating license can be borrowed and returned."};
    return deactivate();
}

UseResult Client::consume(int count) {
    std::string token = read("license.lic");
    if (token.empty()) return {false, 0, 0, "no_license", error_message("no_license")};
    if (count < 1) return {false, 0, 0, "bad_request", "count must be at least 1."};
    auto p = verify_token(token, options_.public_key_pem);
    if (p && p->is_trial()) return {false, 0, 0, "bad_request", "Uses can't be counted during a trial."};
    json body = {{"token", token}, {"fingerprint", fp_json(fp())}, {"count", count}};
    HttpResponse r = post("/api/client/v2/use", body.dump());
    if (r.status == 0) return {false, 0, 0, "network", error_message("network")};
    json j = json::parse(r.body, nullptr, false);
    if (!is_ok(r.status)) {
        std::string code = text(j, "code", "error");
        forget_if_revoked(code, text(j, "message"), token);
        return {false, 0, 0, code, refusal_message(j, code)};
    }
    int uses = j.is_object() && j.contains("uses") && j["uses"].is_number_integer() ? j["uses"].get<int>() : 0;
    int max = j.is_object() && j.contains("maxUses") && j["maxUses"].is_number_integer() ? j["maxUses"].get<int>() : 0;
    return {true, uses, max, "", std::to_string(uses) + " of " + std::to_string(max) + " uses."};
}

bool Client::save_if_valid(const std::string& token) {
    auto p = verify_token(token, options_.public_key_pem);
    std::string a = p ? p->product : "", b = options_.product;
    for (auto& c : a) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (auto& c : b) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (!p || a != b) return false;
    fp();
    write("license.lic", token);
    write("license.seen", encode_history(now_ms()));
    return true;
}

std::string Client::read(const std::string& name) const { return read_file((fs::path(dir_) / name).string()).value_or(""); }

// Only this user can read the files (the license key is in them): the folder 0700, each file written 0600 to a new name and
// moved into place, so an existing file's wider mode, or a link planted under its name, is replaced rather than followed.
void Client::write(const std::string& name, const std::string& value) const {
    std::error_code ec;
    if (fs::create_directories(dir_, ec))
        fs::permissions(dir_, fs::perms::owner_all, fs::perm_options::replace, ec);
    static std::atomic<unsigned> counter{0};
    fs::path temp = fs::path(dir_) / (name + "." + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "."
                                      + std::to_string(counter++) + ".tmp");
#ifdef _WIN32
    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        out << value;
        if (!out) {
            out.close();
            fs::remove(temp, ec);
            return;
        }
    }
#else
    int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    size_t done = 0;
    while (done < value.size()) {
        ssize_t n = ::write(fd, value.data() + done, value.size() - done);
        if (n <= 0) break;
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    if (done < value.size()) {
        fs::remove(temp, ec);
        return;
    }
#endif
    fs::rename(temp, fs::path(dir_) / name, ec);
    if (ec) fs::remove(temp, ec);
}

void Client::remove(const std::string& name) const {
    std::error_code ec;
    fs::remove(fs::path(dir_) / name, ec);
}

}  // namespace licenserail
