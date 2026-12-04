#include "licenserail/core.hpp"

#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <utility>
#include <nlohmann/json.hpp>

namespace licenserail {

const char* to_string(Status s) {
    switch (s) {
        case Status::Valid: return "Valid";
        case Status::Missing: return "Missing";
        case Status::InvalidSignature: return "InvalidSignature";
        case Status::WrongProduct: return "WrongProduct";
        case Status::WrongMachine: return "WrongMachine";
        case Status::Expired: return "Expired";
        case Status::OfflineTooLong: return "OfflineTooLong";
        case Status::ClockTampered: return "ClockTampered";
        case Status::Unverified: return "Unverified";
        case Status::Suspended: return "Suspended";
        case Status::AppVersionNotAllowed: return "AppVersionNotAllowed";
    }
    return "Unknown";
}

// license_expired isn't one: the server keeps the device activated, so the license stays, is Expired and is refreshed again.
bool is_revoking_code(const std::string& c) {
    return c == "license_not_found" || c == "activation_revoked" ||
           c == "wrong_machine" || c == "invalid_token" || c == "license_revoked";
}

static bool available(const std::string& v) { return !v.empty() && v != kUnavailable; }
static bool same(const std::string& a, const std::string& b) { return available(a) && a == b; }

static std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

static bool is_host(const Fingerprint& f) { return lower(f.os) == "youtrack"; }

bool Fingerprint::matches(const Fingerprint& p, const std::string& strategy) const {
    // Installations have one id: same platform and exactly the same id, whatever the strategy.
    if (is_host(*this) || is_host(p)) return lower(os) == lower(p.os) && same(machine_id, p.machine_id);
    if (!os.empty() && !p.os.empty() && lower(os) != lower(p.os)) return false;
    if (strategy == "strict" || strategy == "loose") {
        const std::pair<const std::string*, const std::string*> parts[] = {
            {&machine_id, &p.machine_id}, {&disk_id, &p.disk_id}, {&host_name, &p.host_name}, {&board_id, &p.board_id}};
        int have = 0, equal = 0;
        for (const auto& [mine, theirs] : parts)
            if (available(*mine)) { have++; if (same(*mine, *theirs)) equal++; }
        return strategy == "strict" ? have > 0 && equal == have : equal > 0;
    }
    int n = (same(machine_id, p.machine_id) ? 1 : 0) + (same(disk_id, p.disk_id) ? 1 : 0) + (same(host_name, p.host_name) ? 1 : 0);
    return available(board_id) ? same(board_id, p.board_id) && n >= 1 : n >= 2;
}

static bool ascii_digit(char c) { return c >= '0' && c <= '9'; }

/// The UTF-8 sequence starting at s[i]: its code point and byte length (an invalid byte decodes as itself, length 1).
static uint32_t utf8_at(const std::string& s, size_t i, size_t& len) {
    auto b = static_cast<unsigned char>(s[i]);
    size_t n = b < 0x80 ? 1 : (b >> 5) == 0x6 ? 2 : (b >> 4) == 0xE ? 3 : (b >> 3) == 0x1E ? 4 : 0;
    if (n == 0 || i + n > s.size()) { len = 1; return b; }
    uint32_t cp = n == 1 ? b : n == 2 ? (b & 0x1Fu) : n == 3 ? (b & 0x0Fu) : (b & 0x07u);
    for (size_t k = 1; k < n; k++) {
        auto c = static_cast<unsigned char>(s[i + k]);
        if ((c >> 6) != 0x2) { len = 1; return b; }
        cp = (cp << 6) | (c & 0x3Fu);
    }
    len = n;
    return cp;
}

/// Whitespace as the server trims it (.NET char.IsWhiteSpace): U+0009-U+000D, U+0085 and the Unicode space, line and paragraph
/// separators (U+0020, U+00A0 no-break space, U+1680, U+2000-U+200A, U+2028, U+2029, U+202F, U+205F, U+3000).
static bool unicode_space(uint32_t c) {
    return (c >= 0x09 && c <= 0x0D) || c == 0x20 || c == 0x85 || c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 ||
           c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000;
}

/// Trims Unicode whitespace from UTF-8 text, as the server does (versions.json).
static std::string trim_space(const std::string& s) {
    size_t start = 0, end = s.size(), len = 0;
    while (start < end && unicode_space(utf8_at(s, start, len))) start += len;
    while (end > start) {
        size_t lead = end - 1;  // back over continuation bytes to the sequence's first byte
        while (lead > start && end - lead < 4 && (static_cast<unsigned char>(s[lead]) >> 6) == 0x2) lead--;
        uint32_t cp = utf8_at(s, lead, len);
        if (lead + len != end) cp = static_cast<unsigned char>(s[end - 1]), lead = end - 1;  // not a whole sequence: one byte
        if (!unicode_space(cp)) break;
        end = lead;
    }
    return s.substr(start, end - start);
}

/// The length the server counts: UTF-16 code units (a code point above U+FFFF is a surrogate pair, 2 units).
static size_t utf16_length(const std::string& s) {
    size_t n = 0, len = 0;
    for (size_t i = 0; i < s.size(); i += len) n += utf8_at(s, i, len) > 0xFFFF ? 2 : 1;
    return n;
}

/// A digit run as the server's int.TryParse reads it: above 2147483647 it doesn't fit and counts as 0 (versions.json).
static int version_part(const std::string& digits) {
    size_t i = digits.find_first_not_of('0');
    if (i == std::string::npos) return 0;
    std::string d = digits.substr(i);
    if (d.size() > 10) return 0;
    long long v = std::stoll(d);
    return v > 2147483647LL ? 0 : static_cast<int>(v);
}

static std::vector<int> version_parts(const std::string& v) {
    std::string t = trim_space(v);
    t.erase(0, t.find_first_not_of("vV"));
    size_t end = 0;
    while (end < t.size() && (ascii_digit(t[end]) || t[end] == '.')) end++;
    std::vector<int> parts;
    std::string cur;
    for (size_t i = 0; i <= end; i++) {
        if (i == end || t[i] == '.') {
            if (!cur.empty()) parts.push_back(version_part(cur));
            cur.clear();
        } else {
            cur += t[i];
        }
    }
    return parts;
}

int compare_versions(const std::string& a, const std::string& b) {
    auto x = version_parts(a), y = version_parts(b);
    for (size_t i = 0; i < std::max(x.size(), y.size()); i++) {
        int l = i < x.size() ? x[i] : 0, r = i < y.size() ? y[i] : 0;
        if (l != r) return l < r ? -1 : 1;
    }
    return 0;
}

bool is_version(const std::string& v) {
    std::string t = trim_space(v);
    return !t.empty() && utf16_length(t) <= 50 && ascii_digit(t[0]);
}

bool app_version_allowed(const std::string& max_version, const std::string& app_version) {
    return !is_version(max_version) || !is_version(app_version) || compare_versions(app_version, max_version) <= 0;
}

static bool contains(const std::string& haystack, const char* needle) { return haystack.find(needle) != std::string::npos; }

namespace vm {

static bool word_char(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }

/// Case-insensitive whole-word search (ASCII), like the regex word in the other SDKs.
static bool has_word(const std::string& text, const char* word) {
    std::string t = lower(text), w = lower(word);
    for (size_t at = t.find(w); at != std::string::npos; at = t.find(w, at + 1)) {
        bool left = at == 0 || !word_char(t[at - 1]), right = at + w.size() >= t.size() || !word_char(t[at + w.size()]);
        if (left && right) return true;
    }
    return false;
}

bool is_virtual_hardware(const std::string& manufacturer, const std::string& model) {
    // Hyper-V guest; a Windows host with Hyper-V or VBS reports its own hardware.
    if (has_word(manufacturer, "Microsoft Corporation") && has_word(model, "Virtual Machine")) return true;
    // Hypervisor names only: cloud vendors (Amazon EC2, Google, DigitalOcean, Hetzner...) also sell bare metal.
    for (const char* v : {"VMware", "VirtualBox", "innotek", "QEMU", "KVM", "Xen", "HVM domU", "Parallels", "Bochs", "bhyve"})
        if (has_word(manufacturer, v) || has_word(model, v)) return true;
    return false;
}

static std::vector<std::string> lines(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == '\n') { out.push_back(cur); cur.clear(); }
        else if (c != '\r') cur += c;
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

static std::string trim(std::string s) {
    s.erase(0, s.find_first_not_of(" \t\r\n"));
    s.erase(s.find_last_not_of(" \t\r\n") + 1);
    return s;
}

bool from_windows(const std::string& output) {
    auto l = lines(trim(output));
    return !l.empty() && is_virtual_hardware(trim(l[0]), l.size() > 1 ? trim(l[1]) : "");
}

bool has_hypervisor_flag(const std::string& cpuinfo) {
    for (const auto& line : lines(cpuinfo)) {
        std::string l = lower(line);
        auto colon = l.find(':');
        if (l.rfind("flags", 0) == 0 && colon != std::string::npos && has_word(l.substr(colon + 1), "hypervisor")) return true;
    }
    return false;
}

bool is_container(bool marker_file, const std::string& cgroup) {
    if (marker_file) return true;
    std::string c = lower(cgroup);
    for (const char* v : {"docker", "kubepods", "containerd", "lxc"})
        if (contains(c, v)) return true;
    return false;
}

bool is_wsl(const std::string& osrelease) {
    std::string r = lower(osrelease);
    return contains(r, "microsoft") || contains(r, "wsl");
}

bool from_linux(const std::string& sys_vendor, const std::string& product_name, const std::string& cpuinfo, bool marker_file, const std::string& cgroup,
                const std::string& osrelease) {
    if (is_container(marker_file, cgroup)) return true;  // first: a container on a WSL2 host (Docker Desktop) counts
    if (is_wsl(osrelease)) return false;  // Windows' own Linux, not a virtual machine
    return is_virtual_hardware(sys_vendor, product_name) || has_hypervisor_flag(cpuinfo);
}

bool from_sysctl(const std::string& output) {
    std::string t = trim(output);
    return !t.empty() && t.back() == '1' && (t.size() == 1 || !std::isdigit(static_cast<unsigned char>(t[t.size() - 2])));
}

}  // namespace vm

bool Payload::has_feature(const std::string& code) const {
    return std::find(entitlements.begin(), entitlements.end(), code) != entitlements.end();
}

static std::optional<std::string> b64url(const std::string& in) {
    static const std::string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (in.size() % 4 == 1) return std::nullopt;
    std::string out;
    int val = 0, bits = -8;
    for (char c : in) {
        auto pos = chars.find(c);
        if (pos == std::string::npos) return std::nullopt;
        val = (val << 6) + static_cast<int>(pos);
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<char>((val >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return out;
}

static std::string der_int(std::string x) {
    size_t i = 0;
    while (i + 1 < x.size() && x[i] == 0) i++;
    x = x.substr(i);
    if (static_cast<unsigned char>(x[0]) & 0x80) x.insert(x.begin(), '\0');
    return std::string("\x02", 1) + static_cast<char>(x.size()) + x;
}

std::string sha256_hex(const std::string& data) {
    unsigned char out[32];
    mbedtls_sha256(reinterpret_cast<const unsigned char*>(data.data()), data.size(), out, 0);
    static const char* hex = "0123456789abcdef";
    std::string s;
    for (unsigned char b : out) { s += hex[b >> 4]; s += hex[b & 15]; }
    return s;
}

std::string hmac_sha256_hex_upper(const std::string& key_material, const std::string& data) {
    unsigned char key[32], out[32];
    mbedtls_sha256(reinterpret_cast<const unsigned char*>(key_material.data()), key_material.size(), key, 0);
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, 32, reinterpret_cast<const unsigned char*>(data.data()), data.size(), out);
    static const char* hex = "0123456789ABCDEF";
    std::string s;
    for (unsigned char b : out) { s += hex[b >> 4]; s += hex[b & 15]; }
    return s;
}

static int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

std::optional<int64_t> parse_time(const std::string& s) {
    int y, mo, d, h, mi, se;
    if (s.size() < 19 || std::sscanf(s.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d", &y, &mo, &d, &h, &mi, &se) != 6) return std::nullopt;
    size_t i = 19;
    int64_t ms = 0;
    if (i < s.size() && s[i] == '.') {
        int digits = 0;
        for (i++; i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])); i++)
            if (digits < 3) { ms = ms * 10 + (s[i] - '0'); digits++; }
        while (digits++ < 3) ms *= 10;
    }
    int64_t offset = 0;
    if (i < s.size() && (s[i] == '+' || s[i] == '-')) {
        int oh = 0, om = 0;
        std::sscanf(s.c_str() + i + 1, "%2d:%2d", &oh, &om);
        offset = (s[i] == '+' ? 1 : -1) * (oh * 3600 + om * 60);
    }
    int64_t secs = days_from_civil(y, static_cast<unsigned>(mo), static_cast<unsigned>(d)) * 86400 + h * 3600 + mi * 60 + se - offset;
    return secs * 1000 + ms;
}

std::string format_time(int64_t ms) {
    int64_t secs = ms >= 0 ? ms / 1000 : (ms - 999) / 1000;
    int64_t days = secs >= 0 ? secs / 86400 : (secs - 86399) / 86400;
    int64_t rem = secs - days * 86400;
    // civil_from_days (Howard Hinnant)
    int64_t z = days + 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    const int64_t y = static_cast<int64_t>(yoe) + era * 400 + (m <= 2);
    char buf[32];
    std::snprintf(buf, sizeof buf, "%04d-%02u-%02uT%02d:%02d:%02dZ", static_cast<int>(y), m, d, static_cast<int>(rem / 3600),
                  static_cast<int>(rem % 3600 / 60), static_cast<int>(rem % 60));
    return buf;
}

std::optional<Payload> verify_token(const std::string& token, const std::string& pem) {
    std::string t = token;
    t.erase(0, t.find_first_not_of(" \t\r\n"));
    t.erase(t.find_last_not_of(" \t\r\n") + 1);
    auto dot = t.find('.');
    if (dot == std::string::npos || t.find('.', dot + 1) != std::string::npos) return std::nullopt;
    std::string encoded = t.substr(0, dot);
    auto sig = b64url(t.substr(dot + 1));
    auto body = b64url(encoded);
    if (!sig || !body || sig->size() != 64) return std::nullopt;

    std::string der = der_int(sig->substr(0, 32)) + der_int(sig->substr(32));
    der = std::string("\x30", 1) + static_cast<char>(der.size()) + der;
    unsigned char hash[32];
    mbedtls_sha256(reinterpret_cast<const unsigned char*>(encoded.data()), encoded.size(), hash, 0);

    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    std::string pem0 = pem + '\0';
    bool ok = mbedtls_pk_parse_public_key(&pk, reinterpret_cast<const unsigned char*>(pem0.data()), pem0.size()) == 0 &&
              mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32, reinterpret_cast<const unsigned char*>(der.data()), der.size()) == 0;
    mbedtls_pk_free(&pk);
    if (!ok) return std::nullopt;

    return parse_payload(*body);
}

std::optional<Payload> parse_payload(const std::string& body) {
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("fingerprint") || !j["fingerprint"].is_object()) return std::nullopt;
    Payload p;
    p.json = body;
    auto str = [&](const nlohmann::json& o, const char* k) { return o.contains(k) && o[k].is_string() ? o[k].get<std::string>() : std::string(); };
    p.license_key = str(j, "licenseKey");
    p.product = str(j, "product");
    p.customer = str(j, "customer");
    p.kind = str(j, "kind");
    if (j.contains("expiresAt") && j["expiresAt"].is_string()) p.expires_at_ms = parse_time(j["expiresAt"]);
    if (j.contains("licenseExpiresAt") && j["licenseExpiresAt"].is_string()) p.license_expires_at_ms = parse_time(j["licenseExpiresAt"]);
    p.issued_at_ms = parse_time(str(j, "issuedAt")).value_or(0);
    p.refresh_after_ms = parse_time(str(j, "refreshAfter")).value_or(0);
    p.offline_until_ms = parse_time(str(j, "offlineUntil")).value_or(0);
    const auto& f = j["fingerprint"];
    p.fingerprint = {str(f, "machineId"), str(f, "diskId"), str(f, "hostName"), str(f, "boardId"), str(f, "os")};
    p.suspended = j.value("suspended", false);
    p.test = j.contains("test") && j["test"].is_boolean() && j["test"].get<bool>();
    p.floating = j.contains("floating") && j["floating"].is_boolean() && j["floating"].get<bool>();
    if (j.contains("entitlements") && j["entitlements"].is_array())
        for (const auto& e : j["entitlements"]) if (e.is_string()) p.entitlements.push_back(e.get<std::string>());
    auto flag = [&](const char* k) { return j.contains(k) && j[k].is_boolean() && j[k].get<bool>(); };
    auto time = [&](const char* k) { return j.contains(k) && j[k].is_string() ? parse_time(j[k].get<std::string>()) : std::nullopt; };
    auto number = [&](const char* k) { return j.contains(k) && j[k].is_number_integer() ? std::optional<int>(j[k].get<int>()) : std::nullopt; };
    p.matching = str(j, "matching");
    p.max_app_version = str(j, "maxAppVersion");
    p.expired = flag("expired");
    p.overage = flag("overage");
    p.trial = flag("trial");
    p.grace_until_ms = time("graceUntil");
    p.borrowed_until_ms = time("borrowedUntil");
    p.max_uses = number("maxUses");
    p.uses = number("uses");
    return p;
}

// Uppercase for ASCII, Latin-1 Supplement and Latin Extended-A (matches .NET ToUpperInvariant for those ranges).
static std::string upper_utf8(const std::string& in) {
    std::string out;
    for (size_t i = 0; i < in.size();) {
        unsigned char c = static_cast<unsigned char>(in[i]);
        uint32_t cp;
        int len;
        if (c < 0x80) { cp = c; len = 1; }
        else if ((c >> 5) == 6 && i + 1 < in.size()) { cp = ((c & 0x1F) << 6) | (in[i + 1] & 0x3F); len = 2; }
        else { out += in.substr(i, 1); i++; continue; }  // 3/4-byte sequences pass through unchanged
        if (cp >= 'a' && cp <= 'z') cp -= 32;
        else if (cp >= 0xE0 && cp <= 0xFE && cp != 0xF7) cp -= 32;
        else if (cp == 0xFF) cp = 0x178;
        else if (cp == 0x131) cp = 'I';
        else if (cp == 0x17F) cp = 'S';
        else if (cp >= 0x100 && cp <= 0x17F && cp != 0x138 && cp != 0x149) {
            bool oddLower = (cp >= 0x139 && cp <= 0x148) || (cp >= 0x179 && cp <= 0x17E);
            if (oddLower ? (cp % 2 == 0) : (cp % 2 == 1)) cp -= 1;
        }
        if (cp < 0x80) out += static_cast<char>(cp);
        else if (cp < 0x800) { out += static_cast<char>(0xC0 | (cp >> 6)); out += static_cast<char>(0x80 | (cp & 0x3F)); }
        i += len;
    }
    return out;
}

std::string hash_component(const std::string& vendor, const std::string& product, const std::string& part, const std::optional<std::string>& raw) {
    if (!raw) return kUnavailable;
    std::string t = *raw;
    t.erase(0, t.find_first_not_of(" \t\r\n"));
    if (t.empty()) return kUnavailable;
    t.erase(t.find_last_not_of(" \t\r\n") + 1);
    return sha256_hex(vendor + ":" + product + ":" + part + ":" + upper_utf8(t));
}

Status evaluate(const std::optional<Payload>& p, const std::string& product, const Fingerprint& machine, int64_t now, std::optional<int64_t> last_seen,
                const std::string& app_version) {
    if (!p) return Status::InvalidSignature;
    if (lower(p->product) != lower(product)) return Status::WrongProduct;
    if (!p->fingerprint.matches(machine, p->matching)) return Status::WrongMachine;
    if (p->suspended) return Status::Suspended;
    if (!app_version_allowed(p->max_app_version, app_version)) return Status::AppVersionNotAllowed;
    if (!last_seen) return Status::Unverified;
    if (now + 86400000LL < p->issued_at_ms || now + 600000LL < *last_seen) return Status::ClockTampered;
    if (p->expires_at_ms && now >= *p->expires_at_ms) return Status::Expired;
    if (now >= p->offline_until_ms) return Status::OfflineTooLong;
    return Status::Valid;
}

std::string root_device(const std::string& mountinfo) {
    size_t start = 0;
    while (start < mountinfo.size()) {
        size_t end = mountinfo.find('\n', start);
        if (end == std::string::npos) end = mountinfo.size();
        std::vector<std::string> f;
        size_t a = start;
        while (true) {  // split on single spaces, like the .NET SDK
            size_t b = mountinfo.find(' ', a);
            if (b == std::string::npos || b > end) { f.push_back(mountinfo.substr(a, end - a)); break; }
            f.push_back(mountinfo.substr(a, b - a));
            a = b + 1;
        }
        auto dash = std::find(f.begin(), f.end(), "-");
        size_t d = static_cast<size_t>(dash - f.begin());
        if (f.size() > 4 && f[4] == "/" && dash != f.end() && d > 0 && d + 2 < f.size()) return f[d + 2];
        start = end + 1;
    }
    return "";
}

}  // namespace licenserail
