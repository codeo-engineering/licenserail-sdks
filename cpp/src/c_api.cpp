#include "licenserail/licenserail_c.h"

#include "licenserail/client.hpp"

struct licenserail_client {
    licenserail::Client client;
    std::string message;
    std::string error_code;
};

extern "C" {

licenserail_client* licenserail_create(const char* server_url, const char* vendor, const char* product, const char* public_key_pem, const char* app_version,
                                       const char* storage_dir) {
    if (!server_url || !vendor || !product || !public_key_pem) return nullptr;
    licenserail::Options o;
    o.server_url = server_url;
    o.vendor = vendor;
    o.product = product;
    o.public_key_pem = public_key_pem;
    if (app_version) o.app_version = app_version;
    if (storage_dir) o.storage_dir = storage_dir;
    try {
        return new licenserail_client{licenserail::Client(o), {}, {}};
    } catch (...) {
        return nullptr;
    }
}

void licenserail_destroy(licenserail_client* c) { delete c; }

licenserail_status licenserail_check(licenserail_client* c) {
    if (!c) return LICENSERAIL_MISSING;
    auto r = c->client.check();
    // A refused refresh (clock_offset, app_version_not_allowed, license_suspended...) or "network"; "" when none was needed or it worked.
    c->error_code = c->client.last_error_code();
    c->message = !c->client.last_server_message().empty() && !c->error_code.empty() ? c->client.last_server_message() : licenserail::to_string(r.status);
    return static_cast<licenserail_status>(static_cast<int>(r.status));
}

int licenserail_refresh(licenserail_client* c) {
    if (!c) return 0;
    bool ok = c->client.refresh();
    c->error_code = ok ? "" : c->client.last_error_code().empty() ? "invalid_token" : c->client.last_error_code();
    c->message = ok ? "The license has been refreshed." : !c->client.last_server_message().empty() ? c->client.last_server_message() : c->error_code;
    return ok ? 1 : 0;
}

int licenserail_activate(licenserail_client* c, const char* key) {
    if (!c || !key) return 0;
    auto r = c->client.activate(key);
    c->message = r.message;
    c->error_code = r.error_code;
    return r.success ? 1 : 0;
}

int licenserail_deactivate(licenserail_client* c) {
    if (!c) return 0;
    auto r = c->client.deactivate();
    c->message = r.message;
    c->error_code = r.error_code;
    return r.success ? 1 : 0;
}

const char* licenserail_last_message(licenserail_client* c) { return c ? c->message.c_str() : ""; }

int licenserail_has_feature(licenserail_client* c, const char* code) {
    return c && code && c->client.license() && c->client.license()->has_feature(code) ? 1 : 0;
}

const char* licenserail_last_error_code(licenserail_client* c) { return c ? c->error_code.c_str() : ""; }

int licenserail_start_trial(licenserail_client* c, const char* key_id) {
    if (!c) return 0;
    auto r = c->client.start_trial(key_id ? key_id : "");
    c->message = r.message;
    c->error_code = r.error_code;
    return r.success ? 1 : 0;
}

int licenserail_borrow(licenserail_client* c, int hours) {
    if (!c) return 0;
    auto r = c->client.borrow(hours);
    c->message = r.message;
    c->error_code = r.error_code;
    return r.success ? 1 : 0;
}

int licenserail_return_borrow(licenserail_client* c) {
    if (!c) return 0;
    auto r = c->client.return_borrow();
    c->message = r.message;
    c->error_code = r.error_code;
    return r.success ? 1 : 0;
}

int licenserail_consume(licenserail_client* c, int count, int* uses, int* max_uses) {
    if (!c) return 0;
    auto r = c->client.consume(count);
    c->message = r.message;
    c->error_code = r.error_code;
    if (uses) *uses = r.uses;
    if (max_uses) *max_uses = r.max_uses;
    return r.success ? 1 : 0;
}

int licenserail_virtual_machine(licenserail_client* c) {
    if (!c) return -1;
    auto v = c->client.virtual_machine();
    return v ? (*v ? 1 : 0) : -1;
}

void licenserail_warm_up_virtual_machine_detection(licenserail_client* c) {
    if (c) c->client.warm_up_virtual_machine_detection();
}

void licenserail_set_virtual_machine(licenserail_client* c, int value) {
    if (c) c->client.set_virtual_machine(value < 0 ? std::nullopt : std::optional<bool>(value != 0));
}

void licenserail_set_send_machine_name(licenserail_client* c, int value) {
    if (c) c->client.set_send_machine_name(value != 0);
}

void licenserail_set_include_disk_id(licenserail_client* c, int value) {
    if (c) c->client.set_include_disk_id(value != 0);
}

void licenserail_set_include_board_id(licenserail_client* c, int value) {
    if (c) c->client.set_include_board_id(value != 0);
}

int licenserail_is_trial(licenserail_client* c) { return c && c->client.license() && c->client.license()->is_trial() ? 1 : 0; }
int licenserail_is_expired(licenserail_client* c) { return c && c->client.license() && c->client.license()->expired ? 1 : 0; }
int licenserail_in_grace(licenserail_client* c) { return c && c->client.license() && c->client.license()->in_grace() ? 1 : 0; }
long long licenserail_license_expires_at(licenserail_client* c) {
    return c && c->client.license() ? static_cast<long long>(c->client.license()->license_expires_at_ms.value_or(0)) : 0;
}

}  // extern "C"
