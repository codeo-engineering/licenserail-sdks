/* LicenseRail C ABI: a stable C interface over the C++ client (for C, Delphi, Python ctypes, game engines...). */
#ifndef LICENSERAIL_C_H
#define LICENSERAIL_C_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct licenserail_client licenserail_client;

/* Status values match the shared statuses: 0 Valid, 1 Missing, 2 InvalidSignature, 3 WrongProduct, 4 WrongMachine, 5 Expired,
   6 OfflineTooLong, 7 ClockTampered, 8 Unverified, 9 Suspended, 10 AppVersionNotAllowed (newer than the license's maxAppVersion). */
typedef enum {
    LICENSERAIL_VALID = 0, LICENSERAIL_MISSING, LICENSERAIL_INVALID_SIGNATURE, LICENSERAIL_WRONG_PRODUCT, LICENSERAIL_WRONG_MACHINE,
    LICENSERAIL_EXPIRED, LICENSERAIL_OFFLINE_TOO_LONG, LICENSERAIL_CLOCK_TAMPERED, LICENSERAIL_UNVERIFIED, LICENSERAIL_SUSPENDED,
    LICENSERAIL_APP_VERSION_NOT_ALLOWED
} licenserail_status;

/* Returns NULL on invalid arguments. storage_dir may be NULL (per-user default). */
licenserail_client* licenserail_create(const char* server_url, const char* vendor, const char* product, const char* public_key_pem, const char* app_version,
                                       const char* storage_dir);
void licenserail_destroy(licenserail_client* client);

/* Sets licenserail_last_error_code to the code of a refused refresh (e.g. "clock_offset", "license_suspended") or "network"; "" when
   no refresh was needed or it worked. */
licenserail_status licenserail_check(licenserail_client* client);
/* Fresh token now (floating: a heartbeat). Returns 1 on success; otherwise licenserail_last_error_code says why (the server's code,
   "network", "no_license"). */
int licenserail_refresh(licenserail_client* client);
/* Returns 1 on success. The message (UTF-8) stays valid until the next call on this client. */
int licenserail_activate(licenserail_client* client, const char* license_key);
int licenserail_deactivate(licenserail_client* client);
const char* licenserail_last_message(licenserail_client* client);
/* The error code (e.g. "device_banned", "clock_offset", "use_limit_reached") of the last failed call; "" after a success. */
const char* licenserail_last_error_code(licenserail_client* client);
int licenserail_has_feature(licenserail_client* client, const char* code);

/* Keyless trial: key_id is the environment's public signing key id. Returns 1 on success. */
int licenserail_start_trial(licenserail_client* client, const char* key_id);
/* Floating: keeps the seat for offline use for `hours` (at least 1; "bad_request" without a request otherwise, and during a keyless
   trial). Returns 1 on success. */
int licenserail_borrow(licenserail_client* client, int hours);
/* Floating: returns the borrowed seat early (the same as releasing it with licenserail_deactivate); "borrow_not_allowed" without a
   request when the license isn't floating. Returns 1 on success. */
int licenserail_return_borrow(licenserail_client* client);
/* Use counting: consumes `count` uses (at least 1; "bad_request" without a request otherwise, and during a keyless trial);
   uses/max_uses (may be NULL) receive the counter. Returns 1 on success. */
int licenserail_consume(licenserail_client* client, int count, int* uses, int* max_uses);
/* 1 virtual machine or container, 0 not detected, -1 detection off (detected on the first call). */
int licenserail_virtual_machine(licenserail_client* client);
/* Starts detection in the background now and returns at once (so the first activation or trial doesn't wait); does nothing when
   detection is off or set by licenserail_set_virtual_machine. */
void licenserail_warm_up_virtual_machine_detection(licenserail_client* client);
/* Overrides detection: 1 or 0 is sent as virtualMachine, -1 sends nothing. */
void licenserail_set_virtual_machine(licenserail_client* client, int value);
/* 0: no device name is sent, and the dashboard shows a new device as "Unknown" (a device already registered keeps the name it had;
   the C ABI can't pass a name, so from C none is ever sent); 1 (default): "Device". */
void licenserail_set_send_machine_name(licenserail_client* client, int value);
/* 0: the disk id / board id isn't collected or sent and is sent as "none" (on macOS the system query that gives the serial number
   also returns the board id, and it is discarded); 1 (default): collected. Set right after licenserail_create, before
   licenserail_check or licenserail_activate (check already collects the fingerprint when a license is stored). Decide before you
   ship: turning the board id off on a device that is already activated (or turning either one off under the strict matching
   strategy) makes it stop matching (wrong_machine); deactivate first, then activate again. With the disk id off and no board id
   (the board id off too, or one the device can't read, e.g. Linux without root), the device is identified only by machine id and
   host name; if either is missing, activation fails with device_not_identified. */
void licenserail_set_include_disk_id(licenserail_client* client, int value);
void licenserail_set_include_board_id(licenserail_client* client, int value);
/* License rules of the current license: 1/0. */
int licenserail_is_trial(licenserail_client* client);
int licenserail_is_expired(licenserail_client* client);
int licenserail_in_grace(licenserail_client* client);
/* The license's own expiry in Unix milliseconds, for showing to the user (never enforced); 0 = perpetual, not sent, or no license. */
long long licenserail_license_expires_at(licenserail_client* client);

#ifdef __cplusplus
}
#endif
#endif
