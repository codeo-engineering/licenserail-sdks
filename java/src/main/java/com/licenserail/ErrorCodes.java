package com.licenserail;

import java.util.Map;

/**
 * Error codes the server (and the SDK) returns in {@link LicenseClient.ActivationResult#errorCode()}. The server's message is
 * shown when it sends one; {@link #message(String)} is the fallback. Only {@link Licensing#REVOKING_CODES} remove the local license.
 */
public final class ErrorCodes {
    private ErrorCodes() {}

    public static final String NETWORK = "network";
    public static final String BAD_REQUEST = "bad_request";
    public static final String LICENSE_NOT_FOUND = "license_not_found";
    public static final String WRONG_PRODUCT = "wrong_product";
    public static final String LICENSE_SUSPENDED = "license_suspended";
    public static final String LICENSE_EXPIRED = "license_expired";
    public static final String LICENSE_IN_USE = "license_in_use";
    public static final String ACTIVATION_REVOKED = "activation_revoked";
    public static final String WRONG_MACHINE = "wrong_machine";
    public static final String INVALID_TOKEN = "invalid_token";
    public static final String LICENSE_REVOKED = "license_revoked";
    public static final String SEAT_LIMIT_REACHED = "seat_limit_reached";
    public static final String LEASE_EXPIRED = "lease_expired";
    public static final String TENANT_SUSPENDED = "tenant_suspended";
    public static final String INSUFFICIENT_BALANCE = "insufficient_balance";
    public static final String RATE_LIMITED = "rate_limited";
    public static final String DEVICE_NOT_IDENTIFIED = "device_not_identified";
    public static final String TRIAL_UNAVAILABLE = "trial_unavailable";
    public static final String TRIAL_ENDED = "trial_ended";
    public static final String IP_BLOCKED = "ip_blocked";
    public static final String DEACTIVATION_LIMIT_REACHED = "deactivation_limit_reached";
    public static final String DEVICE_BANNED = "device_banned";
    public static final String LICENSE_LOCKED = "license_locked";
    public static final String CLOCK_OFFSET = "clock_offset";
    public static final String APP_VERSION_NOT_ALLOWED = "app_version_not_allowed";
    public static final String LOCATION_NOT_ALLOWED = "location_not_allowed";
    public static final String BORROW_NOT_ALLOWED = "borrow_not_allowed";
    public static final String SEAT_COOLING_DOWN = "seat_cooling_down";
    public static final String USE_LIMIT_REACHED = "use_limit_reached";
    public static final String VIRTUAL_MACHINE_NOT_ALLOWED = "virtual_machine_not_allowed";
    /** SDK only: there is no license on this device (consume, borrow). */
    public static final String NO_LICENSE = "no_license";

    // Map.of needs Android API 30; the SDK supports API 26.
    private static final Map<String, String> MESSAGES;
    static {
        Map<String, String> m = new java.util.HashMap<>();
        m.put(NETWORK, "Could not connect to the license server.");
        m.put(TRIAL_UNAVAILABLE, "This software has no trial. Contact your software vendor.");
        m.put(TRIAL_ENDED, "The trial has ended. Enter a license key to continue.");
        m.put(IP_BLOCKED, "Licensing from this network is blocked. Contact your software vendor.");
        m.put(DEACTIVATION_LIMIT_REACHED, "This license has been removed from computers as often as allowed. Contact your software vendor.");
        m.put(DEVICE_BANNED, "This device may not use the license. Contact your software vendor.");
        m.put(LICENSE_LOCKED, "New activations of this license are locked after too many attempts. Contact your software vendor.");
        m.put(CLOCK_OFFSET, "This computer's date or time is wrong. Correct it and try again.");
        m.put(APP_VERSION_NOT_ALLOWED, "This version of the app may not use the license.");
        m.put(LOCATION_NOT_ALLOWED, "The license may not be used from this country or network.");
        m.put(BORROW_NOT_ALLOWED, "This license can't be borrowed for offline use, or not for that long.");
        m.put(SEAT_COOLING_DOWN, "A seat was released recently; try again in a few minutes.");
        m.put(USE_LIMIT_REACHED, "All uses of this license are used up.");
        m.put(VIRTUAL_MACHINE_NOT_ALLOWED, "This license can't be used on a virtual machine.");
        m.put(NO_LICENSE, "There is no license on this device.");
        MESSAGES = java.util.Collections.unmodifiableMap(m);
    }

    /** A default English message for a code (null when there is none). */
    public static String message(String code) { return code == null ? null : MESSAGES.get(code); }
}
