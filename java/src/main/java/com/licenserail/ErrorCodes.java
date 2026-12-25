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
    /** The key and the public key in the app are from different environments (Test and Live). */
    public static final String WRONG_ENVIRONMENT = "wrong_environment";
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
    /** The host has more users than the license allows (the vendor chose to block). */
    public static final String HOST_USER_LIMIT_EXCEEDED = "host_user_limit_exceeded";
    public static final String TRIAL_UNAVAILABLE = "trial_unavailable";
    /** The host installation couldn't be confirmed, so a keyless trial can't start. */
    public static final String TRIAL_HOST_UNVERIFIED = "trial_host_unverified";
    public static final String TRIAL_ENDED = "trial_ended";
    public static final String IP_BLOCKED = "ip_blocked";
    public static final String DEACTIVATION_LIMIT_REACHED = "deactivation_limit_reached";
    public static final String DEVICE_BANNED = "device_banned";
    public static final String LICENSE_LOCKED = "license_locked";
    public static final String CLOCK_OFFSET = "clock_offset";
    public static final String APP_VERSION_NOT_ALLOWED = "app_version_not_allowed";
    public static final String LOCATION_NOT_ALLOWED = "location_not_allowed";
    /** The product's customer portal is off. */
    public static final String PORTAL_DISABLED = "portal_disabled";
    public static final String BORROW_NOT_ALLOWED = "borrow_not_allowed";
    public static final String SEAT_COOLING_DOWN = "seat_cooling_down";
    public static final String USE_LIMIT_REACHED = "use_limit_reached";
    public static final String VIRTUAL_MACHINE_NOT_ALLOWED = "virtual_machine_not_allowed";
    /** SDK only: there is no license on this device (consume, borrow). */
    public static final String NO_LICENSE = "no_license";

    // The English fallback for every code, the same in every LicenseRail SDK (test-vectors/error-messages.json).
    // Map.of needs Android API 30; the SDK supports API 26.
    private static final Map<String, String> MESSAGES;
    static {
        Map<String, String> m = new java.util.LinkedHashMap<>();
        m.put(LICENSE_NOT_FOUND, "The license key was not found.");
        m.put(WRONG_PRODUCT, "This license key is not for this product.");
        m.put(WRONG_ENVIRONMENT, "This license key doesn't work with this build of the app: one is for testing, the other for release. Contact your software vendor.");
        m.put(LICENSE_SUSPENDED, "The license has been suspended.");
        m.put(LICENSE_EXPIRED, "The license has expired.");
        m.put(LICENSE_IN_USE, "The license is already in use on another device.");
        m.put(ACTIVATION_REVOKED, "The license was removed from this device.");
        m.put(WRONG_MACHINE, "The license belongs to another device.");
        m.put(INVALID_TOKEN, "The license file is invalid. Activate it again.");
        m.put(BAD_REQUEST, "The request was incomplete or invalid.");
        m.put(LICENSE_REVOKED, "The license has been revoked.");
        m.put(SEAT_LIMIT_REACHED, "The license is already in use on its maximum number of devices.");
        m.put(LEASE_EXPIRED, "The floating license lease has expired.");
        m.put(TENANT_SUSPENDED, "This software can't be licensed right now. Contact your software vendor.");
        m.put(INSUFFICIENT_BALANCE, "This software can't be activated right now. Contact your software vendor.");
        m.put(RATE_LIMITED, "Too many requests. Try again later.");
        m.put(DEVICE_NOT_IDENTIFIED, "This device can't be identified, so a license can't be activated on it.");
        m.put(HOST_USER_LIMIT_EXCEEDED, "This installation has more users than the license allows. Contact your software vendor.");
        m.put(TRIAL_UNAVAILABLE, "This software has no trial. Contact your software vendor.");
        m.put(TRIAL_HOST_UNVERIFIED, "This installation couldn't be confirmed, so a trial can't start. Contact your software vendor.");
        m.put(IP_BLOCKED, "Requests from this network are blocked.");
        m.put(DEACTIVATION_LIMIT_REACHED, "This license can't be removed from more devices. Contact your software vendor.");
        m.put(DEVICE_BANNED, "This device is not allowed to use the license.");
        m.put(LICENSE_LOCKED, "The license is locked after too many activation attempts. Contact your software vendor.");
        m.put(CLOCK_OFFSET, "This device's date or time is wrong. Correct it and try again.");
        m.put(APP_VERSION_NOT_ALLOWED, "This license doesn't cover this version of the app.");
        m.put(LOCATION_NOT_ALLOWED, "The license can't be used from this location or network.");
        m.put(PORTAL_DISABLED, "The customer portal is turned off. Contact your software vendor.");
        m.put(BORROW_NOT_ALLOWED, "This license can't be borrowed for offline use.");
        m.put(SEAT_COOLING_DOWN, "A seat was released recently. Try again in a few minutes.");
        m.put(USE_LIMIT_REACHED, "All uses of this license are used up.");
        m.put(VIRTUAL_MACHINE_NOT_ALLOWED, "The license can't be used on a virtual machine.");
        m.put(TRIAL_ENDED, "The trial has ended.");
        m.put(NETWORK, "Could not connect to the license server.");
        m.put(NO_LICENSE, "There is no license on this device.");
        MESSAGES = java.util.Collections.unmodifiableMap(m);
    }

    /** A default English message for a code (null when there is none). */
    public static String message(String code) { return code == null ? null : MESSAGES.get(code); }

    /** The server's message when it sent one, else the fallback for its code, else "Server error.". */
    public static String message(String code, String serverMessage) {
        if (serverMessage != null && !serverMessage.isEmpty()) return serverMessage;
        String m = message(code);
        return m != null ? m : "Server error.";
    }

    /** Every code with its fallback message (read-only). */
    public static Map<String, String> messages() { return MESSAGES; }
}
