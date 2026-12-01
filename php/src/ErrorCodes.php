<?php

declare(strict_types=1);

namespace LicenseRail;

/**
 * Error codes the server (and the SDK) returns in ActivationResult::$errorCode. The server's message is shown when it sends one;
 * message() is the fallback. Only Licensing::REVOKING_CODES remove the local license.
 */
final class ErrorCodes
{
    public const NETWORK = 'network';
    public const BAD_REQUEST = 'bad_request';
    public const LICENSE_NOT_FOUND = 'license_not_found';
    public const WRONG_PRODUCT = 'wrong_product';
    public const LICENSE_SUSPENDED = 'license_suspended';
    public const LICENSE_EXPIRED = 'license_expired';
    public const LICENSE_IN_USE = 'license_in_use';
    public const ACTIVATION_REVOKED = 'activation_revoked';
    public const WRONG_MACHINE = 'wrong_machine';
    public const INVALID_TOKEN = 'invalid_token';
    public const LICENSE_REVOKED = 'license_revoked';
    public const SEAT_LIMIT_REACHED = 'seat_limit_reached';
    public const LEASE_EXPIRED = 'lease_expired';
    public const TENANT_SUSPENDED = 'tenant_suspended';
    public const INSUFFICIENT_BALANCE = 'insufficient_balance';
    public const RATE_LIMITED = 'rate_limited';
    public const DEVICE_NOT_IDENTIFIED = 'device_not_identified';
    public const TRIAL_UNAVAILABLE = 'trial_unavailable';
    public const TRIAL_ENDED = 'trial_ended';
    public const IP_BLOCKED = 'ip_blocked';
    public const DEACTIVATION_LIMIT_REACHED = 'deactivation_limit_reached';
    public const DEVICE_BANNED = 'device_banned';
    public const LICENSE_LOCKED = 'license_locked';
    public const CLOCK_OFFSET = 'clock_offset';
    public const APP_VERSION_NOT_ALLOWED = 'app_version_not_allowed';
    public const LOCATION_NOT_ALLOWED = 'location_not_allowed';
    public const BORROW_NOT_ALLOWED = 'borrow_not_allowed';
    public const SEAT_COOLING_DOWN = 'seat_cooling_down';
    public const USE_LIMIT_REACHED = 'use_limit_reached';
    public const VIRTUAL_MACHINE_NOT_ALLOWED = 'virtual_machine_not_allowed';
    /** SDK only: there is no license on this site (consume, borrow). */
    public const NO_LICENSE = 'no_license';

    private const MESSAGES = [
        self::NETWORK => 'Could not connect to the license server.',
        self::TRIAL_UNAVAILABLE => 'This software has no trial. Contact your software vendor.',
        self::TRIAL_ENDED => 'The trial has ended. Enter a license key to continue.',
        self::IP_BLOCKED => 'Licensing from this network is blocked. Contact your software vendor.',
        self::DEACTIVATION_LIMIT_REACHED => 'This license has been removed from computers as often as allowed. Contact your software vendor.',
        self::DEVICE_BANNED => 'This device may not use the license. Contact your software vendor.',
        self::LICENSE_LOCKED => 'New activations of this license are locked after too many attempts. Contact your software vendor.',
        self::CLOCK_OFFSET => "This computer's date or time is wrong. Correct it and try again.",
        self::APP_VERSION_NOT_ALLOWED => 'This version of the app may not use the license.',
        self::LOCATION_NOT_ALLOWED => 'The license may not be used from this country or network.',
        self::BORROW_NOT_ALLOWED => "This license can't be borrowed for offline use, or not for that long.",
        self::SEAT_COOLING_DOWN => 'A seat was released recently; try again in a few minutes.',
        self::USE_LIMIT_REACHED => 'All uses of this license are used up.',
        self::VIRTUAL_MACHINE_NOT_ALLOWED => "This license can't be used on a virtual machine.",
        self::NO_LICENSE => 'There is no license on this site.',
    ];

    /** A default English message for a code (null when there is none). */
    public static function message(?string $code): ?string
    {
        return $code === null ? null : (self::MESSAGES[$code] ?? null);
    }
}
