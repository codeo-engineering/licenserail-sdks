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
    /** The key and the public key in the app are from different environments (Test and Live). */
    public const WRONG_ENVIRONMENT = 'wrong_environment';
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
    /** The host has more users than the license allows (the vendor chose to block). */
    public const HOST_USER_LIMIT_EXCEEDED = 'host_user_limit_exceeded';
    public const TRIAL_UNAVAILABLE = 'trial_unavailable';
    /** The host installation couldn't be confirmed, so a keyless trial can't start. */
    public const TRIAL_HOST_UNVERIFIED = 'trial_host_unverified';
    public const TRIAL_ENDED = 'trial_ended';
    public const IP_BLOCKED = 'ip_blocked';
    public const DEACTIVATION_LIMIT_REACHED = 'deactivation_limit_reached';
    public const DEVICE_BANNED = 'device_banned';
    public const LICENSE_LOCKED = 'license_locked';
    public const CLOCK_OFFSET = 'clock_offset';
    public const APP_VERSION_NOT_ALLOWED = 'app_version_not_allowed';
    public const LOCATION_NOT_ALLOWED = 'location_not_allowed';
    /** The product's customer portal is off. */
    public const PORTAL_DISABLED = 'portal_disabled';
    public const BORROW_NOT_ALLOWED = 'borrow_not_allowed';
    public const SEAT_COOLING_DOWN = 'seat_cooling_down';
    public const USE_LIMIT_REACHED = 'use_limit_reached';
    public const VIRTUAL_MACHINE_NOT_ALLOWED = 'virtual_machine_not_allowed';
    /** SDK only: there is no license on this site (consume, borrow). */
    public const NO_LICENSE = 'no_license';

    /** The English fallback for every code, the same in every LicenseRail SDK (test-vectors/error-messages.json). */
    public const MESSAGES = [
        self::LICENSE_NOT_FOUND => 'The license key was not found.',
        self::WRONG_PRODUCT => 'This license key is not for this product.',
        self::WRONG_ENVIRONMENT => "This license key doesn't work with this build of the app: one is for testing, the other for release. Contact your software vendor.",
        self::LICENSE_SUSPENDED => 'The license has been suspended.',
        self::LICENSE_EXPIRED => 'The license has expired.',
        self::LICENSE_IN_USE => 'The license is already in use on another device.',
        self::ACTIVATION_REVOKED => 'The license was removed from this device.',
        self::WRONG_MACHINE => 'The license belongs to another device.',
        self::INVALID_TOKEN => 'The license file is invalid. Activate it again.',
        self::BAD_REQUEST => 'The request was incomplete or invalid.',
        self::LICENSE_REVOKED => 'The license has been revoked.',
        self::SEAT_LIMIT_REACHED => 'The license is already in use on its maximum number of devices.',
        self::LEASE_EXPIRED => 'The floating license lease has expired.',
        self::TENANT_SUSPENDED => "This software can't be licensed right now. Contact your software vendor.",
        self::INSUFFICIENT_BALANCE => "This software can't be activated right now. Contact your software vendor.",
        self::RATE_LIMITED => 'Too many requests. Try again later.',
        self::DEVICE_NOT_IDENTIFIED => "This device can't be identified, so a license can't be activated on it.",
        self::HOST_USER_LIMIT_EXCEEDED => 'This installation has more users than the license allows. Contact your software vendor.',
        self::TRIAL_UNAVAILABLE => 'This software has no trial. Contact your software vendor.',
        self::TRIAL_HOST_UNVERIFIED => "This installation couldn't be confirmed, so a trial can't start. Contact your software vendor.",
        self::IP_BLOCKED => 'Requests from this network are blocked.',
        self::DEACTIVATION_LIMIT_REACHED => "This license can't be removed from more devices. Contact your software vendor.",
        self::DEVICE_BANNED => 'This device is not allowed to use the license.',
        self::LICENSE_LOCKED => 'The license is locked after too many activation attempts. Contact your software vendor.',
        self::CLOCK_OFFSET => "This device's date or time is wrong. Correct it and try again.",
        self::APP_VERSION_NOT_ALLOWED => "This license doesn't cover this version of the app.",
        self::LOCATION_NOT_ALLOWED => "The license can't be used from this location or network.",
        self::PORTAL_DISABLED => 'The customer portal is turned off. Contact your software vendor.',
        self::BORROW_NOT_ALLOWED => "This license can't be borrowed for offline use.",
        self::SEAT_COOLING_DOWN => 'A seat was released recently. Try again in a few minutes.',
        self::USE_LIMIT_REACHED => 'All uses of this license are used up.',
        self::VIRTUAL_MACHINE_NOT_ALLOWED => "The license can't be used on a virtual machine.",
        self::TRIAL_ENDED => 'The trial has ended.',
        self::NETWORK => 'Could not connect to the license server.',
        self::NO_LICENSE => 'There is no license on this device.',
    ];

    /** A default English message for a code (null when there is none). */
    public static function message(?string $code): ?string
    {
        return $code === null ? null : (self::MESSAGES[$code] ?? null);
    }

    /** The server's message when it sent one, else the fallback for its code, else "Server error.". */
    public static function messageOr(?string $code, ?string $serverMessage): string
    {
        if ($serverMessage !== null && $serverMessage !== '') {
            return $serverMessage;
        }
        return self::message($code) ?? 'Server error.';
    }
}
