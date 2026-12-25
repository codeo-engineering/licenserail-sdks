namespace LicenseRail;

/// <summary>
/// The <c>code</c> values the client API returns (<see cref="ActivationResult.ErrorCode"/>, <see cref="UseResult.ErrorCode"/>).
/// The server's <c>message</c> next to the code is written for the user.
/// </summary>
public static class ErrorCodes
{
    public const string BadRequest = "bad_request";
    /// <summary>Returned by the SDK without a request: there is no license on this device (borrow, consume).</summary>
    public const string NoLicense = "no_license";
    public const string Network = "network";
    public const string LicenseNotFound = "license_not_found";
    public const string WrongProduct = "wrong_product";
    /// <summary>The key and the public key in the app are from different environments (Test and Live).</summary>
    public const string WrongEnvironment = "wrong_environment";
    public const string LicenseSuspended = "license_suspended";
    public const string LicenseExpired = "license_expired";
    public const string LicenseRevoked = "license_revoked";
    public const string LicenseInUse = "license_in_use";
    public const string ActivationRevoked = "activation_revoked";
    public const string WrongMachine = "wrong_machine";
    public const string InvalidToken = "invalid_token";
    public const string SeatLimitReached = "seat_limit_reached";
    public const string LeaseExpired = "lease_expired";
    public const string TenantSuspended = "tenant_suspended";
    public const string InsufficientBalance = "insufficient_balance";
    public const string RateLimited = "rate_limited";
    public const string DeviceNotIdentified = "device_not_identified";
    /// <summary>The host has more users than the license allows (the vendor chose to block).</summary>
    public const string HostUserLimitExceeded = "host_user_limit_exceeded";
    public const string TrialUnavailable = "trial_unavailable";
    /// <summary>The host installation couldn't be confirmed, so a keyless trial can't start.</summary>
    public const string TrialHostUnverified = "trial_host_unverified";
    public const string TrialEnded = "trial_ended";
    /// <summary>The vendor blocked the address the request came from.</summary>
    public const string IpBlocked = "ip_blocked";
    /// <summary>This device used up the license's lifetime deactivations; only the vendor can free the seat.</summary>
    public const string DeactivationLimitReached = "deactivation_limit_reached";
    /// <summary>The vendor banned this device from the license.</summary>
    public const string DeviceBanned = "device_banned";
    /// <summary>Too many failed activations: new devices are locked until the vendor unlocks the license.</summary>
    public const string LicenseLocked = "license_locked";
    /// <summary>The device clock is too far from the server's.</summary>
    public const string ClockOffset = "clock_offset";
    /// <summary>The app version is older than the product's minimum or newer than the license's maximum.</summary>
    public const string AppVersionNotAllowed = "app_version_not_allowed";
    /// <summary>The license can't be used from this country or network.</summary>
    public const string LocationNotAllowed = "location_not_allowed";
    /// <summary>The product's customer portal is off.</summary>
    public const string PortalDisabled = "portal_disabled";
    /// <summary>Floating borrowing is off for the license, or more hours were asked than it allows.</summary>
    public const string BorrowNotAllowed = "borrow_not_allowed";
    /// <summary>A seat was just released by another device and can't be taken yet.</summary>
    public const string SeatCoolingDown = "seat_cooling_down";
    /// <summary>All uses of the license are used up.</summary>
    public const string UseLimitReached = "use_limit_reached";
    /// <summary>The product doesn't allow new activations or trials on virtual machines.</summary>
    public const string VirtualMachineNotAllowed = "virtual_machine_not_allowed";

    /// <summary>
    /// The English fallback message for each code, the same in every LicenseRail SDK. The server's own message is shown when the
    /// response has one; this text is used only when it is missing.
    /// </summary>
    public static IReadOnlyDictionary<string, string> Messages { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["license_not_found"] = "The license key was not found.",
        ["wrong_product"] = "This license key is not for this product.",
        ["wrong_environment"] = "This license key doesn't work with this build of the app: one is for testing, the other for release. Contact your software vendor.",
        ["license_suspended"] = "The license has been suspended.",
        ["license_expired"] = "The license has expired.",
        ["license_in_use"] = "The license is already in use on another device.",
        ["activation_revoked"] = "The license was removed from this device.",
        ["wrong_machine"] = "The license belongs to another device.",
        ["invalid_token"] = "The license file is invalid. Activate it again.",
        ["bad_request"] = "The request was incomplete or invalid.",
        ["license_revoked"] = "The license has been revoked.",
        ["seat_limit_reached"] = "The license is already in use on its maximum number of devices.",
        ["lease_expired"] = "The floating license lease has expired.",
        ["tenant_suspended"] = "This software can't be licensed right now. Contact your software vendor.",
        ["insufficient_balance"] = "This software can't be activated right now. Contact your software vendor.",
        ["rate_limited"] = "Too many requests. Try again later.",
        ["device_not_identified"] = "This device can't be identified, so a license can't be activated on it.",
        ["host_user_limit_exceeded"] = "This installation has more users than the license allows. Contact your software vendor.",
        ["trial_unavailable"] = "This software has no trial. Contact your software vendor.",
        ["trial_host_unverified"] = "This installation couldn't be confirmed, so a trial can't start. Contact your software vendor.",
        ["ip_blocked"] = "Requests from this network are blocked.",
        ["deactivation_limit_reached"] = "This license can't be removed from more devices. Contact your software vendor.",
        ["device_banned"] = "This device is not allowed to use the license.",
        ["license_locked"] = "The license is locked after too many activation attempts. Contact your software vendor.",
        ["clock_offset"] = "This device's date or time is wrong. Correct it and try again.",
        ["app_version_not_allowed"] = "This license doesn't cover this version of the app.",
        ["location_not_allowed"] = "The license can't be used from this location or network.",
        ["portal_disabled"] = "The customer portal is turned off. Contact your software vendor.",
        ["borrow_not_allowed"] = "This license can't be borrowed for offline use.",
        ["seat_cooling_down"] = "A seat was released recently. Try again in a few minutes.",
        ["use_limit_reached"] = "All uses of this license are used up.",
        ["virtual_machine_not_allowed"] = "The license can't be used on a virtual machine.",
        ["trial_ended"] = "The trial has ended.",
        ["network"] = "Could not connect to the license server.",
        ["no_license"] = "There is no license on this device.",
    };

    /// <summary>The message for a failure: <paramref name="serverMessage"/> when it isn't empty, else the fallback text for
    /// <paramref name="code"/>, else "Server error.".</summary>
    public static string Message(string? code, string? serverMessage = null) =>
        !string.IsNullOrEmpty(serverMessage) ? serverMessage
        : code is not null && Messages.TryGetValue(code, out string? m) ? m
        : "Server error.";
}
