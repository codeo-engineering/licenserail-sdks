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
    public const string TrialUnavailable = "trial_unavailable";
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
    /// <summary>Floating borrowing is off for the license, or more hours were asked than it allows.</summary>
    public const string BorrowNotAllowed = "borrow_not_allowed";
    /// <summary>A seat was just released by another device and can't be taken yet.</summary>
    public const string SeatCoolingDown = "seat_cooling_down";
    /// <summary>All uses of the license are used up.</summary>
    public const string UseLimitReached = "use_limit_reached";
    /// <summary>The product doesn't allow new activations or trials on virtual machines.</summary>
    public const string VirtualMachineNotAllowed = "virtual_machine_not_allowed";
}
