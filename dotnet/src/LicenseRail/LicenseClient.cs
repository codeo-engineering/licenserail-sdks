using System.Globalization;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LicenseRail;

public sealed class LicenseClientOptions
{
    /// <summary>Base URL of the licensing service, e.g. https://api.licenserail.com</summary>
    public required Uri ServerUrl { get; init; }
    /// <summary>Your organization ID from the dashboard (ten_...; part of every device identity).</summary>
    public required string Vendor { get; init; }
    /// <summary>The product code from the dashboard.</summary>
    public required string Product { get; init; }
    /// <summary>The environment's public key (PEM).</summary>
    public required string PublicKeyPem { get; init; }
    /// <summary>The environment's signing key id (public, shown with the public key); needed only for <see cref="LicenseClient.StartTrialAsync"/>.</summary>
    public string? KeyId { get; init; }
    /// <summary>License file and run history folder; default: a per-user folder.</summary>
    public string? StorageDirectory { get; init; }
    /// <summary>The app's version: sent to the server and checked offline against the license's maxAppVersion.</summary>
    public string? AppVersion { get; init; }
    /// <summary>Refresh online on every check (default: only when the token says it is due).</summary>
    public bool RefreshOnStartup { get; init; }
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>The device name sent with activations, floating checkouts and trials (a name passed to <see cref="LicenseClient.ActivateAsync"/> wins).</summary>
    public string? MachineName { get; init; }
    /// <summary>
    /// Send the computer's host name as the device name when the app passes none (default true). false: no device name is sent
    /// unless the app passes one (<see cref="MachineName"/>, or the <c>machineName</c> argument of <see cref="LicenseClient.ActivateAsync"/>);
    /// the dashboard then shows a new device as "Unknown" (a device already registered keeps the name it had).
    /// </summary>
    public bool SendMachineName { get; init; } = true;
    /// <summary>
    /// Read the disk identifier for the device fingerprint (default true). false: it isn't read (no command runs and no file is read
    /// for it) and the fingerprint's <c>diskId</c> is "none". Decide before you ship: turning the board ID off on a device that is
    /// already activated (or turning either one off under the strict matching strategy) makes it stop matching (wrong_machine);
    /// deactivate first, then activate again. With the disk ID off and no board ID (<see cref="IncludeBoardId"/> off too, or one the
    /// device can't read, e.g. Linux without root), the device is identified only by machine ID and host name; if either is missing,
    /// activation fails with device_not_identified. No effect when the app supplies its own fingerprint.
    /// </summary>
    public bool IncludeDiskId { get; init; } = true;
    /// <summary>
    /// Read the board (hardware UUID) identifier for the device fingerprint (default true). false: it isn't collected or sent (on
    /// macOS the system query that gives the serial number also returns it, and the SDK discards it) and the fingerprint's
    /// <c>boardId</c> is "none". Decide before you ship: turning the board ID off on a device that is already activated (or turning
    /// either one off under the strict matching strategy) makes it stop matching (wrong_machine); deactivate first, then activate
    /// again. With the disk ID off too, the device is identified only by machine ID and host name (see <see cref="IncludeDiskId"/>).
    /// No effect when the app supplies its own fingerprint.
    /// </summary>
    public bool IncludeBoardId { get; init; } = true;
    /// <summary>Overrides virtual machine detection with this answer.</summary>
    public bool? VirtualMachine { get; init; }
    /// <summary>Detect virtual machines and containers and send the result (default true). false: <c>virtualMachine</c> is not sent.</summary>
    public bool DetectVirtualMachine { get; init; } = true;
    /// <summary>Don't write the "Test license" warning to stderr (default false: written once per process).</summary>
    public bool SuppressTestLicenseWarning { get; init; }
}

public sealed record ActivationResult(bool Success, string? ErrorCode, string Message)
{
    /// <summary>On a refusal with a Retry-After header (rate_limited): the seconds to wait before trying again.</summary>
    public int? RetryAfterSeconds { get; init; }
}

/// <summary>Result of <see cref="LicenseClient.ConsumeAsync"/>: the license's use counter after the use, or why it was refused.</summary>
public sealed record UseResult(bool Success, int? Uses, int? MaxUses, string? ErrorCode, string Message)
{
    /// <summary>On a refusal with a Retry-After header (rate_limited): the seconds to wait before trying again.</summary>
    public int? RetryAfterSeconds { get; init; }
}

/// <summary>Read-only view of the current license.</summary>
public sealed class License(LicensePayload payload)
{
    public LicensePayload Payload { get; } = payload;
    public string Key => Payload.LicenseKey;
    public string Customer => Payload.Customer;
    public string Kind => Payload.Kind;
    /// <summary>What the offline check enforces: the end of grace when there are grace days; null when perpetual or when the
    /// expiration strategy keeps the license working after expiry. Show <see cref="LicenseExpiresAt"/> to the user instead.</summary>
    public DateTimeOffset? ExpiresAt => Payload.ExpiresAt;
    /// <summary>The license's own expiry, for showing to the user (null = perpetual); never enforced.</summary>
    public DateTimeOffset? LicenseExpiresAt => Payload.LicenseExpiresAt;
    public DateTimeOffset OfflineUntil => Payload.OfflineUntil;
    public bool IsTest => Payload.Test == true;
    public bool IsFloating => Payload.Floating == true;
    /// <summary>
    /// A keyless trial (<see cref="LicenseClient.StartTrialAsync"/>): the token says <c>trial: true</c>. A keyed license of kind
    /// "trial" is an ordinary license (see <see cref="Kind"/>): it refreshes and deactivates on the server.
    /// </summary>
    public bool IsTrial => Payload.Trial == true;
    public IReadOnlyList<string> Features => Payload.Entitlements ?? [];
    public System.Text.Json.Nodes.JsonObject? Metadata => Payload.Metadata;
    public bool HasFeature(string code) => Features.Contains(code);
    /// <summary>Device matching applied offline: "default", "strict" or "loose".</summary>
    public string Matching => Payload.Matching ?? "default";
    /// <summary>The newest app version this license may run; null = any.</summary>
    public string? MaxAppVersion => Payload.MaxAppVersion;
    /// <summary>The license has expired but keeps working (expiration strategy maintain or allow); show a renewal notice.</summary>
    public bool IsExpired => Payload.Expired == true;
    /// <summary>The license expired and works until <see cref="GraceUntil"/> (grace period).</summary>
    public bool IsInGrace => Payload.GraceUntil is not null;
    public DateTimeOffset? GraceUntil => Payload.GraceUntil;
    /// <summary>Floating: the seat is borrowed for offline use until this time.</summary>
    public DateTimeOffset? BorrowedUntil => Payload.BorrowedUntil;
    public bool IsBorrowed => Payload.BorrowedUntil is not null;
    /// <summary>Use counting: the license's limit, and the uses when the token was issued.</summary>
    public int? MaxUses => Payload.MaxUses;
    public int? Uses => Payload.Uses;
    /// <summary>More devices are active than the license's seats (overdraft).</summary>
    public bool IsOverage => Payload.Overage == true;
}

/// <summary>Current state: the evaluation plus the license it was made on.</summary>
public sealed record LicenseState(LicenseStatus Status, License? License)
{
    public bool IsValid => Status == LicenseStatus.Valid;
}

/// <summary>
/// Licensing for a vendor's app: offline verification on every start, online refresh when due, activation, deactivation,
/// keyless trials, floating leases (with borrowing) and use counting. Needs only the public key; never put an API key in an app.
/// </summary>
public sealed class LicenseClient : IDisposable
{
    /// <summary>
    /// Refusals that remove the local license. license_expired isn't one: the server keeps the device activated, so the license
    /// stays, is reported <see cref="LicenseStatus.Expired"/> and is refreshed again; a renewal makes it valid without the key.
    /// </summary>
    public static readonly IReadOnlySet<string> RevokingCodes = new HashSet<string>
    {
        "license_not_found", "activation_revoked", "wrong_machine", "invalid_token", "license_revoked",
    };

    /// <summary>After license_expired, <see cref="CheckAsync"/> asks the server again at most this often (until a fresh token arrives).</summary>
    public static readonly TimeSpan ExpiredRetryInterval = TimeSpan.FromHours(1);

    private readonly LicenseClientOptions _options;
    private readonly HttpClient _http;
    private readonly ECDsa _key;
    private readonly Lazy<MachineFingerprint> _fingerprint;
    private readonly Func<Task<bool?>> _detectVirtualMachine;
    private readonly TimeProvider _clock;
    private readonly string _dir;
    private Timer? _heartbeat;
    /// <summary>The token the server last refused with license_expired, and when: kept, but Expired until a fresh token replaces it.</summary>
    private volatile ExpiredAnswer? _expired;

    private sealed record ExpiredAnswer(string Token, DateTimeOffset At);

    public LicenseClient(LicenseClientOptions options) : this(options, null, null, null) { }

    /// <summary>For tests: custom fingerprint, clock and HTTP handler.</summary>
    public LicenseClient(LicenseClientOptions options, Func<MachineFingerprint>? fingerprint, TimeProvider? clock, HttpMessageHandler? handler)
        : this(options, fingerprint, clock, handler, null) { }

    /// <summary>For tests: also a custom virtual machine detector.</summary>
    public LicenseClient(LicenseClientOptions options, Func<MachineFingerprint>? fingerprint, TimeProvider? clock, HttpMessageHandler? handler,
        Func<bool>? virtualMachine) : this(options, fingerprint, clock, handler, virtualMachine, Fingerprints.Collect) { }

    /// <summary>For tests: also the fingerprint collector (vendor, product, includeDiskId, includeBoardId) used when no fingerprint is given.</summary>
    internal LicenseClient(LicenseClientOptions options, Func<MachineFingerprint>? fingerprint, TimeProvider? clock, HttpMessageHandler? handler,
        Func<bool>? virtualMachine, Func<string, string, bool, bool, MachineFingerprint> collect)
    {
        _options = options;
        _key = LicenseToken.ImportKey(options.PublicKeyPem);
        _fingerprint = new(fingerprint ?? (() => collect(options.Vendor, options.Product, options.IncludeDiskId, options.IncludeBoardId)));
        _detectVirtualMachine = virtualMachine is null ? VirtualMachines.DetectAsync : () => Task.FromResult<bool?>(virtualMachine());
        _clock = clock ?? TimeProvider.System;
        _http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
        _http.BaseAddress = options.ServerUrl;
        _http.Timeout = options.RequestTimeout;
        _dir = options.StorageDirectory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "licenserail", options.Product);
    }

    public LicenseState Current { get; private set; } = new(LicenseStatus.Missing, null);
    public string? LastServerMessage { get; private set; }
    /// <summary>
    /// Why the last refresh (also the one <see cref="CheckAsync"/> makes) failed: the server's code, or <see cref="ErrorCodes.Network"/>
    /// when the server couldn't be reached; null after a successful refresh.
    /// </summary>
    public string? LastErrorCode { get; private set; }

    private static int _warnedTest; // the test-license warning is written once per process

    /// <summary>
    /// Whether the app runs in a virtual machine or container (best effort): <see cref="LicenseClientOptions.VirtualMachine"/> if set,
    /// otherwise detected (false when detection is off or failed). Sent with activations, floating checkouts and trials. Blocks
    /// until the probe ends (once per process, at most about 5 seconds); prefer <see cref="IsVirtualMachineAsync"/> on a UI thread.
    /// </summary>
    public bool IsVirtualMachine() => VirtualMachineFieldAsync().GetAwaiter().GetResult() == true;

    /// <summary>Asynchronous form of <see cref="IsVirtualMachine"/>; the probe runs off the calling thread.</summary>
    public async Task<bool> IsVirtualMachineAsync() => await VirtualMachineFieldAsync().ConfigureAwait(false) == true;

    /// <summary>
    /// Starts virtual machine detection in the background and returns at once, so a later activation, floating checkout or trial
    /// doesn't wait for it. Optional: without it the probe starts the first time one of those calls needs it, never at app start
    /// or in the constructor. Does nothing when detection is off or <see cref="LicenseClientOptions.VirtualMachine"/> is set; the
    /// probe runs once per process however often this is called.
    /// </summary>
    public void WarmUpVirtualMachineDetection()
    {
        if (_options.VirtualMachine is not null || !_options.DetectVirtualMachine)
            return;
        try { VirtualMachines.Observe(_detectVirtualMachine()); }
        catch (Exception) { } // detection errors mean "not detected"; the call that needs the answer handles them
    }

    /// <summary>
    /// What the requests carry as <c>virtualMachine</c>: null when detection is off (and no answer is set) or couldn't tell. The
    /// probe runs once per process on a thread-pool thread with a 5-second limit.
    /// </summary>
    private async Task<bool?> VirtualMachineFieldAsync()
    {
        if (_options.VirtualMachine is { } set)
            return set;
        if (!_options.DetectVirtualMachine)
            return null;
        try { return await _detectVirtualMachine().ConfigureAwait(false); }
        catch (Exception) { return null; }
    }

    /// <summary>The device clock (UTC) sent as <c>clientTime</c>; the server refuses requests whose clock is too far off.</summary>
    private DateTimeOffset ClientTime => _clock.GetUtcNow().ToUniversalTime();

    /// <summary>The device name sent as <c>machineName</c>: the app's own name, else the host name unless <see cref="LicenseClientOptions.SendMachineName"/> is off (then null).</summary>
    private string? MachineNameField(string? name) =>
        name ?? _options.MachineName ?? (_options.SendMachineName ? Environment.MachineName : null);

    /// <summary>Offline evaluation only.</summary>
    public LicenseState EvaluateLocal()
    {
        string? token = Read("license.lic");
        if (token is null)
            return Current = new(LicenseStatus.Missing, null);
        LicensePayload? payload = LicenseToken.Verify(token, _key);
        DateTimeOffset now = _clock.GetUtcNow();
        if (_expired is null && StoredExpiredAnswer(token) is { } at)
            _expired = new(token, at); // refused as expired before this process started
        DateTimeOffset? lastSeen = DecodeHistory(Read("license.seen"));
        LicenseEvaluation e = LicenseEvaluator.Evaluate(payload, _options.Product, _fingerprint.Value, now, lastSeen, _options.AppVersion);
        if (e.Status == LicenseStatus.Valid && _expired?.Token == token) // the server said license_expired: valid only after a renewal
            e = e with { Status = LicenseStatus.Expired };
        if (e.Status is LicenseStatus.Valid or LicenseStatus.Expired or LicenseStatus.OfflineTooLong && (lastSeen is null || now > lastSeen))
            Write("license.seen", EncodeHistory(now));
        return Current = new(e.Status, payload is null ? null : new License(payload));
    }

    /// <summary>Call on startup: evaluates offline, refreshes online when due or when only the server can clear the state.</summary>
    public async Task<LicenseState> CheckAsync(CancellationToken ct = default)
    {
        LicenseState state = EvaluateLocal();
        bool trial = state.License?.Payload.Trial == true; // trials are never refreshed; StartTrialAsync asks again
        bool due = state.IsValid && (_options.RefreshOnStartup || _clock.GetUtcNow() >= state.License!.Payload.RefreshAfter);
        if (!trial && !ExpiredAndAskedRecently(state) && (due || state.Status is LicenseStatus.Expired or LicenseStatus.Suspended or LicenseStatus.OfflineTooLong
                or LicenseStatus.ClockTampered or LicenseStatus.Unverified or LicenseStatus.AppVersionNotAllowed))
        {
            string[]? anomalies = state.Status switch
            {
                LicenseStatus.ClockTampered => ["clock_rollback"],
                LicenseStatus.Unverified => ["history_missing"],
                _ => null,
            };
            try { await RefreshAsync(anomalies, ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
            {
                LastErrorCode = ErrorCodes.Network; // offline: the local result stands until offlineUntil
            }
            state = EvaluateLocal();
        }
        // A floating seat held from an earlier run needs its heartbeat too, not only one taken by ActivateAsync in this process.
        if (state.IsValid && state.License?.IsFloating == true && _heartbeat is null)
            StartHeartbeat();
        if (state.License?.IsTest == true && !_options.SuppressTestLicenseWarning && Interlocked.Exchange(ref _warnedTest, 1) == 0)
            Console.Error.WriteLine("[licenserail] Test license: not for production use.");
        return state;
    }

    public async Task<ActivationResult> ActivateAsync(string licenseKey, string? machineName = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(licenseKey))
            return new(false, ErrorCodes.BadRequest, "Enter the license key.");
        if (!_fingerprint.Value.Matches(_fingerprint.Value)) // would only use up a seat
            return new(false, ErrorCodes.DeviceNotIdentified, "This device can't be identified, so a license can't be activated on it.");
        bool? virtualMachine = await VirtualMachineFieldAsync().ConfigureAwait(false);
        var body = new
        {
            licenseKey = licenseKey.Trim(), product = _options.Product, fingerprint = _fingerprint.Value,
            machineName = MachineNameField(machineName), appVersion = _options.AppVersion,
            virtualMachine, clientTime = ClientTime,
            // With it the server refuses a key of the other environment (Test or Live) before it takes a seat.
            publicKey = Convert.ToBase64String(_key.ExportSubjectPublicKeyInfo()),
        };
        try
        {
            var (ok, token, error) = await PostAsync("api/client/v2/activate", body, ct).ConfigureAwait(false);
            if (!ok && error?.Code == ErrorCodes.BadRequest && error.Message.Contains("floating", StringComparison.OrdinalIgnoreCase))
                (ok, token, error) = await PostAsync("api/client/v2/floating/checkout", body, ct).ConfigureAwait(false);
            if (!ok)
                return Fail(error);
            if (!SaveIfValid(token!))
                return new(false, ErrorCodes.InvalidToken, "The server returned an invalid license.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new(false, ErrorCodes.Network, "Could not connect to the license server.");
        }
        LicenseState state = EvaluateLocal();
        if (state.License?.IsFloating == true)
            StartHeartbeat();
        return state.IsValid ? new(true, null, "The license has been activated.") : new(false, state.Status.ToString(), state.Status.ToString());
    }

    public Task<ActivationResult> CheckoutAsync(string licenseKey, CancellationToken ct = default) => ActivateAsync(licenseKey, null, ct);

    /// <summary>
    /// Starts this device's keyless trial, or gets the running one back (the server keeps one trial per device and product).
    /// Needs <see cref="LicenseClientOptions.KeyId"/>. The trial token is stored and checked like a license (kind "trial").
    /// </summary>
    public async Task<ActivationResult> StartTrialAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(_options.KeyId))
            return new(false, ErrorCodes.BadRequest, "Set KeyId (the environment's signing key id) to start trials.");
        if (!_fingerprint.Value.Matches(_fingerprint.Value))
            return new(false, ErrorCodes.DeviceNotIdentified, "This device can't be identified, so a trial can't start on it.");
        bool? virtualMachine = await VirtualMachineFieldAsync().ConfigureAwait(false);
        var body = new
        {
            keyId = _options.KeyId, product = _options.Product, fingerprint = _fingerprint.Value,
            machineName = MachineNameField(null), appVersion = _options.AppVersion,
            virtualMachine, clientTime = ClientTime,
        };
        try
        {
            var (ok, token, error) = await PostAsync("api/client/v2/trial", body, ct).ConfigureAwait(false);
            if (!ok)
                return Fail(error);
            if (!SaveIfValid(token!))
                return new(false, ErrorCodes.InvalidToken, "The server returned an invalid license.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new(false, ErrorCodes.Network, "Could not connect to the license server.");
        }
        LicenseState state = EvaluateLocal();
        return state.IsValid ? new(true, null, "The trial has started.") : new(false, state.Status.ToString(), state.Status.ToString());
    }

    /// <summary>
    /// Floating: keeps this device's seat for offline use for <paramref name="hours"/> (up to the license's limit). Return it early
    /// with <see cref="ReturnBorrowAsync"/> (the same as <see cref="ReleaseAsync"/>). Refused without a request with
    /// <see cref="ErrorCodes.NoLicense"/> when there is no license, and <see cref="ErrorCodes.BorrowNotAllowed"/> when it isn't a
    /// checked-out floating license; a keyless trial gets <see cref="ErrorCodes.BadRequest"/> (it is never sent to the server). The
    /// license file is removed only on a revoking code (<see cref="RevokingCodes"/>) or lease_expired; other refusals keep it.
    /// </summary>
    public async Task<ActivationResult> BorrowAsync(int hours, CancellationToken ct = default)
    {
        if (hours < 1)
            return new(false, ErrorCodes.BadRequest, "Borrow for at least one hour.");
        string? token = Read("license.lic");
        if (token is null)
            return new(false, ErrorCodes.NoLicense, "There is no license on this device.");
        LicensePayload? payload = LicenseToken.Verify(token, _key);
        if (payload?.Trial == true) // a keyless trial isn't an activation: never sent to the server
            return new(false, ErrorCodes.BadRequest, "A trial can't be borrowed.");
        if (payload is not { Floating: true })
            return new(false, ErrorCodes.BorrowNotAllowed, "Only a checked-out floating license can be borrowed.");
        try
        {
            var (ok, fresh, error) = await PostAsync("api/client/v2/floating/borrow",
                new { token, fingerprint = _fingerprint.Value, hours, appVersion = _options.AppVersion, clientTime = ClientTime }, ct).ConfigureAwait(false);
            if (!ok)
            {
                if (IsRevoking(error))
                {
                    StopHeartbeat();
                    Delete("license.lic");
                    LastServerMessage = error!.Message;
                }
                KeepIfExpired(error, token);
                return Fail(error);
            }
            if (!SaveIfValid(fresh!))
                return new(false, ErrorCodes.InvalidToken, "The server returned an invalid license.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new(false, ErrorCodes.Network, "Borrowing a license needs an internet connection.");
        }
        LicenseState state = EvaluateLocal();
        return state.IsValid
            ? new(true, null, $"The license is borrowed until {state.License?.BorrowedUntil?.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC.")
            : new(false, state.Status.ToString(), state.Status.ToString());
    }

    /// <summary>
    /// Licenses with a use limit: consumes <paramref name="count"/> uses on the server; refused with use_limit_reached when used up.
    /// A count below 1 is refused with <see cref="ErrorCodes.BadRequest"/>, and no license with <see cref="ErrorCodes.NoLicense"/>,
    /// both without a request; so is a keyless trial (<see cref="ErrorCodes.BadRequest"/>: it is never sent to the server). The
    /// license file is removed only on a revoking code or lease_expired; any other refusal keeps it.
    /// </summary>
    public async Task<UseResult> ConsumeAsync(int count = 1, CancellationToken ct = default)
    {
        if (count < 1)
            return new(false, null, null, ErrorCodes.BadRequest, "Consume at least one use.");
        string? token = Read("license.lic");
        if (token is null)
            return new(false, null, null, ErrorCodes.NoLicense, "There is no license on this device.");
        if (LicenseToken.Verify(token, _key)?.Trial == true) // a keyless trial isn't an activation: never sent to the server
            return new(false, null, null, ErrorCodes.BadRequest, "A trial has no uses to consume.");
        try
        {
            var (ok, body, error) = await SendAsync("api/client/v2/use", new { token, fingerprint = _fingerprint.Value, count }, ct).ConfigureAwait(false);
            if (!ok)
            {
                if (IsRevoking(error))
                {
                    StopHeartbeat();
                    Delete("license.lic");
                    LastServerMessage = error!.Message;
                }
                KeepIfExpired(error, token);
                return new(false, null, null, error?.Code, error?.Message ?? ErrorCodes.Message(null)) { RetryAfterSeconds = error?.RetryAfterSeconds };
            }
            int? uses = IntProperty(body, "uses"), max = IntProperty(body, "maxUses");
            return new(true, uses, max, null, $"{uses} of {max} uses.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new(false, null, null, ErrorCodes.Network, "Could not connect to the license server.");
        }
    }

    /// <summary>Releases a floating seat (also returns a borrowed seat early).</summary>
    public Task<ActivationResult> ReleaseAsync(CancellationToken ct = default) => DeactivateAsync(ct);

    /// <summary>
    /// Returns a borrowed floating seat early (the spec's <c>returnBorrow()</c>): releases the seat of a floating license. On a
    /// node-locked license or a keyless trial it returns <see cref="ErrorCodes.BorrowNotAllowed"/> without a request, so it can
    /// never use up a deactivation. Without a license it succeeds without a request.
    /// </summary>
    public Task<ActivationResult> ReturnBorrowAsync(CancellationToken ct = default)
    {
        string? token = Read("license.lic");
        if (token is null)
            return Task.FromResult(new ActivationResult(true, null, "There is no license on this device."));
        if (LicenseToken.Verify(token, _key) is not { Floating: true } p || p.Trial == true)
            return Task.FromResult(new ActivationResult(false, ErrorCodes.BorrowNotAllowed, "Only a floating license can be borrowed and returned."));
        return DeactivateAsync(ct);
    }

    public async Task<ActivationResult> DeactivateAsync(CancellationToken ct = default)
    {
        StopHeartbeat();
        string? token = Read("license.lic");
        if (token is null)
            return new(true, null, "There is no license on this device.");
        LicensePayload? payload = LicenseToken.Verify(token, _key);
        if (payload?.Trial == true)
        {
            Delete("license.lic"); // a trial has no seat to free
            return new(true, null, "The license has been removed from this device.");
        }
        bool floating = payload?.Floating == true;
        try
        {
            var (ok, _, error) = await PostAsync(floating ? "api/client/v2/floating/release" : "api/client/v2/deactivate",
                new { token, fingerprint = _fingerprint.Value }, ct).ConfigureAwait(false);
            if (!ok && (error is null || !RevokingCodes.Contains(error.Code)))
                return Fail(error);
            Delete("license.lic");
            return ok || error!.Code != ErrorCodes.WrongMachine ? new(true, null, "The license has been removed from this device.") : new(false, error.Code, error.Message);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new(false, ErrorCodes.Network, "Removing the license needs an internet connection.");
        }
    }

    /// <summary>Asks the server for a fresh token now (floating: a heartbeat). A keyless trial is never sent: it stays as it is.</summary>
    public Task RefreshAsync(CancellationToken ct = default) => RefreshAsync(null, ct);

    private async Task RefreshAsync(string[]? anomalies, CancellationToken ct)
    {
        string? token = Read("license.lic");
        if (token is null)
            return;
        LicensePayload? payload = LicenseToken.Verify(token, _key);
        if (payload?.Trial == true)
            return;
        bool floating = payload?.Floating == true;
        var (ok, fresh, error) = await PostAsync(floating ? "api/client/v2/floating/heartbeat" : "api/client/v2/refresh",
            new { token, fingerprint = _fingerprint.Value, appVersion = _options.AppVersion, anomalies, clientTime = ClientTime }, ct).ConfigureAwait(false);
        LastErrorCode = ok ? null : error?.Code ?? ErrorCodes.Network; // no code: not the license server's answer
        if (ok)
        {
            SaveIfValid(fresh!);
            // A suspension comes as a signed token, not an error: name it, so the app can say why (both were empty), and clear
            // an older message once the license is fine again (it stayed after a successful refresh).
            bool suspended = LicenseToken.Verify(fresh!, _key)?.Suspended == true;
            LastErrorCode = suspended ? ErrorCodes.LicenseSuspended : null;
            LastServerMessage = suspended ? ErrorCodes.Message(ErrorCodes.LicenseSuspended) : null;
        }
        else if (IsRevoking(error))
        {
            Delete("license.lic");
            LastServerMessage = error!.Message;
        }
        else if (error is not null)
        {
            LastServerMessage = error.Message; // e.g. clock_offset or app_version_not_allowed: the license stays
            KeepIfExpired(error, token);
        }
    }

    private void StartHeartbeat()
    {
        StopHeartbeat();
        if (Current.License is not { IsFloating: true } l)
            return;
        TimeSpan half = TimeSpan.FromTicks(Math.Max(TimeSpan.FromSeconds(30).Ticks, (l.OfflineUntil - l.Payload.IssuedAt).Ticks / 2));
        _heartbeat = new Timer(_ => { try { RefreshAsync().GetAwaiter().GetResult(); } catch (Exception) { } }, null, half, half);
    }

    private void StopHeartbeat()
    {
        _heartbeat?.Dispose();
        _heartbeat = null;
    }

    private sealed record ErrorBody(string Code, string Message)
    {
        public int? RetryAfterSeconds { get; init; }
    }

    private static ActivationResult Fail(ErrorBody? error) =>
        new(false, error?.Code, error?.Message ?? ErrorCodes.Message(null)) { RetryAfterSeconds = error?.RetryAfterSeconds };

    /// <summary>
    /// license_expired keeps the license (the device stays activated on the server) but marks this token Expired, so the app is
    /// told and a later check refreshes again; a renewal is picked up by that refresh without entering the key.
    /// </summary>
    private void KeepIfExpired(ErrorBody? error, string token)
    {
        if (error?.Code == ErrorCodes.LicenseExpired)
        {
            _expired = new(token, _clock.GetUtcNow());
            LastServerMessage = error.Message;
            // Kept next to the license, so a restart doesn't turn the refused token Valid again until refreshAfter (2026-12-04).
            Write("license.expired", JsonSerializer.Serialize(new { token = TokenHash(token), at = _expired.At.ToUnixTimeSeconds() }));
        }
    }

    /// <summary>When the stored token was refused with license_expired, from <c>license.expired</c>; null for another token.</summary>
    private DateTimeOffset? StoredExpiredAnswer(string token)
    {
        try
        {
            if (Read("license.expired") is not { } raw) return null;
            using JsonDocument d = JsonDocument.Parse(raw);
            return d.RootElement.GetProperty("token").GetString() == TokenHash(token)
                ? DateTimeOffset.FromUnixTimeSeconds(d.RootElement.GetProperty("at").GetInt64())
                : null;
        }
        catch (Exception) { return null; }
    }

    private static string TokenHash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();

    /// <summary>
    /// Expired after a license_expired answer for this very token less than <see cref="ExpiredRetryInterval"/> ago: CheckAsync
    /// doesn't ask the server again yet. A fresh token (refresh, activation) ends it; RefreshAsync is never held back.
    /// </summary>
    private bool ExpiredAndAskedRecently(LicenseState state) =>
        state.Status == LicenseStatus.Expired && _expired is { } x && x.Token == Read("license.lic")
        && _clock.GetUtcNow() - x.At < ExpiredRetryInterval;

    /// <summary>The one rule (refresh, consume, borrow) for removing the local license: a revoking code or lease_expired.</summary>
    private static bool IsRevoking(ErrorBody? error) =>
        error is not null && (RevokingCodes.Contains(error.Code) || error.Code == ErrorCodes.LeaseExpired);

    private static int? IntProperty(JsonElement? body, string name) =>
        body is { ValueKind: JsonValueKind.Object } b && b.TryGetProperty(name, out JsonElement v) && v.TryGetInt32(out int n) ? n : null;

    private async Task<(bool Ok, string? Token, ErrorBody? Error)> PostAsync(string path, object body, CancellationToken ct)
    {
        var (ok, json, error) = await SendAsync(path, body, ct).ConfigureAwait(false);
        string? token = json is { ValueKind: JsonValueKind.Object } j && j.TryGetProperty("token", out JsonElement t) && t.ValueKind == JsonValueKind.String
            ? t.GetString() : null;
        return (ok, token, error);
    }

    private async Task<(bool Ok, JsonElement? Body, ErrorBody? Error)> SendAsync(string path, object body, CancellationToken ct)
    {
        using HttpResponseMessage r = await _http.PostAsJsonAsync(path, body, LicenseToken.JsonOptions, ct).ConfigureAwait(false);
        if (r.StatusCode == System.Net.HttpStatusCode.NoContent)
            return (true, null, null);
        if (r.IsSuccessStatusCode)
            return (true, await r.Content.ReadFromJsonAsync<JsonElement>(LicenseToken.JsonOptions, ct).ConfigureAwait(false), null);
        int? retryAfter = RetryAfterSeconds(r);
        ErrorBody? error;
        try
        {
            error = await r.Content.ReadFromJsonAsync<ErrorBody>(LicenseToken.JsonOptions, ct).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            error = null;
        }
        if (error is null && r.StatusCode == System.Net.HttpStatusCode.TooManyRequests)
            error = new ErrorBody(ErrorCodes.RateLimited, "");
        // A refusal without a message gets the code's fallback text, so every result has a sentence to show.
        return (false, null, error is null ? null : error with { Message = ErrorCodes.Message(error.Code, error.Message), RetryAfterSeconds = retryAfter });
    }

    /// <summary>The Retry-After header in whole seconds (delta or date form), or null.</summary>
    private int? RetryAfterSeconds(HttpResponseMessage r)
    {
        if (r.Headers.RetryAfter is not { } h)
            return null;
        TimeSpan? wait = h.Delta ?? (h.Date is { } at ? at - _clock.GetUtcNow() : null);
        return wait is { } w ? (int)Math.Max(0, Math.Ceiling(w.TotalSeconds)) : null;
    }

    private bool SaveIfValid(string token)
    {
        if (LicenseToken.Verify(token, _key) is not { } p || !string.Equals(p.Product, _options.Product, StringComparison.OrdinalIgnoreCase))
            return false;
        Write("license.lic", token);
        Write("license.seen", EncodeHistory(_clock.GetUtcNow()));
        return true;
    }

    private byte[] HistoryKey => SHA256.HashData(Encoding.UTF8.GetBytes($"{_options.Vendor}:run-history:{_options.Product}:{_fingerprint.Value.MachineId}:{_fingerprint.Value.BoardId}"));

    private string Mac(string ms) => Convert.ToHexString(HMACSHA256.HashData(HistoryKey, Encoding.ASCII.GetBytes(ms)))[..32];

    private string EncodeHistory(DateTimeOffset at)
    {
        string ms = at.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
        return ms + "." + Mac(ms);
    }

    private DateTimeOffset? DecodeHistory(string? value)
    {
        string[]? parts = value?.Trim().Split('.');
        if (parts is not { Length: 2 } || !long.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out long ms))
            return null;
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(parts[1]), Encoding.ASCII.GetBytes(Mac(parts[0])))
            ? DateTimeOffset.FromUnixTimeMilliseconds(ms) : null;
    }

    private string? Read(string name)
    {
        try { return File.Exists(Path.Combine(_dir, name)) ? File.ReadAllText(Path.Combine(_dir, name)).Trim() : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    // Only this user can read the files (the license key is in them): the folder 0700, each file written 0600 to a new name and
    // moved into place, so an existing file's wider mode, or a link planted under its name, is replaced rather than followed.
    private void Write(string name, string value)
    {
        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(_dir);
        else
            Directory.CreateDirectory(_dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        string temp = Path.Combine(_dir, $"{name}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        try
        {
            using (var writer = new StreamWriter(temp, new System.Text.UTF8Encoding(false), options))
                writer.Write(value);
            File.Move(temp, Path.Combine(_dir, name), overwrite: true);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }
    }

    private void Delete(string name)
    {
        try { File.Delete(Path.Combine(_dir, name)); } catch (IOException) { }
    }

    public void Dispose()
    {
        StopHeartbeat();
        _http.Dispose();
        _key.Dispose();
    }
}
