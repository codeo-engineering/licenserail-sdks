using System.Text.Json.Serialization;

namespace LicenseRail;

/// <summary>
/// Hashed components that identify a computer. Raw hardware info never reaches the server.
/// </summary>
/// <param name="MachineId">Windows MachineGuid (changes when the OS is reinstalled); /etc/machine-id on Linux.</param>
/// <param name="DiskId">Volume serial number (Windows) or filesystem UUID of the system drive.</param>
/// <param name="HostName">Computer name.</param>
/// <param name="BoardId">SMBIOS system UUID from the firmware. Unlike the other three it can't be changed from the OS.</param>
/// <param name="Os">
/// windows, macos, linux, android or ios. Optional and last on purpose: legacy clients don't send it (null = Windows), and the
/// API binds requests with required constructor parameters, so a required one would reject every legacy request.
/// </param>
public sealed record MachineFingerprint(
    string MachineId,
    string DiskId,
    string HostName,
    string BoardId,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Os = null)
{
    /// <summary>Value sent for a component that couldn't be read. Never counts as a match.</summary>
    public const string Unavailable = "none";

    /// <summary>
    /// Whether <paramref name="other"/> is the computer this fingerprint was registered for. Call it on the registered fingerprint.
    /// <para>If the registered computer has a board ID, it must match plus one of the other three: the license survives
    /// an OS reinstall or a new disk, but registry, disk serial and computer name, all editable from the OS,
    /// can't move it to another computer. Without a board ID, 2 of the other 3 must match. When both sides name their
    /// operating system, it must be the same.</para>
    /// </summary>
    public bool Matches(MachineFingerprint other) => Matches(other, null);

    /// <summary>
    /// Platforms whose apps run inside a host (an installation, not a computer): <see cref="Os"/> is the platform and
    /// <see cref="MachineId"/> the hashed installation id; the other parts are <see cref="Unavailable"/>.
    /// </summary>
    public static readonly IReadOnlySet<string> HostPlatforms = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "youtrack" };

    /// <summary>An installation inside a host platform rather than a computer.</summary>
    [JsonIgnore]
    public bool IsHostInstallation => Os is { Length: > 0 } os && HostPlatforms.Contains(os);

    /// <summary>
    /// <paramref name="strategy"/> is the token's <c>matching</c> field: null or "default" as above; "strict": every part this
    /// (registered) fingerprint has must match (and it must have one); "loose": any one part. The operating system rule and
    /// host installations (same platform and exactly the same installation id) are the same for all strategies.
    /// </summary>
    public bool Matches(MachineFingerprint other, string? strategy)
    {
        if (IsHostInstallation || other.IsHostInstallation)
            return string.Equals(Os, other.Os, StringComparison.OrdinalIgnoreCase) && Same(MachineId, other.MachineId);

        if (Os is { Length: > 0 } os1 && other.Os is { Length: > 0 } os2 && !string.Equals(os1, os2, StringComparison.OrdinalIgnoreCase))
            return false;

        if (strategy is "strict" or "loose")
        {
            (string mine, string theirs)[] parts = [(MachineId, other.MachineId), (DiskId, other.DiskId), (HostName, other.HostName), (BoardId, other.BoardId)];
            var registered = parts.Where(p => IsAvailable(p.mine)).ToList();
            return strategy == "strict"
                ? registered.Count > 0 && registered.All(p => Same(p.mine, p.theirs))
                : registered.Any(p => Same(p.mine, p.theirs));
        }

        int matches = 0;
        if (Same(MachineId, other.MachineId)) matches++;
        if (Same(DiskId, other.DiskId)) matches++;
        if (Same(HostName, other.HostName)) matches++;

        // Deliberately one-sided: a computer that reports "none" can't sidestep a registered board ID.
        return IsAvailable(BoardId)
            ? Same(BoardId, other.BoardId) && matches >= 1
            : matches >= 2;
    }

    private static bool IsAvailable(string? value) => !string.IsNullOrEmpty(value) && value != Unavailable;

    private static bool Same(string? a, string? b) => IsAvailable(a) && string.Equals(a, b, StringComparison.Ordinal);
}
