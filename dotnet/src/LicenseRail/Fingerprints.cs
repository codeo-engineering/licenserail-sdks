using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace LicenseRail;

/// <summary>Collects the hashed device fingerprint on Windows, macOS and Linux. Raw values never leave the device.</summary>
public static partial class Fingerprints
{
    /// <summary>
    /// <c>hex(SHA256(vendor + ":" + product + ":" + part + ":" + upper(trim(raw))))</c>; blank → "none". <paramref name="vendor"/> is the
    /// organization ID (ten_..., never changes).
    /// </summary>
    public static string Hash(string vendor, string product, string part, string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return MachineFingerprint.Unavailable;
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{vendor}:{product}:{part}:{raw.Trim().ToUpperInvariant()}"))).ToLowerInvariant();
    }

    public static MachineFingerprint Collect(string vendor, string product) => Collect(vendor, product, true, true);

    /// <summary>
    /// Like <see cref="Collect(string, string)"/>; with <paramref name="includeDiskId"/> or <paramref name="includeBoardId"/> false that
    /// identifier isn't collected or sent (no command runs and no file is read just for it; on macOS the system query that gives the
    /// serial number also returns the board ID, and it is discarded) and its part is <see cref="MachineFingerprint.Unavailable"/>.
    /// </summary>
    public static MachineFingerprint Collect(string vendor, string product, bool includeDiskId, bool includeBoardId) =>
        Collect(vendor, product, includeDiskId, includeBoardId, Run, ReadFirst);

    /// <summary>For tests: a custom command runner (file, arguments) and file reader (first readable path).</summary>
    internal static MachineFingerprint Collect(string vendor, string product, bool includeDiskId, bool includeBoardId,
        Func<string, string, string?> run, Func<string[], string?> read)
    {
        (string? machine, string? disk, string? host, string? board, string os) =
            OperatingSystem.IsWindows() ? Windows(includeDiskId, includeBoardId, run)
            : OperatingSystem.IsMacOS() ? MacOs(includeDiskId, includeBoardId, run)
            : Linux(includeDiskId, includeBoardId, run, read);
        if (board is not null && Placeholder().IsMatch(board.Replace("-", "")))
            board = null;
        return new MachineFingerprint(Hash(vendor, product, "machine", machine), Hash(vendor, product, "disk", disk), Hash(vendor, product, "host", host),
            Hash(vendor, product, "board", board), os);
    }

    private static (string?, string?, string?, string?, string) Windows(bool includeDisk, bool includeBoard, Func<string, string, string?> run)
    {
        string? machine = Match(run("reg", "query HKLM\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid /reg:64"), @"MachineGuid\s+REG_SZ\s+(\S+)");
        string? disk = null;
        if (includeDisk)
        {
            Match vol = Regex.Match(run("cmd", $"/c vol {Environment.GetEnvironmentVariable("SystemDrive") ?? "C:"}") ?? "", "([0-9A-F]{4})-([0-9A-F]{4})", RegexOptions.IgnoreCase);
            disk = vol.Success ? (vol.Groups[1].Value + vol.Groups[2].Value).ToUpperInvariant() : null;
        }
        string? board = includeBoard ? run("powershell", "-NoProfile -Command \"(Get-CimInstance Win32_ComputerSystemProduct).UUID\"")?.Trim() : null;
        return (machine, disk, Environment.MachineName, board, "windows");
    }

    private static (string?, string?, string?, string?, string) MacOs(bool includeDisk, bool includeBoard, Func<string, string, string?> run)
    {
        string io = run("ioreg", "-rd1 -c IOPlatformExpertDevice") ?? ""; // also gives the machine id (serial number)
        string? volume = includeDisk ? Match(run("diskutil", "info /"), @"Volume UUID:\s*([0-9A-F-]+)") : null;
        string host = run("scutil", "--get LocalHostName")?.Trim() is { Length: > 0 } h ? h : Environment.MachineName;
        string? board = includeBoard ? Match(io, "\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"") : null;
        return (Match(io, "\"IOPlatformSerialNumber\"\\s*=\\s*\"([^\"]+)\""), volume, host, board, "macos");
    }

    private static (string?, string?, string?, string?, string) Linux(bool includeDisk, bool includeBoard, Func<string, string, string?> run,
        Func<string[], string?> read)
    {
        string? machine = read(["/etc/machine-id", "/var/lib/dbus/machine-id"]);
        string? disk = null;
        if (includeDisk)
        {
            foreach (string line in (read(["/proc/self/mountinfo"]) ?? "").Split('\n'))
            {
                string[] f = line.Split(' ');
                int dash = Array.IndexOf(f, "-");
                if (f.Length > 4 && f[4] == "/" && dash > 0 && dash + 2 < f.Length)
                {
                    disk = run("blkid", $"-s UUID -o value {f[dash + 2]}")?.Trim() is { Length: > 0 } u ? u : null;
                    break;
                }
            }
        }
        string? board = includeBoard ? read(["/sys/class/dmi/id/product_uuid"]) : null;
        return (machine, disk, Environment.MachineName, board, "linux");
    }

    private static string? Match(string? text, string pattern) =>
        text is null ? null : Regex.Match(text, pattern, RegexOptions.IgnoreCase) is { Success: true } m ? m.Groups[1].Value : null;

    private static string? ReadFirst(params string[] paths)
    {
        foreach (string p in paths)
        {
            try
            {
                if (File.Exists(p) && File.ReadAllText(p).Trim() is { Length: > 0 } v)
                    return v;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return null;
    }

    private static string? Run(string file, string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(file, args) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true });
            if (p is null) return null;
            string output = p.StandardOutput.ReadToEnd();
            return p.WaitForExit(5000) ? output : null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return null;
        }
    }

    [GeneratedRegex("^[0F]+$", RegexOptions.IgnoreCase)]
    private static partial Regex Placeholder();
}
