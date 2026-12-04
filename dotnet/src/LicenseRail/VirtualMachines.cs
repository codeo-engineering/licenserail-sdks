using System.Diagnostics;
using System.Text.RegularExpressions;

namespace LicenseRail;

/// <summary>
/// Best-effort detection of virtual machines and containers, without admin rights. Products can refuse new activations and
/// trials on virtual machines; the SDK sends the result as <c>virtualMachine</c>. The rules are the same in every LicenseRail SDK
/// (license-rules.md, "Virtual machine detection") and deliberately narrow: a false positive refuses a paying customer. The
/// parsers are public so they can be tested with sample text.
/// </summary>
public static partial class VirtualMachines
{
    /// <summary>How long the probe (PowerShell on Windows, sysctl on macOS) may run before it is killed.</summary>
    public static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(5);

    private static readonly Lazy<Task<bool?>> Cached = new(() => Task.Run(DetectNowAsync), LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>
    /// Whether this process runs in a virtual machine or a container: detected once per process on a thread-pool thread, with a
    /// 5-second limit. null when it couldn't be detected (error or timeout).
    /// </summary>
    public static Task<bool?> DetectAsync() => Cached.Value;

    /// <summary>
    /// Synchronous form of <see cref="DetectAsync"/> (false when not detected). Blocks the calling thread until the probe ends
    /// (at most about 5 seconds, once per process); prefer <see cref="DetectAsync"/> on a UI thread.
    /// </summary>
    public static bool Detect() => DetectAsync().GetAwaiter().GetResult() == true;

    private static async Task<bool?> DetectNowAsync()
    {
        try
        {
            if (OperatingSystem.IsWindows())
                return ParseWindowsComputerSystem(await RunAsync("powershell.exe",
                    "-NoProfile -NonInteractive -Command \"$c = Get-CimInstance Win32_ComputerSystem; $c.Manufacturer; $c.Model\"").ConfigureAwait(false));
            if (OperatingSystem.IsMacOS())
                return await RunAsync("sysctl", "-n kern.hv_vmm_present").ConfigureAwait(false) is { } output ? SysctlSaysVirtual(output) : null;
            return LinuxIsVirtual(ReadText("/proc/sys/kernel/osrelease"), ReadText("/sys/class/dmi/id/sys_vendor"),
                ReadText("/sys/class/dmi/id/product_name"), ReadText("/proc/cpuinfo"),
                File.Exists("/.dockerenv") || File.Exists("/run/.containerenv"), ReadText("/proc/1/cgroup"));
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Whether a system manufacturer and model (Windows Win32_ComputerSystem; Linux sys_vendor and product_name) name a hypervisor:
    /// VMware, VirtualBox, innotek, QEMU, KVM, Xen, HVM domU, Parallels, Bochs or bhyve as whole words (case-insensitive), or
    /// "Virtual Machine" made by "Microsoft Corporation" (a Hyper-V guest). Cloud vendor names are not on the list: they also sell
    /// bare metal.
    /// </summary>
    public static bool IsVirtualHardware(string? manufacturer, string? model)
    {
        string m = (manufacturer ?? "").Trim(), p = (model ?? "").Trim();
        if (m.Length == 0 && p.Length == 0)
            return false;
        if (string.Equals(m, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase) && HyperVGuest().IsMatch(p))
            return true;
        return HypervisorName().IsMatch(m) || HypervisorName().IsMatch(p);
    }

    /// <summary>
    /// The Windows probe's output (Win32_ComputerSystem Manufacturer, then Model, one per line). null when there is no output (the
    /// probe failed). Windows hosts with Hyper-V or VBS enabled report their real maker and model, so they don't match.
    /// </summary>
    public static bool? ParseWindowsComputerSystem(string? output)
    {
        string[] lines = (output ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return lines.Length == 0 ? null : IsVirtualHardware(lines.ElementAtOrDefault(0), lines.ElementAtOrDefault(1));
    }

    /// <summary>Whether /proc/sys/kernel/osrelease is a WSL kernel (contains "microsoft" or "WSL"). WSL is not a virtual machine.</summary>
    public static bool IsWsl(string? osrelease) =>
        osrelease is not null && (osrelease.Contains("microsoft", StringComparison.OrdinalIgnoreCase) || osrelease.Contains("WSL", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The Linux rule: true when the process runs in a container (<paramref name="containerFile"/>: /.dockerenv or
    /// /run/.containerenv exists; or /proc/1/cgroup names docker, kubepods, containerd or lxc), also on a WSL kernel (a Docker
    /// Desktop container runs on one); otherwise false under WSL, and true when the DMI vendor or product names a hypervisor or
    /// the CPU has the <c>hypervisor</c> flag.
    /// </summary>
    public static bool LinuxIsVirtual(string? osrelease, string? sysVendor, string? productName, string? cpuinfo, bool containerFile, string? cgroup) =>
        containerFile || CgroupIsContainer(cgroup)
        || (!IsWsl(osrelease) && (IsVirtualHardware(sysVendor, productName) || CpuInfoHasHypervisor(cpuinfo)));

    /// <summary>Whether /proc/cpuinfo lists the "hypervisor" CPU flag.</summary>
    public static bool CpuInfoHasHypervisor(string? cpuinfo) =>
        cpuinfo is not null && cpuinfo.Split('\n').Any(l => l.StartsWith("flags", StringComparison.Ordinal) && HypervisorFlag().IsMatch(l));

    /// <summary>Whether /proc/1/cgroup shows a container runtime (docker, kubepods, containerd or lxc).</summary>
    public static bool CgroupIsContainer(string? cgroup) =>
        cgroup is not null && new[] { "docker", "kubepods", "containerd", "lxc" }.Any(w => cgroup.Contains(w, StringComparison.OrdinalIgnoreCase));

    /// <summary>macOS <c>sysctl -n kern.hv_vmm_present</c>: "1" in a virtual machine.</summary>
    public static bool SysctlSaysVirtual(string? output) => output?.Trim() == "1";

    private static string? ReadText(string path)
    {
        try { return File.Exists(path) ? File.ReadAllText(path) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>
    /// Runs a probe without a console window, reading stdout and stderr asynchronously (so a full pipe can't deadlock it). On
    /// timeout the process tree is killed and null is returned; the abandoned read tasks are observed (so their late exceptions
    /// can't surface as UnobservedTaskException) and the process is disposed.
    /// </summary>
    private static async Task<string?> RunAsync(string file, string args)
    {
        Process? p = null;
        Task<string>? stdout = null, stderr = null;
        try
        {
            p = Process.Start(new ProcessStartInfo(file, args)
            {
                RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true,
                UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden,
            });
            if (p is null)
                return null;
            p.StandardInput.Close();
            using var timeout = new CancellationTokenSource(ProbeTimeout);
            stdout = p.StandardOutput.ReadToEndAsync(timeout.Token);
            stderr = p.StandardError.ReadToEndAsync(timeout.Token);
            await p.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            string output = await stdout.ConfigureAwait(false);
            try { await stderr.ConfigureAwait(false); } catch (Exception) { }
            return p.ExitCode == 0 ? output : null;
        }
        catch (Exception)
        {
            // OperationCanceledException (timeout), Win32Exception (no such program), InvalidOperationException, IOException
            if (p is not null)
                try { if (!p.HasExited) p.Kill(entireProcessTree: true); } catch (Exception) { }
            Observe(stdout);
            Observe(stderr);
            return null;
        }
        finally
        {
            p?.Dispose();
        }
    }

    /// <summary>Swallows a task's eventual exception, so an abandoned task never raises UnobservedTaskException.</summary>
    internal static void Observe(Task? task) =>
        task?.ContinueWith(static t => _ = t.Exception, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    [GeneratedRegex(@"\b(?:vmware|virtualbox|innotek|qemu|kvm|xen|hvm domu|parallels|bochs|bhyve)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HypervisorName();

    [GeneratedRegex(@"\bvirtual machine\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HyperVGuest();

    [GeneratedRegex(@"\bhypervisor\b")]
    private static partial Regex HypervisorFlag();
}
