using System.Diagnostics;
using System.Text.RegularExpressions;

namespace LicenseRail;

/// <summary>
/// Best-effort detection of virtual machines and containers, without admin rights. Products can refuse new activations and
/// trials on virtual machines; the SDK sends the result as <c>virtualMachine</c>. The parsers are public so they can be tested
/// with sample text.
/// </summary>
public static partial class VirtualMachines
{
    private static readonly Lazy<bool> Cached = new(DetectNow);

    /// <summary>Whether this process runs in a virtual machine or a container (detected once per process).</summary>
    public static bool Detect() => Cached.Value;

    private static bool DetectNow()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                string? output = Run("powershell", "-NoProfile -Command \"$c = Get-CimInstance Win32_ComputerSystem; $c.Manufacturer; $c.Model\"");
                string[] lines = (output ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                return IsVirtualHardware(lines.ElementAtOrDefault(0), lines.ElementAtOrDefault(1));
            }
            if (OperatingSystem.IsMacOS())
                return SysctlSaysVirtual(Run("sysctl", "-n kern.hv_vmm_present"));
            return IsVirtualHardware(ReadText("/sys/class/dmi/id/sys_vendor"), ReadText("/sys/class/dmi/id/product_name"))
                || CpuInfoHasHypervisor(ReadText("/proc/cpuinfo"))
                || File.Exists("/.dockerenv") || File.Exists("/run/.containerenv")
                || CgroupIsContainer(ReadText("/proc/1/cgroup"));
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Whether a system manufacturer and model (Windows Win32_ComputerSystem; Linux sys_vendor and product_name) name a hypervisor
    /// or a cloud VM.
    /// </summary>
    public static bool IsVirtualHardware(string? manufacturer, string? model)
    {
        string m = (manufacturer ?? "").Trim(), p = (model ?? "").Trim();
        if (m.Length == 0 && p.Length == 0)
            return false;
        if (m.Contains("Microsoft Corporation", StringComparison.OrdinalIgnoreCase) && p.Contains("Virtual Machine", StringComparison.OrdinalIgnoreCase))
            return true;
        return VirtualVendor().IsMatch(m + " | " + p);
    }

    /// <summary>Whether /proc/cpuinfo lists the "hypervisor" CPU flag.</summary>
    public static bool CpuInfoHasHypervisor(string? cpuinfo) =>
        cpuinfo is not null && cpuinfo.Split('\n').Any(l => l.StartsWith("flags", StringComparison.Ordinal) && Hypervisor().IsMatch(l));

    /// <summary>Whether /proc/1/cgroup shows a container runtime (Docker, Kubernetes, containerd, LXC, Podman).</summary>
    public static bool CgroupIsContainer(string? cgroup) => cgroup is not null && Container().IsMatch(cgroup);

    /// <summary>macOS <c>sysctl -n kern.hv_vmm_present</c>: "1" in a virtual machine.</summary>
    public static bool SysctlSaysVirtual(string? output) => output?.Trim() == "1";

    private static string? ReadText(string path)
    {
        try { return File.Exists(path) ? File.ReadAllText(path) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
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

    [GeneratedRegex(@"vmware|virtualbox|innotek|\bqemu\b|\bkvm\b|\bxen\b|hvm domu|parallels|\bbochs\b|\bbhyve\b|amazon ec2|google compute engine|openstack|\bnutanix\b|cloud hypervisor", RegexOptions.IgnoreCase)]
    private static partial Regex VirtualVendor();

    [GeneratedRegex(@"\bhypervisor\b")]
    private static partial Regex Hypervisor();

    [GeneratedRegex(@"docker|kubepods|containerd|\blxc\b|libpod|podman", RegexOptions.IgnoreCase)]
    private static partial Regex Container();
}
