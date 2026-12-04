<?php

declare(strict_types=1);

namespace LicenseRail;

/**
 * Best-effort virtual machine and container detection for the server PHP runs on (Linux; no shell commands), the same rules in every
 * LicenseRail SDK (docs/saas/license-rules.md, "Virtual machine detection"): DMI vendor/product against hypervisor names, the cpuinfo
 * hypervisor flag, /.dockerenv, /run/.containerenv and /proc/1/cgroup; WSL is not virtual. Files that open_basedir or permissions
 * hide count as nothing found. Elsewhere it reports null (not detected).
 *
 * LicenseClient runs it only with the detectVirtualMachine option: almost every web host is a virtual machine or a container.
 */
final class VirtualMachine
{
    /** Hypervisor names, case-insensitive whole words. Cloud vendor names don't count: they also sell bare metal. */
    private const HYPERVISOR = '/\b(?:VMware|VirtualBox|innotek|QEMU|KVM|Xen|HVM domU|Parallels|Bochs|bhyve)\b/i';
    private const CONTAINERS = ['docker', 'kubepods', 'containerd', 'lxc'];

    private static bool $probed = false;
    private static ?bool $result = null;

    /** Detected once per process; null when it can't be told (not Linux). */
    public static function detect(): ?bool
    {
        if (!self::$probed) {
            self::$probed = true;
            try {
                self::$result = PHP_OS_FAMILY !== 'Linux' ? null : self::fromLinux(self::file('/sys/class/dmi/id/sys_vendor'),
                    self::file('/sys/class/dmi/id/product_name'), self::file('/proc/cpuinfo'),
                    self::exists('/.dockerenv') || self::exists('/run/.containerenv'), self::file('/proc/1/cgroup'),
                    self::file('/proc/sys/kernel/osrelease'));
            } catch (\Throwable) {
                self::$result = null;
            }
        }
        return self::$result;
    }

    /**
     * Manufacturer and model naming a hypervisor, or "Virtual Machine" by "Microsoft Corporation" (a Hyper-V guest; a Windows host
     * with Hyper-V or VBS reports its own hardware).
     */
    public static function isVirtualHardware(?string $manufacturer, ?string $model): bool
    {
        $m = trim((string) $manufacturer);
        $p = trim((string) $model);
        if (preg_match('/\bMicrosoft Corporation\b/i', $m) === 1 && preg_match('/\bVirtual Machine\b/i', $p) === 1) {
            return true;
        }
        return preg_match(self::HYPERVISOR, $m) === 1 || preg_match(self::HYPERVISOR, $p) === 1;
    }

    /** /proc/cpuinfo has the "hypervisor" CPU flag. */
    public static function hasHypervisorFlag(?string $cpuinfo): bool
    {
        foreach (preg_split('/\R/', (string) $cpuinfo) as $line) {
            $l = strtolower($line);
            $colon = strpos($l, ':');
            if (str_starts_with($l, 'flags') && $colon !== false && preg_match('/\bhypervisor\b/', substr($l, $colon + 1)) === 1) {
                return true;
            }
        }
        return false;
    }

    /** A container marker file, or docker, kubepods, containerd or lxc in /proc/1/cgroup. */
    public static function isContainer(bool $markerFile, ?string $cgroup): bool
    {
        if ($markerFile) {
            return true;
        }
        $c = strtolower((string) $cgroup);
        foreach (self::CONTAINERS as $v) {
            if (str_contains($c, $v)) {
                return true;
            }
        }
        return false;
    }

    /** /proc/sys/kernel/osrelease of WSL (contains "microsoft" or "WSL"): Windows' own Linux, not a virtual machine. */
    public static function isWsl(?string $osrelease): bool
    {
        $r = strtolower((string) $osrelease);
        return str_contains($r, 'microsoft') || str_contains($r, 'wsl');
    }

    /**
     * Linux: a container (also a Docker container on a WSL2 host, e.g. Docker Desktop); otherwise false under WSL; otherwise a
     * hypervisor name in DMI or the hypervisor CPU flag.
     */
    public static function fromLinux(?string $sysVendor, ?string $productName, ?string $cpuinfo, bool $markerFile, ?string $cgroup,
        ?string $osrelease = null): bool
    {
        if (self::isContainer($markerFile, $cgroup)) {
            return true;
        }
        if (self::isWsl($osrelease)) {
            return false;
        }
        return self::isVirtualHardware($sysVendor, $productName) || self::hasHypervisorFlag($cpuinfo);
    }

    private static function file(string $path): ?string
    {
        $v = @file_get_contents($path);
        return $v === false ? null : $v;
    }

    private static function exists(string $path): bool
    {
        return @file_exists($path);
    }
}
