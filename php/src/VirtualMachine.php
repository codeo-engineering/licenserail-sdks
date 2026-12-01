<?php

declare(strict_types=1);

namespace LicenseRail;

/**
 * Best-effort virtual machine and container detection for the server PHP runs on (Linux; no shell commands): DMI vendor/product,
 * the cpuinfo hypervisor flag, /.dockerenv, /run/.containerenv and /proc/1/cgroup. Files that open_basedir or permissions hide
 * count as nothing found. Elsewhere it reports false.
 */
final class VirtualMachine
{
    private const VENDORS = ['vmware', 'virtualbox', 'innotek', 'qemu', 'kvm', 'xen', 'parallels', 'bochs', 'bhyve', 'amazon ec2',
        'google compute engine', 'openstack', 'hvm domu'];
    private const CONTAINERS = ['docker', 'kubepods', 'containerd', 'lxc', 'libpod'];

    public static function detect(): bool
    {
        if (PHP_OS_FAMILY !== 'Linux') {
            return false;
        }
        return self::fromLinux(self::file('/sys/class/dmi/id/sys_vendor'), self::file('/sys/class/dmi/id/product_name'), self::file('/proc/cpuinfo'),
            self::exists('/.dockerenv') || self::exists('/run/.containerenv'), self::file('/proc/1/cgroup'));
    }

    /** SMBIOS manufacturer and model naming a hypervisor or a cloud VM. */
    public static function isVirtualHardware(?string $manufacturer, ?string $model): bool
    {
        $m = strtolower((string) $manufacturer);
        $p = strtolower((string) $model);
        if (str_contains($m, 'microsoft') && str_contains($p, 'virtual machine')) {
            return true; // Hyper-V, Azure
        }
        foreach (self::VENDORS as $v) {
            if (str_contains("$m $p", $v)) {
                return true;
            }
        }
        return false;
    }

    /** /proc/cpuinfo has the "hypervisor" CPU flag. */
    public static function hasHypervisorFlag(?string $cpuinfo): bool
    {
        foreach (preg_split('/\R/', (string) $cpuinfo) as $line) {
            $l = strtolower($line);
            $colon = strpos($l, ':');
            if (str_starts_with($l, 'flags') && $colon !== false && str_contains(' ' . substr($l, $colon + 1) . ' ', ' hypervisor ')) {
                return true;
            }
        }
        return false;
    }

    /** A container marker file, or a container runtime in /proc/1/cgroup. */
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

    public static function fromLinux(?string $sysVendor, ?string $productName, ?string $cpuinfo, bool $markerFile, ?string $cgroup): bool
    {
        return self::isVirtualHardware($sysVendor, $productName) || self::hasHypervisorFlag($cpuinfo) || self::isContainer($markerFile, $cgroup);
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
