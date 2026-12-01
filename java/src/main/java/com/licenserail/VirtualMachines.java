package com.licenserail;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/**
 * Best-effort virtual machine and container detection (no admin rights): Windows Win32_ComputerSystem manufacturer/model,
 * Linux DMI vendor/product, the cpuinfo hypervisor flag and container markers, macOS kern.hv_vmm_present. The result is sent
 * as {@code virtualMachine} with activations and trials; vendors can refuse those on virtual machines.
 */
public final class VirtualMachines {
    private VirtualMachines() {}

    private static final List<String> VENDORS = List.of("vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "bhyve",
        "amazon ec2", "google compute engine", "openstack", "hvm domu");
    private static final List<String> CONTAINERS = List.of("docker", "kubepods", "containerd", "lxc", "libpod");

    /** Detects on this computer; false when nothing points to a virtual machine (or nothing can be read). */
    public static boolean detect() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        try {
            if (os.contains("win")) {
                String out = Fingerprints.run("powershell", "-NoProfile", "-Command",
                    "$c = Get-CimInstance Win32_ComputerSystem; $c.Manufacturer; $c.Model");
                return fromWindows(out);
            }
            if (os.contains("mac")) return fromSysctl(Fingerprints.run("sysctl", "-n", "kern.hv_vmm_present"));
            return fromLinux(file("/sys/class/dmi/id/sys_vendor"), file("/sys/class/dmi/id/product_name"), file("/proc/cpuinfo"),
                Files.exists(Path.of("/.dockerenv")) || Files.exists(Path.of("/run/.containerenv")), file("/proc/1/cgroup"));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Hardware vendor and model strings (SMBIOS) that name a hypervisor or a cloud VM. */
    public static boolean isVirtualHardware(String manufacturer, String model) {
        String m = manufacturer == null ? "" : manufacturer.toLowerCase(Locale.ROOT);
        String p = model == null ? "" : model.toLowerCase(Locale.ROOT);
        if (m.contains("microsoft") && p.contains("virtual machine")) return true;  // Hyper-V, Azure
        String both = m + " " + p;
        for (String v : VENDORS) if (both.contains(v)) return true;
        return false;
    }

    /** PowerShell output: Manufacturer on the first line, Model on the second. */
    public static boolean fromWindows(String output) {
        if (output == null) return false;
        String[] lines = output.strip().split("\\R");
        return isVirtualHardware(lines[0].strip(), lines.length > 1 ? lines[1].strip() : "");
    }

    /** /proc/cpuinfo: the "hypervisor" CPU flag. */
    public static boolean hasHypervisorFlag(String cpuinfo) {
        if (cpuinfo == null) return false;
        for (String line : cpuinfo.split("\\R"))
            if (line.toLowerCase(Locale.ROOT).startsWith("flags") && (" " + line.substring(line.indexOf(':') + 1).toLowerCase(Locale.ROOT) + " ").contains(" hypervisor "))
                return true;
        return false;
    }

    /** /.dockerenv or /run/.containerenv, or a container runtime in /proc/1/cgroup. */
    public static boolean isContainer(boolean markerFile, String cgroup) {
        if (markerFile) return true;
        String c = cgroup == null ? "" : cgroup.toLowerCase(Locale.ROOT);
        for (String v : CONTAINERS) if (c.contains(v)) return true;
        return false;
    }

    public static boolean fromLinux(String sysVendor, String productName, String cpuinfo, boolean containerMarker, String cgroup) {
        return isVirtualHardware(sysVendor, productName) || hasHypervisorFlag(cpuinfo) || isContainer(containerMarker, cgroup);
    }

    /** {@code sysctl -n kern.hv_vmm_present}: 1 inside a virtual machine. */
    public static boolean fromSysctl(String output) {
        if (output == null) return false;
        String t = output.strip();
        return t.endsWith("1") && (t.length() == 1 || !Character.isDigit(t.charAt(t.length() - 2)));
    }

    private static String file(String path) {
        try { return Files.readString(Path.of(path)); } catch (Exception e) { return null; }
    }
}
