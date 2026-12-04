package com.licenserail;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Best-effort virtual machine and container detection (no admin rights), the same rules in every LicenseRail SDK
 * (docs/saas/license-rules.md, "Virtual machine detection"): Windows Win32_ComputerSystem manufacturer/model, Linux DMI vendor/product,
 * the cpuinfo hypervisor flag and container markers (WSL is not virtual), macOS kern.hv_vmm_present. The result is sent as
 * {@code virtualMachine} with activations and trials; vendors can refuse those on virtual machines. A false positive refuses a paying
 * customer, so only hypervisor names count (cloud vendor names don't: they also sell bare metal).
 */
public final class VirtualMachines {
    private VirtualMachines() {}

    /** Hypervisor names, case-insensitive whole words. */
    private static final Pattern HYPERVISOR = Pattern.compile("\\b(?:VMware|VirtualBox|innotek|QEMU|KVM|Xen|HVM domU|Parallels|Bochs|bhyve)\\b",
        Pattern.CASE_INSENSITIVE);
    private static final Pattern MICROSOFT = Pattern.compile("\\bMicrosoft Corporation\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern VIRTUAL_MACHINE = Pattern.compile("\\bVirtual Machine\\b", Pattern.CASE_INSENSITIVE);
    private static final List<String> CONTAINERS = java.util.Arrays.asList("docker", "kubepods", "containerd", "lxc");

    /** Line breaks as \R matches them, spelled out for Android's regex engine. */
    private static final String LINE_BREAK = "\\r\\n|[\\n\\u000B\\u000C\\r\\u0085\\u2028\\u2029]";
    private static volatile CompletableFuture<Boolean> probe;

    /**
     * Starts the probe on a background thread (once per process); {@link #tryDetect()} then only waits for it. {@code LicenseClient}
     * starts it the first time it needs the answer (activate, checkout, trial); call this early (e.g. on the license screen) to have
     * the answer ready.
     */
    public static CompletableFuture<Boolean> start() {
        CompletableFuture<Boolean> p = probe;
        if (p == null) {
            synchronized (VirtualMachines.class) {
                if (probe == null) probe = CompletableFuture.supplyAsync(VirtualMachines::detectNow, r -> {
                    Thread t = new Thread(r, "licenserail-vm-probe");
                    t.setDaemon(true);
                    t.start();
                });
                p = probe;
            }
        }
        return p;
    }

    /** For tests: whether the probe has been started in this process. */
    static boolean started() { return probe != null; }

    /**
     * Whether this process runs in a virtual machine or a container (detected once per process, at most about 5 seconds). Empty when
     * it can't be told (an error or a timeout): send nothing then. {@code tryDetect().orElse(null)} gives the value to send.
     */
    public static Optional<Boolean> tryDetect() {
        try { return Optional.ofNullable(start().get(6, TimeUnit.SECONDS)); } catch (Exception e) { return Optional.empty(); }
    }

    /**
     * Whether this process runs in a virtual machine or a container: true only when detected; false when not, and also when it can't
     * be told (an error or a timeout). Never null. Use {@link #tryDetect()} to tell "not virtual" from "unknown".
     */
    public static Boolean detect() {
        return tryDetect().orElse(false);
    }

    private static Boolean detectNow() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        try {
            if (os.contains("win")) {
                // Java starts child processes with CREATE_NO_WINDOW, so no console flashes; runChecked kills it after 5 seconds, drops
                // stderr and gives null on a non-zero exit code (PowerShell error text is no answer, not "not virtual").
                String out = Fingerprints.runChecked("powershell", "-NoProfile", "-NonInteractive", "-Command",
                    "$c = Get-CimInstance Win32_ComputerSystem; $c.Manufacturer; $c.Model");
                return Licensing.isBlank(out) ? null : fromWindows(out);
            }
            if (os.contains("mac")) {
                String out = Fingerprints.runChecked("sysctl", "-n", "kern.hv_vmm_present");
                return out == null ? null : fromSysctl(out);
            }
            return fromLinux(file("/sys/class/dmi/id/sys_vendor"), file("/sys/class/dmi/id/product_name"), file("/proc/cpuinfo"),
                Files.exists(Paths.get("/.dockerenv")) || Files.exists(Paths.get("/run/.containerenv")), file("/proc/1/cgroup"),
                file("/proc/sys/kernel/osrelease"));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Hardware manufacturer and model strings (Windows Win32_ComputerSystem; Linux sys_vendor and product_name) that name a hypervisor,
     * or a Hyper-V guest ("Virtual Machine" by "Microsoft Corporation"; a Windows host with Hyper-V or VBS reports its own hardware).
     */
    public static boolean isVirtualHardware(String manufacturer, String model) {
        String m = manufacturer == null ? "" : Licensing.strip(manufacturer), p = model == null ? "" : Licensing.strip(model);
        if (MICROSOFT.matcher(m).find() && VIRTUAL_MACHINE.matcher(p).find()) return true;
        return HYPERVISOR.matcher(m).find() || HYPERVISOR.matcher(p).find();
    }

    /** PowerShell output: Manufacturer on the first line, Model on the second. */
    public static boolean fromWindows(String output) {
        if (output == null) return false;
        String[] lines = Licensing.strip(output).split(LINE_BREAK);
        return isVirtualHardware(Licensing.strip(lines[0]), lines.length > 1 ? Licensing.strip(lines[1]) : "");
    }

    /** /proc/cpuinfo: the "hypervisor" CPU flag. */
    public static boolean hasHypervisorFlag(String cpuinfo) {
        if (cpuinfo == null) return false;
        for (String line : cpuinfo.split(LINE_BREAK))
            if (line.toLowerCase(Locale.ROOT).startsWith("flags") && line.indexOf(':') >= 0
                && (" " + line.substring(line.indexOf(':') + 1).toLowerCase(Locale.ROOT).replace('\t', ' ') + " ").contains(" hypervisor "))
                return true;
        return false;
    }

    /** /.dockerenv or /run/.containerenv, or docker, kubepods, containerd or lxc in /proc/1/cgroup. */
    public static boolean isContainer(boolean markerFile, String cgroup) {
        if (markerFile) return true;
        String c = cgroup == null ? "" : cgroup.toLowerCase(Locale.ROOT);
        for (String v : CONTAINERS) if (c.contains(v)) return true;
        return false;
    }

    /** /proc/sys/kernel/osrelease of WSL (contains "microsoft" or "WSL"): Windows' own Linux, not a virtual machine. */
    public static boolean isWsl(String osrelease) {
        if (osrelease == null) return false;
        String r = osrelease.toLowerCase(Locale.ROOT);
        return r.contains("microsoft") || r.contains("wsl");
    }

    public static boolean fromLinux(String sysVendor, String productName, String cpuinfo, boolean containerMarker, String cgroup) {
        return fromLinux(sysVendor, productName, cpuinfo, containerMarker, cgroup, null);
    }

    /**
     * Linux: a container (also a Docker container on a WSL2 host, e.g. Docker Desktop); otherwise false under WSL; otherwise a
     * hypervisor name in DMI or the hypervisor CPU flag.
     */
    public static boolean fromLinux(String sysVendor, String productName, String cpuinfo, boolean containerMarker, String cgroup, String osrelease) {
        if (isContainer(containerMarker, cgroup)) return true;
        if (isWsl(osrelease)) return false;
        return isVirtualHardware(sysVendor, productName) || hasHypervisorFlag(cpuinfo);
    }

    /** {@code sysctl -n kern.hv_vmm_present}: 1 inside a virtual machine. */
    public static boolean fromSysctl(String output) {
        if (output == null) return false;
        String t = Licensing.strip(output);
        return t.endsWith("1") && (t.length() == 1 || !Character.isDigit(t.charAt(t.length() - 2)));
    }

    private static String file(String path) {
        try { return new String(Files.readAllBytes(Paths.get(path)), java.nio.charset.StandardCharsets.UTF_8); } catch (Exception e) { return null; }
    }
}
