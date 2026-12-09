package com.licenserail;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Device fingerprint: Windows, macOS and Linux hardware ids; on Android an app-scoped install id (see {@link #android}). */
public final class Fingerprints {
    private Fingerprints() {}

    /** Whether this runs on Android (ART or Dalvik), where the desktop commands and files don't exist. */
    public static boolean isAndroid() {
        return System.getProperty("java.vm.vendor", "").toLowerCase(Locale.ROOT).contains("android")
            || "Dalvik".equalsIgnoreCase(System.getProperty("java.vm.name", ""));
    }

    /** android.os.Build.MODEL by reflection (the SDK has no Android dependency); null when not on Android. */
    static String androidModel() {
        try { Object v = Class.forName("android.os.Build").getField("MODEL").get(null); return v instanceof String ? (String) v : null; }
        catch (ReflectiveOperationException | RuntimeException | LinkageError e) { return null; }
    }

    /**
     * Android: a random install id kept in {@code storageDir} (like iOS identifierForVendor: new after the app is reinstalled or its
     * data is cleared, which then needs a new activation) and the device model (Build.MODEL; "android" if unreadable), as on iOS. No
     * hardware ids, which Android doesn't give apps.
     */
    public static Licensing.Fingerprint android(String vendor, String product, Path storageDir) {
        Path f = storageDir.resolve("install.id");
        String id = file(f.toString());
        if (id == null) {
            id = java.util.UUID.randomUUID().toString();
            try { Files.createDirectories(storageDir); Files.write(f, id.getBytes(StandardCharsets.UTF_8)); }
            catch (IOException e) { throw new IllegalStateException("Can't store the install id in " + storageDir, e); }
        }
        return new Licensing.Fingerprint(Licensing.hashComponent(vendor, product, "machine", id), Licensing.UNAVAILABLE,
            Licensing.hashComponent(vendor, product, "host", androidModel() != null ? androidModel() : "android"), Licensing.UNAVAILABLE, "android");
    }

    public static Licensing.Fingerprint collect(String vendor, String product) { return collect(vendor, product, true, true); }

    /**
     * Like {@link #collect(String, String)}; with {@code includeDiskId} or {@code includeBoardId} false that identifier isn't
     * collected or sent (no command runs and no file is read just for it; on macOS the system query that gives the serial number
     * also returns the board ID, and it is discarded) and {@link Licensing#UNAVAILABLE} is sent in its place (see
     * {@link LicenseOptions.Builder#includeDiskId}).
     */
    public static Licensing.Fingerprint collect(String vendor, String product, boolean includeDiskId, boolean includeBoardId) {
        return collect(vendor, product, includeDiskId, includeBoardId, sources);
    }

    /** The commands, files, host name and OS name fingerprint collection uses; tests pass (or install) fakes. */
    interface Sources {
        /** Output of a command, stderr merged, exit code ignored; null when it can't run. */
        String run(String... cmd);
        /** Like {@link #run(String...)}, but stderr is discarded and a non-zero exit code gives null. */
        String runChecked(String... cmd);
        /** A file's trimmed content; null when missing, unreadable or empty. */
        String file(String path);
        String hostName();
        /** The os.name system property, lower case. */
        String osName();
    }

    static final Sources SYSTEM = new Sources() {
        @Override public String run(String... cmd) { return Fingerprints.run(cmd); }
        @Override public String runChecked(String... cmd) { return Fingerprints.runChecked(cmd); }
        @Override public String file(String path) { return Fingerprints.file(path); }
        @Override public String hostName() { return Fingerprints.hostName(); }
        @Override public String osName() { return System.getProperty("os.name", "").toLowerCase(Locale.ROOT); }
    };

    /** What {@link #collect(String, String, boolean, boolean)} uses (and so the client); tests replace it. */
    static volatile Sources sources = SYSTEM;

    static Licensing.Fingerprint collect(String vendor, String product, boolean includeDiskId, boolean includeBoardId, Sources src) {
        String os = src.osName();
        String machine, disk, host = src.hostName(), board;
        String osName;
        if (os.contains("win")) {
            machine = find(src.run("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid", "/reg:64"), "MachineGuid\\s+REG_SZ\\s+(\\S+)");
            disk = includeDiskId ? volumeSerial(src, "C:") : null;
            // Windows on another drive without a C: volume: the system drive. C: stays first, so no existing value changes.
            String systemDrive = System.getenv("SystemDrive");
            if (includeDiskId && disk == null && systemDrive != null && !systemDrive.trim().isEmpty() && !systemDrive.trim().equalsIgnoreCase("C:"))
                disk = volumeSerial(src, systemDrive.trim());
            board = !includeBoardId ? null : nz(src.run("powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_ComputerSystemProduct).UUID")).trim();
            osName = "windows";
        } else if (os.contains("mac")) {
            // Also gives the machine id (serial number), so it runs with the board ID off too; the UUID in it is then discarded.
            String io = nz(src.run("ioreg", "-rd1", "-c", "IOPlatformExpertDevice"));
            machine = find(io, "\"IOPlatformSerialNumber\"\\s*=\\s*\"([^\"]+)\"");
            board = !includeBoardId ? null : find(io, "\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"");
            disk = !includeDiskId ? null : find(src.run("diskutil", "info", "/"), "Volume UUID:\\s*([0-9A-F-]+)");
            osName = "macos";
        } else {
            machine = src.file("/etc/machine-id");
            if (machine == null) machine = src.file("/var/lib/dbus/machine-id");
            disk = includeDiskId ? linuxRootFilesystemUuid(src) : null;
            board = includeBoardId ? src.file("/sys/class/dmi/id/product_uuid") : null;
            osName = "linux";
        }
        if (board != null && board.replace("-", "").matches("(?i)[0F]*")) board = null;
        return new Licensing.Fingerprint(Licensing.hashComponent(vendor, product, "machine", machine), Licensing.hashComponent(vendor, product, "disk", disk),
            Licensing.hashComponent(vendor, product, "host", host), Licensing.hashComponent(vendor, product, "board", board), osName);
    }

    /** The serial number of a Windows volume ("vol C:"), as 8 upper-case hex digits; null when it can't be read. */
    private static String volumeSerial(Sources src, String drive) {
        Matcher m = Pattern.compile("([0-9A-F]{4})-([0-9A-F]{4})", Pattern.CASE_INSENSITIVE).matcher(nz(src.run("cmd", "/c", "vol", drive)));
        return m.find() ? (m.group(1) + m.group(2)).toUpperCase(Locale.ROOT) : null;
    }

    /**
     * Linux: the filesystem UUID of the root mount, the same source as the Go and .NET SDKs (the device of "/" in
     * /proc/self/mountinfo, then {@code blkid -s UUID -o value <device>}; stdout only, nothing on a non-zero exit).
     */
    static String linuxRootFilesystemUuid(Sources src) {
        return rootDeviceUuid(src.file("/proc/self/mountinfo"), dev -> src.runChecked("blkid", "-s", "UUID", "-o", "value", dev));
    }

    /** The UUID of the device mounted at "/" in {@code mountinfo}, read with {@code blkid}; null when either has nothing. */
    static String rootDeviceUuid(String mountinfo, java.util.function.Function<String, String> blkid) {
        if (mountinfo == null) return null;
        for (String line : mountinfo.split("\n")) {
            String[] f = line.trim().split("\\s+");
            for (int i = 0; i < f.length; i++) {
                if (f[i].equals("-") && f.length > 4 && f[4].equals("/") && i + 2 < f.length) {
                    String uuid = blkid.apply(f[i + 2]);
                    uuid = uuid == null ? null : uuid.trim();
                    return uuid == null || uuid.isEmpty() ? null : uuid;
                }
            }
        }
        return null;
    }

    /** The computer name; on Linux, when InetAddress can't resolve it (no hosts entry), /etc/hostname, then $HOSTNAME. */
    private static String hostName() {
        String name;
        try { name = InetAddress.getLocalHost().getHostName(); } catch (IOException | SecurityException e) { name = null; }
        if (name != null && !name.trim().isEmpty()) return name;
        return hostNameFallback(file("/etc/hostname"), System.getenv("HOSTNAME"));
    }

    /** The first line of /etc/hostname, else the HOSTNAME environment variable; null when neither has a name. */
    static String hostNameFallback(String etcHostname, String envHostname) {
        if (etcHostname != null) {
            String first = etcHostname.split("\\R", 2)[0].trim();
            if (!first.isEmpty()) return first;
        }
        return envHostname == null || envHostname.trim().isEmpty() ? null : envHostname.trim();
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private static String find(String text, String regex) {
        if (text == null) return null;
        Matcher m = Pattern.compile(regex, Pattern.CASE_INSENSITIVE).matcher(text);
        return m.find() ? m.group(1) : null;
    }

    private static String file(String path) {
        try { String v = new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8).trim(); return v.isEmpty() ? null : v; }
        catch (IOException | SecurityException e) { return null; }
    }

    /**
     * Runs a command and returns its output, or null on an error or after 5 seconds (the process is then killed). On Windows Java
     * starts child processes with CREATE_NO_WINDOW, so no console window appears.
     */
    static String run(String... cmd) {
        // The fingerprint commands keep stderr merged and ignore the exit code: changing either would change the hashes of devices
        // that are already registered.
        return run(false, cmd);
    }

    /** Like {@link #run(String...)}, but stderr is discarded and a non-zero exit code gives null (the virtual machine probe). */
    static String runChecked(String... cmd) {
        return run(true, cmd);
    }

    private static String run(boolean checked, String... cmd) {
        Process p = null;
        try {
            ProcessBuilder b = new ProcessBuilder(cmd).redirectInput(ProcessBuilder.Redirect.from(nullFile()));
            if (checked) b.redirectError(ProcessBuilder.Redirect.to(nullFile())); else b.redirectErrorStream(true);
            p = b.start();
            Process proc = p;
            CompletableFuture<String> out = CompletableFuture.supplyAsync(() -> {
                try { return LicenseClient.readAll(proc.getInputStream()); } catch (IOException e) { return null; }
            });
            if (!p.waitFor(5, TimeUnit.SECONDS)) { p.destroyForcibly(); return null; }
            if (checked && p.exitValue() != 0) return null;
            return out.get(1, TimeUnit.SECONDS);
        } catch (Exception e) {
            if (p != null) p.destroyForcibly();
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return null;
        }
    }

    private static java.io.File nullFile() {
        return new java.io.File(System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win") ? "NUL" : "/dev/null");
    }
}
