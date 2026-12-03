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

    public static Licensing.Fingerprint collect(String vendor, String product) {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String machine, disk, host = hostName(), board;
        String osName;
        if (os.contains("win")) {
            machine = find(run("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid", "/reg:64"), "MachineGuid\\s+REG_SZ\\s+(\\S+)");
            Matcher m = Pattern.compile("([0-9A-F]{4})-([0-9A-F]{4})", Pattern.CASE_INSENSITIVE).matcher(nz(run("cmd", "/c", "vol", "C:")));
            disk = m.find() ? (m.group(1) + m.group(2)).toUpperCase(Locale.ROOT) : null;
            board = nz(run("powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_ComputerSystemProduct).UUID")).trim();
            osName = "windows";
        } else if (os.contains("mac")) {
            String io = nz(run("ioreg", "-rd1", "-c", "IOPlatformExpertDevice"));
            machine = find(io, "\"IOPlatformSerialNumber\"\\s*=\\s*\"([^\"]+)\"");
            board = find(io, "\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"");
            disk = find(run("diskutil", "info", "/"), "Volume UUID:\\s*([0-9A-F-]+)");
            osName = "macos";
        } else {
            machine = file("/etc/machine-id");
            if (machine == null) machine = file("/var/lib/dbus/machine-id");
            disk = null;
            board = file("/sys/class/dmi/id/product_uuid");
            osName = "linux";
        }
        if (board != null && board.replace("-", "").matches("(?i)[0F]*")) board = null;
        return new Licensing.Fingerprint(Licensing.hashComponent(vendor, product, "machine", machine), Licensing.hashComponent(vendor, product, "disk", disk),
            Licensing.hashComponent(vendor, product, "host", host), Licensing.hashComponent(vendor, product, "board", board), osName);
    }

    private static String hostName() {
        try { return InetAddress.getLocalHost().getHostName(); } catch (IOException e) { return null; }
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
