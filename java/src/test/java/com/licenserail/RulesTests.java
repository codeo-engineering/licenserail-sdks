package com.licenserail;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * License rules (docs/saas/license-rules.md): matching strategies (shared vectors), virtual machine detection parsing, app versions,
 * expired/grace tokens, and the request bodies of activate, trial, borrow, use and refresh against a local HTTP server.
 */
public final class RulesTests {
    private static int failures = 0, checks = 0;

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args.length > 0 ? args[0] : "../test-vectors");

        for (Object o : (List<Object>) Json.object(Files.readString(dir.resolve("match-strategies.json"))).get("cases")) {
            Map<String, Object> c = (Map<String, Object>) o;
            String strategy = (String) c.get("strategy");
            boolean m = Licensing.matches(Licensing.Fingerprint.fromMap((Map<?, ?>) c.get("registered")),
                Licensing.Fingerprint.fromMap((Map<?, ?>) c.get("presented")), strategy);
            check(m == (Boolean) c.get("matches"), "match-strategies " + c.get("name"));
        }

        detection();
        versions();
        versionVectors(dir);
        tokens();
        errorMessages(dir);
        client();
        android();

        System.out.println(failures == 0 ? "All " + checks + " rule checks passed." : failures + " of " + checks + " rule check(s) failed.");
        if (failures > 0) System.exit(1);
    }

    private static void detection() {
        check(VirtualMachines.fromWindows("VMware, Inc.\r\nVMware7,1\r\n"), "windows vmware");
        check(VirtualMachines.fromWindows("innotek GmbH\nVirtualBox\n"), "windows virtualbox");
        check(VirtualMachines.fromWindows("Microsoft Corporation\nVirtual Machine\n"), "windows hyper-v");
        check(!VirtualMachines.fromWindows("Microsoft Corporation\nSurface Laptop 5\n"), "windows surface");
        check(!VirtualMachines.fromWindows("Dell Inc.\nXPS 15 9520\n"), "windows dell");
        check(VirtualMachines.fromWindows("QEMU\nStandard PC (Q35 + ICH9, 2009)"), "windows qemu");
        check(VirtualMachines.fromWindows("Parallels International GmbH.\nParallels ARM Virtual Machine"), "windows parallels");
        check(!VirtualMachines.fromWindows(""), "windows empty");
        check(!VirtualMachines.fromWindows(null), "windows null");
        check(!VirtualMachines.isVirtualHardware("Amazon EC2", "m5.metal"), "amazon: cloud vendor names don't count");
        check(!VirtualMachines.isVirtualHardware("Google", "Google Compute Engine"), "google: cloud vendor names don't count");
        check(!VirtualMachines.isVirtualHardware("DigitalOcean", "Droplet") && !VirtualMachines.isVirtualHardware("Hetzner", "vServer"), "digitalocean/hetzner");
        check(VirtualMachines.isVirtualHardware("Amazon EC2", "KVM"), "amazon with a hypervisor name");
        check(!VirtualMachines.isVirtualHardware("Microsoft Corporation", "Surface Pro 9"), "hyper-v host (surface)");
        check(!VirtualMachines.fromWindows("Dell Inc.\nPrecision 5570\n"), "windows host with Hyper-V/VBS reports its own hardware");
        check(!VirtualMachines.isVirtualHardware("Contoso", "Virtual Machine"), "virtual machine without microsoft");
        check(VirtualMachines.isVirtualHardware("microsoft corporation", "VIRTUAL MACHINE"), "hyper-v guest case-insensitive");
        check(!VirtualMachines.isVirtualHardware("Xenon Systems", "Kvmax 3"), "whole words only (xenon, kvmax)");
        check(!VirtualMachines.isVirtualHardware("ACME", "QEMUX"), "whole words only (qemux)");
        check(VirtualMachines.isVirtualHardware("BOCHS", "bochs") && VirtualMachines.isVirtualHardware("FreeBSD", "BHYVE"), "bochs/bhyve");
        check(!VirtualMachines.isVirtualHardware(null, null) && !VirtualMachines.isVirtualHardware("", ""), "nothing read");
        check(VirtualMachines.isVirtualHardware("Xen", "HVM domU"), "xen");
        check(VirtualMachines.isVirtualHardware("Red Hat", "KVM"), "kvm");
        check(!VirtualMachines.isVirtualHardware("LENOVO", "20XW0026GE"), "lenovo");
        String cpuHost = "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu vme de pse tsc msr pae\n";
        String cpuVm = "processor\t: 0\nflags\t\t: fpu vme de pse tsc hypervisor lahf_lm\n";
        check(!VirtualMachines.hasHypervisorFlag(cpuHost), "cpuinfo host");
        check(VirtualMachines.hasHypervisorFlag(cpuVm), "cpuinfo hypervisor");
        check(!VirtualMachines.hasHypervisorFlag("flags : fpu hypervisorx\n"), "cpuinfo partial word");
        check(VirtualMachines.isContainer(true, null), "dockerenv");
        check(VirtualMachines.isContainer(false, "12:memory:/docker/3f1a2b\n"), "cgroup docker");
        check(VirtualMachines.isContainer(false, "1:name=systemd:/kubepods/burstable/pod1\n"), "cgroup kubepods");
        check(!VirtualMachines.isContainer(false, "0::/init.scope\n"), "cgroup host");
        check(VirtualMachines.fromLinux("QEMU", "Standard PC (i440FX + PIIX, 1996)", cpuHost, false, "0::/"), "linux qemu");
        check(!VirtualMachines.fromLinux("Dell Inc.", "OptiPlex 7090", cpuHost, false, "0::/init.scope"), "linux host");
        check(VirtualMachines.fromLinux(null, null, cpuVm, false, null), "linux hypervisor flag only");
        check(VirtualMachines.fromSysctl("1\n"), "sysctl 1");
        check(!VirtualMachines.fromSysctl("0\n"), "sysctl 0");
        check(VirtualMachines.fromSysctl("kern.hv_vmm_present: 1"), "sysctl named");
        check(!VirtualMachines.fromSysctl(""), "sysctl unknown");
        check(VirtualMachines.isContainer(false, "0::/system.slice/containerd.service\n") && VirtualMachines.isContainer(false, "5:cpu:/lxc/web\n"),
            "cgroup containerd/lxc");
        check(VirtualMachines.isContainer(true, "0::/") && VirtualMachines.fromLinux("Dell Inc.", "OptiPlex", cpuHost, false, "0::/", "6.5.0-generic") == false,
            "run/.containerenv marker; plain linux");
        String wsl = "5.15.153.1-microsoft-standard-WSL2\n";
        check(VirtualMachines.isWsl(wsl) && VirtualMachines.isWsl("4.4.0-19041-Microsoft"), "wsl osrelease");
        check(!VirtualMachines.fromLinux("Microsoft Corporation", "Virtual Machine", cpuVm, false, "0::/", wsl), "wsl2: not virtual (hypervisor flag)");
        check(VirtualMachines.fromLinux(null, null, cpuVm, true, "12:memory:/docker/1", wsl), "container on a wsl2 host (Docker Desktop): virtual");
        check(VirtualMachines.fromLinux(null, null, cpuVm, false, "0::/docker/abc", wsl), "container on wsl2 by cgroup: virtual");
        check(VirtualMachines.fromLinux(null, null, cpuVm, false, null, "6.5.0-generic"), "hypervisor flag outside wsl");

        // Linux fingerprint parts that were empty: the root filesystem UUID (as Go/.NET) and the host name fallbacks.
        String mountinfo = "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n23 22 0:5 / /dev rw - devtmpfs udev rw\n";
        String[] asked = new String[1];
        check("1b2c3d4e-0000-4000-8000-00000000abcd".equals(Fingerprints.rootDeviceUuid(mountinfo, dev -> { asked[0] = dev; return "1b2c3d4e-0000-4000-8000-00000000abcd\n"; }))
            && "/dev/sda2".equals(asked[0]), "linux disk id: blkid UUID of the device mounted at /");
        check(Fingerprints.rootDeviceUuid(mountinfo, dev -> null) == null && Fingerprints.rootDeviceUuid(null, dev -> "x") == null
            && Fingerprints.rootDeviceUuid("23 22 0:5 / /dev rw - devtmpfs udev rw\n", dev -> "x") == null, "linux disk id: nothing when unreadable");
        check("box".equals(Fingerprints.hostNameFallback("box\n", "env")) && "env".equals(Fingerprints.hostNameFallback(null, " env "))
            && "env".equals(Fingerprints.hostNameFallback("  \n", "env")) && Fingerprints.hostNameFallback(null, null) == null, "host name fallbacks");
        check(VirtualMachines.fromLinux("Microsoft Corporation", "Virtual Machine", cpuHost, false, "0::/", "6.5.0-azure"), "linux hyper-v guest");
        // includeDiskId / includeBoardId off: not collected (no command or file just for them), sent as the placeholder; the
        // defaults still read them. Fake command output and files for each OS, so this runs the same on every machine.
        for (String os : List.of("windows 11", "mac os x", "linux")) {
            Licensing.Fingerprint all = Fingerprints.collect("ten_x", "app", true, true, new FakeSources(os));
            check(!Licensing.UNAVAILABLE.equals(all.diskId) && !Licensing.UNAVAILABLE.equals(all.boardId), os + ": defaults read disk and board");
            FakeSources off = new FakeSources(os);
            Licensing.Fingerprint none = Fingerprints.collect("ten_x", "app", false, false, off);
            check(Licensing.UNAVAILABLE.equals(none.diskId) && Licensing.UNAVAILABLE.equals(none.boardId), os + ": disk/board off: placeholder");
            check(none.machineId.equals(all.machineId) && none.hostName.equals(all.hostName), os + ": disk/board off: machine and host unchanged");
            check(off.diskOrBoardTouched() == null, os + ": disk/board off: not read (" + off.diskOrBoardTouched() + ")");
            Licensing.Fingerprint diskOnly = Fingerprints.collect("ten_x", "app", true, false, new FakeSources(os));
            check(diskOnly.diskId.equals(all.diskId) && Licensing.UNAVAILABLE.equals(diskOnly.boardId), os + ": board off only: disk still read");
            Licensing.Fingerprint boardOnly = Fingerprints.collect("ten_x", "app", false, true, new FakeSources(os));
            check(boardOnly.boardId.equals(all.boardId) && Licensing.UNAVAILABLE.equals(boardOnly.diskId), os + ": disk off only: board still read");
        }
    }

    private static void versions() {
        check(Licensing.compareVersions("1.10.2", "1.9") > 0, "1.10.2 > 1.9");
        check(Licensing.compareVersions("2.0", "2.0.0") == 0, "2.0 == 2.0.0");
        check(Licensing.compareVersions("v2.1", "2.1.0-beta") == 0, "v2.1 == 2.1.0-beta");
        check(Licensing.compareVersions("2.0.1", "2.1") < 0, "2.0.1 < 2.1");
        check(Licensing.isVersion("3.4") && !Licensing.isVersion("beta") && !Licensing.isVersion("") && !Licensing.isVersion(null), "isVersion");
        Map<String, Object> p = Map.of("maxAppVersion", "2.0");
        check(Licensing.appVersionAllowed(p, "2.0.0"), "2.0.0 allowed up to 2.0");
        check(!Licensing.appVersionAllowed(p, "2.0.1"), "2.0.1 not allowed up to 2.0");
        check(Licensing.appVersionAllowed(p, null), "no app version: allowed");
        check(Licensing.appVersionAllowed(Map.of(), "9.9"), "no maxAppVersion: allowed");
    }

    /** test-vectors/versions.json: the server's isVersion and compare. */
    @SuppressWarnings("unchecked")
    private static void versionVectors(Path dir) throws Exception {
        Map<String, Object> v = Json.object(Files.readString(dir.resolve("versions.json")));
        for (Object o : (List<Object>) v.get("isVersion")) {
            Map<String, Object> c = (Map<String, Object>) o;
            check(Licensing.isVersion((String) c.get("version")) == (Boolean) c.get("valid"), "versions.json isVersion '" + c.get("version") + "'");
        }
        for (Object o : (List<Object>) v.get("compare")) {
            Map<String, Object> c = (Map<String, Object>) o;
            int sign = Integer.signum(Licensing.compareVersions((String) c.get("a"), (String) c.get("b")));
            check(sign == ((Number) c.get("sign")).intValue(), "versions.json compare " + c.get("a") + " vs " + c.get("b"));
            int back = Integer.signum(Licensing.compareVersions((String) c.get("b"), (String) c.get("a")));
            check(back == -((Number) c.get("sign")).intValue(), "versions.json compare " + c.get("b") + " vs " + c.get("a"));
        }
        check(Licensing.compareVersions("1.0\n", "\t1.0 ") == 0 && Licensing.isVersion("\n2.0\r\n"), "trims newlines and tabs");
        check(Licensing.isVersion("   　 1.0 \u0085") && Licensing.compareVersions(" v1.2 ", "1.2") == 0,
            "trims Unicode whitespace (NBSP, figure/narrow spaces, separators, NEL)");
        check(!Licensing.isVersion("​1.0") && !Licensing.isVersion("\u001c1.0"), "zero-width space and U+001C are not whitespace");
        String fifty = "1" + "é".repeat(49);
        check(Licensing.isVersion(fifty) && !Licensing.isVersion(fifty + "x") && !Licensing.isVersion("1" + "😀".repeat(25)),
            "50 UTF-16 code units (a surrogate pair counts 2)");
    }

    // ------------------------------------------------------------------ signed tokens

    private static KeyPair keys;
    private static String pem;
    private static final Licensing.Fingerprint DEVICE = new Licensing.Fingerprint("m", "d", "h", "b", "linux");

    private static String sign(Map<String, Object> payload) throws Exception {
        String body = Base64.getUrlEncoder().withoutPadding().encodeToString(Json.write(payload).getBytes(StandardCharsets.UTF_8));
        Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
        s.initSign(keys.getPrivate());
        s.update(body.getBytes(StandardCharsets.US_ASCII));
        return body + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());
    }

    private static Map<String, Object> payload(Map<String, Object> extra) {
        Instant now = Instant.now();
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("licenseId", "00000000-0000-0000-0000-000000000001");
        p.put("activationId", "00000000-0000-0000-0000-000000000002");
        p.put("licenseKey", "LR-TEST");
        p.put("product", "app");
        p.put("customer", "Acme");
        p.put("kind", "full");
        p.put("issuedAt", now.minusSeconds(60).toString());
        p.put("refreshAfter", now.plus(Duration.ofDays(1)).toString());
        p.put("offlineUntil", now.plus(Duration.ofDays(30)).toString());
        p.put("fingerprint", DEVICE.toMap());
        p.put("suspended", false);
        p.putAll(extra);
        return p;
    }

    private static void tokens() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        keys = g.generateKeyPair();
        pem = "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder().encodeToString(keys.getPublic().getEncoded()) + "\n-----END PUBLIC KEY-----\n";
        var key = Licensing.importPublicKey(pem);
        Instant now = Instant.now(), seen = now.minusSeconds(30);
        Licensing.Fingerprint otherHost = new Licensing.Fingerprint("m", "d", "x", "b", "linux");

        Map<String, Object> plain = Licensing.verifyToken(sign(payload(Map.of())), key);
        check(Licensing.evaluate(plain, "app", otherHost, now, seen) == Licensing.Status.Valid, "default matching: one part changed");
        Map<String, Object> strict = Licensing.verifyToken(sign(payload(Map.of("matching", "strict"))), key);
        check(Licensing.evaluate(strict, "app", otherHost, now, seen) == Licensing.Status.WrongMachine, "strict matching: one part changed");
        check(Licensing.evaluate(strict, "app", DEVICE, now, seen) == Licensing.Status.Valid, "strict matching: same device");
        Map<String, Object> loose = Licensing.verifyToken(sign(payload(Map.of("matching", "loose"))), key);
        check(Licensing.evaluate(loose, "app", new Licensing.Fingerprint("z", "z", "h", "z", "linux"), now, seen) == Licensing.Status.Valid, "loose matching");

        Map<String, Object> capped = Licensing.verifyToken(sign(payload(Map.of("maxAppVersion", "2.0"))), key);
        check(Licensing.evaluate(capped, "app", DEVICE, now, seen, "2.1") == Licensing.Status.AppVersionNotAllowed, "maxAppVersion: newer app");
        check(Licensing.evaluate(capped, "app", DEVICE, now, seen, "2.0.0") == Licensing.Status.Valid, "maxAppVersion: same version");
        check(Licensing.evaluate(capped, "app", DEVICE, now, seen, "1.4") == Licensing.Status.Valid, "maxAppVersion: older app");
        check(Licensing.evaluate(capped, "app", DEVICE, now, seen) == Licensing.Status.Valid, "maxAppVersion: version not given");

        Map<String, Object> expired = Licensing.verifyToken(sign(payload(Map.of("expired", true))), key);
        check(Licensing.evaluate(expired, "app", DEVICE, now, seen) == Licensing.Status.Valid, "expired (maintain/allow) stays valid");
        check(new LicenseClient.License(expired).isExpired() && new LicenseClient.License(expired).expiresAt() == null, "expired exposed");

        String graceEnd = now.plus(Duration.ofDays(3)).toString();
        Map<String, Object> grace = Licensing.verifyToken(sign(payload(Map.of("graceUntil", graceEnd, "expiresAt", graceEnd))), key);
        check(Licensing.evaluate(grace, "app", DEVICE, now, seen) == Licensing.Status.Valid, "grace: valid");
        check(Licensing.evaluate(grace, "app", DEVICE, now.plus(Duration.ofDays(4)), seen) == Licensing.Status.Expired, "grace: expired after");
        LicenseClient.License g2 = new LicenseClient.License(grace);
        check(g2.isInGrace() && g2.graceUntil().equals(Instant.parse(graceEnd)), "grace exposed");

        LicenseClient.License extra = new LicenseClient.License(Licensing.verifyToken(sign(payload(Map.of(
            "borrowedUntil", graceEnd, "maxUses", 10, "uses", 4, "overage", true, "matching", "loose"))), key));
        check(Instant.parse(graceEnd).equals(extra.borrowedUntil()), "borrowedUntil");
        check(Integer.valueOf(10).equals(extra.maxUses()) && Integer.valueOf(4).equals(extra.uses()), "maxUses/uses");
        check(extra.isOverage() && "loose".equals(extra.matching()) && !extra.isTrial(), "overage/matching");

        String realEnd = now.plus(Duration.ofDays(1)).toString();
        LicenseClient.License dated = new LicenseClient.License(Licensing.verifyToken(sign(payload(Map.of(
            "expired", true, "licenseExpiresAt", realEnd))), key));
        check(Instant.parse(realEnd).equals(dated.licenseExpiresAt()) && dated.expiresAt() == null, "licenseExpiresAt exposed, expiresAt absent");
        check(new LicenseClient.License(plain).licenseExpiresAt() == null, "licenseExpiresAt absent = perpetual");
        String pastEnd = now.minus(Duration.ofDays(10)).toString();
        Map<String, Object> maintained = Licensing.verifyToken(sign(payload(Map.of("expired", true, "licenseExpiresAt", pastEnd))), key);
        check(Licensing.evaluate(maintained, "app", DEVICE, now, seen) == Licensing.Status.Valid, "licenseExpiresAt in the past is never enforced");
    }

    /** test-vectors/error-messages.json: every server code has a constant and the same fallback text in every SDK. */
    @SuppressWarnings("unchecked")
    private static void errorMessages(Path dir) throws Exception {
        Map<String, Object> v = Json.object(Files.readString(dir.resolve("error-messages.json")));
        Map<String, Object> server = (Map<String, Object>) v.get("serverCodes");
        Map<String, Object> expected = new java.util.TreeMap<>(server);
        expected.putAll((Map<String, Object>) v.get("clientCodes"));
        check(new java.util.TreeMap<>(ErrorCodes.messages()).equals(expected), "the message table is exactly test-vectors/error-messages.json");
        java.util.Set<Object> constants = new java.util.HashSet<>();
        for (java.lang.reflect.Field f : ErrorCodes.class.getFields())
            if (f.getType() == String.class && java.lang.reflect.Modifier.isStatic(f.getModifiers())) constants.add(f.get(null));
        String unknown = (String) v.get("unknownMessage");
        for (Map.Entry<String, Object> e : server.entrySet()) {
            String code = e.getKey(), text = (String) e.getValue();
            check(constants.contains(code), "constant for " + code);
            check(text.equals(ErrorCodes.message(code)) && text.equals(ErrorCodes.message(code, null)) && text.equals(ErrorCodes.message(code, "")),
                "fallback message for " + code);
            check("From the server.".equals(ErrorCodes.message(code, "From the server.")), "server message wins for " + code);
        }
        check(ErrorCodes.message("no_such_code") == null && unknown.equals(ErrorCodes.message("no_such_code", null))
            && unknown.equals(ErrorCodes.message(null, null)), "unknown code: Server error.");
    }

    // ------------------------------------------------------------------ client against a local server

    private record Call(String path, Map<String, Object> body) {}

    private static final List<Call> calls = new ArrayList<>();
    private static final Deque<Object[]> replies = new ArrayDeque<>();

    private static void reply(int status, Object body) { replies.add(new Object[] { status, body instanceof String ? body : Json.write(body) }); }

    private static void reply(int status, Object body, String retryAfter) {
        replies.add(new Object[] { status, body instanceof String ? body : Json.write(body), retryAfter });
    }

    private static Call last() { return calls.get(calls.size() - 1); }

    private static boolean isClientTime(Object v) {
        if (!(v instanceof String)) return false;
        Instant t = Instant.parse((String) v);
        return ((String) v).endsWith("Z") && Duration.between(t, Instant.now()).abs().getSeconds() < 120;
    }

    private static void client() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            synchronized (calls) { calls.add(new Call(ex.getRequestURI().getPath(), Json.object(body))); }
            Object[] r = replies.isEmpty() ? new Object[] { 500, "{\"code\":\"error\",\"message\":\"no reply queued\"}" } : replies.poll();
            if ((Integer) r[0] < 0) { ex.close(); return; } // the connection drops without an answer: a network failure
            byte[] out = ((String) r[1]).getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            if (r.length > 2) ex.getResponseHeaders().add("Retry-After", (String) r[2]);
            ex.sendResponseHeaders((Integer) r[0], out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.start();
        Path storage = Files.createTempDirectory("licenserail-rules");
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort();
            LicenseClient c = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .appVersion("1.2.0").keyId("key_1").virtualMachine(true).storageDir(storage).fingerprint(() -> DEVICE).build());

            // Trial
            Instant end = Instant.now().plus(Duration.ofDays(14));
            reply(200, Map.of("token", sign(payload(Map.of("licenseKey", "", "customer", "", "kind", "trial", "trial", true,
                "expiresAt", end.toString(), "refreshAfter", end.toString(), "offlineUntil", end.toString())))));
            LicenseClient.ActivationResult t = c.startTrial();
            check(t.success(), "startTrial succeeds: " + t.message());
            Call trial = last();
            check(trial.path().equals("/api/client/v2/trial"), "trial path");
            check("key_1".equals(trial.body().get("keyId")) && "app".equals(trial.body().get("product")) && "1.2.0".equals(trial.body().get("appVersion")),
                "trial body keyId/product/appVersion");
            check(Boolean.TRUE.equals(trial.body().get("virtualMachine")), "trial body virtualMachine");
            check(isClientTime(trial.body().get("clientTime")), "trial body clientTime");
            check(trial.body().get("fingerprint") instanceof Map && trial.body().get("machineName") instanceof String, "trial body fingerprint/machineName");
            check(c.license() != null && c.license().isTrial() && "trial".equals(c.license().kind()), "trial stored as kind trial");
            if (storage.getFileSystem().supportedFileAttributeViews().contains("posix")) // the license file: this user only (26007-312)
                check("rw-------".equals(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(storage.resolve("license.lic"))))
                    && Files.list(storage).noneMatch(f -> f.toString().endsWith(".tmp")), "license.lic is 0600, no temporary file left");
            int before = calls.size();
            LicenseClient refreshing = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .appVersion("1.2.0").keyId("key_1").refreshOnStartup(true).storageDir(storage).fingerprint(() -> DEVICE).build());
            check(refreshing.check().isValid() && calls.size() == before, "trial: check() is valid and never refreshes");
            check(ErrorCodes.BAD_REQUEST.equals(c.borrow(2).errorCode()) && calls.size() == before, "keyless trial: borrow is bad_request, no request");
            check(ErrorCodes.BAD_REQUEST.equals(c.consume().errorCode()) && calls.size() == before, "keyless trial: consume is bad_request, no request");
            check(ErrorCodes.BORROW_NOT_ALLOWED.equals(c.returnBorrow().errorCode()) && calls.size() == before, "keyless trial: returnBorrow, no request");
            reply(403, Map.of("code", "invalid_token", "message", "Not an activation."));
            c.refresh(null);
            check(calls.size() == before && c.license() != null && c.license().isTrial(), "keyless trial: refresh() sends nothing and keeps the trial");
            replies.clear();
            reply(200, Map.of("ok", true));
            check(c.deactivate().success() == true && calls.size() == before && c.license() == null, "keyless trial: deactivate never calls the server");
            replies.clear();
            reply(200, Map.of("token", sign(payload(Map.of("licenseKey", "", "customer", "", "kind", "trial", "trial", true,
                "expiresAt", end.toString(), "refreshAfter", end.toString(), "offlineUntil", end.toString())))));
            check(c.startTrial().success(), "trial again");

            // Trial refused
            reply(403, Map.of("code", "virtual_machine_not_allowed", "message", "No trials on virtual machines."));
            LicenseClient.ActivationResult vm = c.startTrial();
            check(!vm.success() && ErrorCodes.VIRTUAL_MACHINE_NOT_ALLOWED.equals(vm.errorCode()), "trial: virtual_machine_not_allowed surfaced");

            // Activation (floating checkout after the activate refusal)
            reply(400, Map.of("code", "bad_request", "message", "This is a floating license; check it out instead."));
            reply(200, Map.of("token", sign(payload(Map.of("floating", true)))));
            LicenseClient.ActivationResult a = c.activate("LR-TEST");
            check(a.success(), "activate floating succeeds: " + a.message());
            Call act = calls.get(calls.size() - 2), checkout = last();
            check(act.path().equals("/api/client/v2/activate") && checkout.path().equals("/api/client/v2/floating/checkout"), "activate then checkout");
            for (Call k : List.of(act, checkout)) {
                check(Boolean.TRUE.equals(k.body().get("virtualMachine")), k.path() + " virtualMachine");
                check(isClientTime(k.body().get("clientTime")), k.path() + " clientTime");
                check(pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "").equals(k.body().get("publicKey")), k.path() + " publicKey");
                check("LR-TEST".equals(k.body().get("licenseKey")), k.path() + " licenseKey");
            }

            // Heartbeat
            reply(200, Map.of("token", sign(payload(Map.of("floating", true)))));
            c.refresh(null);
            check(last().path().equals("/api/client/v2/floating/heartbeat") && isClientTime(last().body().get("clientTime")), "heartbeat clientTime");
            reply(403, Map.of("code", "clock_offset", "message", "Wrong clock."));
            c.refresh(null);
            check("clock_offset".equals(c.lastErrorCode()) && c.license() != null, "clock_offset keeps the license");

            // Borrow
            String until = Instant.now().plus(Duration.ofHours(8)).toString();
            reply(200, Map.of("token", sign(payload(Map.of("floating", true, "borrowedUntil", until)))));
            LicenseClient.ActivationResult b = c.borrow(8);
            Call borrow = last();
            check(b.success() && borrow.path().equals("/api/client/v2/floating/borrow"), "borrow path");
            check(Long.valueOf(8).equals(borrow.body().get("hours")) && "1.2.0".equals(borrow.body().get("appVersion"))
                && isClientTime(borrow.body().get("clientTime")) && borrow.body().get("token") instanceof String, "borrow body");
            check(Instant.parse(until).equals(c.license().borrowedUntil()), "borrowed token stored");
            reply(400, Map.of("code", "borrow_not_allowed", "message", "Up to 4 hours."));
            check(ErrorCodes.BORROW_NOT_ALLOWED.equals(c.borrow(100).errorCode()) && c.license() != null, "borrow_not_allowed surfaced, license kept");
            int n0 = calls.size();
            check(ErrorCodes.BAD_REQUEST.equals(c.borrow(0).errorCode()) && ErrorCodes.BAD_REQUEST.equals(c.borrow(-3).errorCode())
                && calls.size() == n0, "borrow(hours < 1): bad_request, no request");
            check(ErrorCodes.BAD_REQUEST.equals(c.consume(0).errorCode()) && ErrorCodes.BAD_REQUEST.equals(c.consume(-1).errorCode())
                && calls.size() == n0, "consume(count < 1): bad_request, no request");

            // Use counting
            reply(200, Map.of("uses", 3, "maxUses", 10));
            LicenseClient.UseResult u = c.consume(3);
            check(u.success() && u.uses() == 3 && u.maxUses() == 10, "consume result");
            check(last().path().equals("/api/client/v2/use") && Long.valueOf(3).equals(last().body().get("count"))
                && last().body().get("token") instanceof String && last().body().get("fingerprint") instanceof Map, "use body");
            reply(403, Map.of("code", "use_limit_reached", "message", "All uses of this license are used up."));
            LicenseClient.UseResult full = c.consume();
            check(!full.success() && ErrorCodes.USE_LIMIT_REACHED.equals(full.errorCode()) && Long.valueOf(1).equals(last().body().get("count"))
                && c.license() != null, "use_limit_reached surfaced, license kept");

            // returnBorrow = release of the floating seat
            reply(200, Map.of("ok", true));
            check(c.returnBorrow().success() && last().path().equals("/api/client/v2/floating/release") && c.license() == null,
                "returnBorrow releases the floating seat");
            reply(200, Map.of("token", sign(payload(Map.of("floating", true)))));
            check(c.activate("LR-TEST").success(), "floating again");
            reply(403, Map.of("code", "license_revoked", "message", "Revoked."));
            check(ErrorCodes.LICENSE_REVOKED.equals(c.consume().errorCode()) && c.license() == null, "consume: a revoking code removes the license");
            reply(200, Map.of("token", sign(payload(Map.of("floating", true)))));
            c.activate("LR-TEST");
            reply(403, Map.of("code", "license_suspended", "message", "Suspended."));
            check(ErrorCodes.LICENSE_SUSPENDED.equals(c.borrow(2).errorCode()) && c.license() != null, "borrow: a suspension keeps the license (it is temporary)");

            // Refresh (node-locked) and detection off
            Path storage2 = Files.createTempDirectory("licenserail-rules");
            LicenseClient d = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .detectVirtualMachine(false).storageDir(storage2).fingerprint(() -> DEVICE).build());
            reply(200, Map.of("token", sign(payload(Map.of()))));
            check(d.activate("LR-TEST").success() && !last().body().containsKey("virtualMachine") && d.virtualMachine() == null,
                "detection off: no virtualMachine sent");

            // sendMachineName(false): no host name / model in activate and trial; a machineName set by the app is still sent
            Instant trialEnd = Instant.now().plus(Duration.ofDays(14));
            Map<String, Object> trialToken = Map.of("token", sign(payload(Map.of("licenseKey", "", "customer", "", "kind", "trial", "trial", true,
                "expiresAt", trialEnd.toString(), "refreshAfter", trialEnd.toString(), "offlineUntil", trialEnd.toString()))));
            LicenseClient unnamed = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem).keyId("key_1")
                .sendMachineName(false).virtualMachine(false).storageDir(Files.createTempDirectory("licenserail-rules")).fingerprint(() -> DEVICE).build());
            reply(200, Map.of("token", sign(payload(Map.of()))));
            check(unnamed.activate("LR-TEST").success() && !last().body().containsKey("machineName"), "sendMachineName off: no machineName in activate");
            LicenseClient unnamedTrial = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem).keyId("key_1")
                .sendMachineName(false).virtualMachine(false).storageDir(Files.createTempDirectory("licenserail-rules")).fingerprint(() -> DEVICE).build());
            reply(200, trialToken);
            check(unnamedTrial.startTrial().success() && !last().body().containsKey("machineName"), "sendMachineName off: no machineName in trial");
            LicenseClient named = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem).keyId("key_1")
                .sendMachineName(false).machineName("Front desk").virtualMachine(false).storageDir(Files.createTempDirectory("licenserail-rules"))
                .fingerprint(() -> DEVICE).build());
            reply(200, Map.of("token", sign(payload(Map.of()))));
            check(named.activate("LR-TEST").success() && "Front desk".equals(last().body().get("machineName")), "sendMachineName off: an app-set name is sent");
            reply(200, trialToken);
            check(named.startTrial().success() && "Front desk".equals(last().body().get("machineName")), "sendMachineName off: an app-set name is sent in trial");
            LicenseOptions defaults = LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem).build();
            check(defaults.sendMachineName() && defaults.includeDiskId() && defaults.includeBoardId(), "privacy options default on");

            // The client passes includeDiskId / includeBoardId to fingerprint collection (no custom fingerprint).
            Fingerprints.Sources savedSources = Fingerprints.sources;
            try {
                FakeSources fake = new FakeSources("linux");
                Fingerprints.sources = fake;
                LicenseClient bare = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                    .includeDiskId(false).includeBoardId(false).virtualMachine(false).storageDir(Files.createTempDirectory("licenserail-rules")).build());
                reply(200, Map.of("token", sign(payload(Map.of()))));
                bare.activate("LR-TEST");
                @SuppressWarnings("unchecked") Map<String, Object> sentFp = (Map<String, Object>) last().body().get("fingerprint");
                check(Licensing.UNAVAILABLE.equals(sentFp.get("diskId")) && Licensing.UNAVAILABLE.equals(sentFp.get("boardId"))
                    && !Licensing.UNAVAILABLE.equals(sentFp.get("machineId")), "client: disk/board off reach collection");
                check(fake.diskOrBoardTouched() == null, "client: disk/board off: not read (" + fake.diskOrBoardTouched() + ")");
                FakeSources fakeOn = new FakeSources("linux");
                Fingerprints.sources = fakeOn;
                LicenseClient bareOn = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                    .virtualMachine(false).storageDir(Files.createTempDirectory("licenserail-rules")).build());
                reply(200, Map.of("token", sign(payload(Map.of()))));
                bareOn.activate("LR-TEST");
                @SuppressWarnings("unchecked") Map<String, Object> sentOn = (Map<String, Object>) last().body().get("fingerprint");
                check(!Licensing.UNAVAILABLE.equals(sentOn.get("diskId")) && !Licensing.UNAVAILABLE.equals(sentOn.get("boardId")),
                    "client: defaults collect disk and board");
            } finally {
                Fingerprints.sources = savedSources;
            }
            reply(200, Map.of("token", sign(payload(Map.of()))));
            d.refresh(List.of("clock_rollback"));
            check(last().path().equals("/api/client/v2/refresh") && isClientTime(last().body().get("clientTime")), "refresh clientTime");
            reply(403, Map.of("code", "device_banned", "message", "This device may not use the license."));
            LicenseClient.ActivationResult banned = d.activate("LR-TEST");
            check(!banned.success() && ErrorCodes.DEVICE_BANNED.equals(banned.errorCode()) && d.license() != null, "device_banned surfaced");
            check(ErrorCodes.message("seat_cooling_down") != null && ErrorCodes.message("license_locked") != null, "default messages");
            reply(429, Map.of("code", "rate_limited"), "30");
            LicenseClient.ActivationResult limited = d.activate("LR-TEST");
            check(!limited.success() && "rate_limited".equals(limited.errorCode()) && ErrorCodes.message("rate_limited").equals(limited.message())
                && Integer.valueOf(30).equals(limited.retryAfterSeconds()), "429 without a message: fallback text and Retry-After");
            reply(409, Map.of("code", "license_in_use", "message", "In use on PC-1."));
            LicenseClient.ActivationResult inUse = d.activate("LR-TEST");
            check("In use on PC-1.".equals(inUse.message()) && inUse.retryAfterSeconds() == null, "server message wins, no Retry-After");
            reply(403, Map.of("code", "host_user_limit_exceeded", "message", ""));
            check(ErrorCodes.message("host_user_limit_exceeded").equals(d.activate("LR-TEST").message()), "empty server message: fallback text");
            reply(429, Map.of("code", "rate_limited"), "5");
            LicenseClient.UseResult useLimited = d.consume();
            check("rate_limited".equals(useLimited.errorCode()) && Integer.valueOf(5).equals(useLimited.retryAfterSeconds()), "consume: Retry-After");

            // A keyed license of kind "trial" (no trial flag) is an ordinary license: it refreshes and deactivates on the server.
            Path storage3 = Files.createTempDirectory("licenserail-rules");
            LicenseClient k = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .detectVirtualMachine(false).refreshOnStartup(true).storageDir(storage3).fingerprint(() -> DEVICE).build());
            reply(200, Map.of("token", sign(payload(Map.of("kind", "trial")))));
            check(k.activate("LR-TRIAL").success() && !k.license().isTrial() && "trial".equals(k.license().kind()), "keyed trial: activated, not a keyless trial");
            reply(200, Map.of("token", sign(payload(Map.of("kind", "trial")))));
            int n = calls.size();
            check(k.check().isValid() && calls.size() == n + 1 && last().path().equals("/api/client/v2/refresh"), "keyed trial: check() refreshes");
            reply(403, Map.of("code", "license_suspended", "message", "Suspended."));
            k.refresh(null);
            check(last().path().equals("/api/client/v2/refresh") && k.license() != null, "keyed trial: refresh picks up a suspension and keeps the license");
            reply(200, Map.of("token", sign(payload(Map.of("kind", "trial")))));
            k.activate("LR-TRIAL");
            reply(200, Map.of("ok", true));
            n = calls.size();
            check(k.deactivate().success() && calls.size() == n + 1 && last().path().equals("/api/client/v2/deactivate") && k.license() == null,
                "keyed trial: deactivate frees the seat on the server");
            check(ErrorCodes.NO_LICENSE.equals(k.borrow(2).errorCode()) && ErrorCodes.NO_LICENSE.equals(k.consume().errorCode()) && calls.size() == n + 1,
                "no license: no_license, no request");
            // A keyless trial (trial: true) is removed locally only.
            reply(200, Map.of("token", sign(payload(Map.of("kind", "trial", "trial", true)))));
            k.activate("LR-TRIAL");
            n = calls.size();
            check(k.deactivate().success() && calls.size() == n && k.license() == null, "keyless trial: deactivate is local");
            // A node-locked license: returnBorrow never deactivates it.
            reply(200, Map.of("token", sign(payload(Map.of()))));
            k.activate("LR-TEST");
            n = calls.size();
            check(ErrorCodes.BORROW_NOT_ALLOWED.equals(k.returnBorrow().errorCode()) && calls.size() == n && k.license() != null,
                "returnBorrow on a node-locked license: borrow_not_allowed, no request");

            // The 0.1.3 constructor (10 parameters) still works.
            LicenseOptions old = new LicenseOptions(url, "ten_x", "app", pem, "1.0", storage3, false, Duration.ofSeconds(5), null, () -> DEVICE);
            check(old.keyId() == null && old.virtualMachine() == null && old.detectVirtualMachine(), "LicenseOptions 10-parameter constructor");

            // An app update refused offline (AppVersionNotAllowed, e.g. a maintain license capped at the version it ran): check()
            // refreshes online at once, though the refresh isn't due yet.
            Path storage4 = Files.createTempDirectory("licenserail-rules");
            LicenseClient v12 = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .appVersion("1.2").detectVirtualMachine(false).storageDir(storage4).fingerprint(() -> DEVICE).build());
            reply(200, Map.of("token", sign(payload(Map.of("maxAppVersion", "1.2")))));
            check(v12.activate("LR-TEST").success(), "maintain: activated at 1.2");
            LicenseClient v13 = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .appVersion("1.3").detectVirtualMachine(false).storageDir(storage4).fingerprint(() -> DEVICE).build());
            check(v13.evaluateLocal().status() == Licensing.Status.AppVersionNotAllowed, "maintain: 1.3 refused offline");
            reply(200, Map.of("token", sign(payload(Map.of("maxAppVersion", "1.3")))));
            n = calls.size();
            check(v13.check().isValid() && calls.size() == n + 1 && last().path().equals("/api/client/v2/refresh"),
                "AppVersionNotAllowed: check() refreshes at once and gets the new cap");

            // license_expired keeps the license (the server doesn't deactivate the device): Expired, refreshed again, and a renewal
            // is picked up without the key.
            Path storage5 = Files.createTempDirectory("licenserail-rules");
            LicenseClient e = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .detectVirtualMachine(false).storageDir(storage5).fingerprint(() -> DEVICE).build());
            String past = Instant.now().minus(Duration.ofHours(1)).toString();
            reply(200, Map.of("token", sign(payload(Map.of("expiresAt", past, "refreshAfter", past)))));
            check(e.activate("LR-TEST").success() == false && e.license() != null, "expired token stored (activation result reflects Expired)");
            reply(403, Map.of("code", "license_expired", "message", "The license has expired."));
            n = calls.size();
            LicenseClient.CheckResult ex = e.check();
            check(calls.size() == n + 1 && last().path().equals("/api/client/v2/refresh"), "license_expired: an expired token is still refreshed");
            check(ex.status() == Licensing.Status.Expired && ex.license() != null && e.license() != null
                && "license_expired".equals(e.lastErrorCode()) && "The license has expired.".equals(e.lastServerMessage()), "license_expired: kept, Expired");
            n = calls.size();
            check(e.check().status() == Licensing.Status.Expired && calls.size() == n, "license_expired: a second check() within the hour sends nothing");
            reply(403, Map.of("code", "license_expired", "message", "The license has expired."));
            e.refresh(null);
            check(calls.size() == n + 1 && e.license() != null, "license_expired: an explicit refresh() is never held back");
            e.clock = java.time.Clock.offset(java.time.Clock.systemUTC(), Duration.ofMinutes(61));
            reply(200, Map.of("token", sign(payload(Map.of()))));
            check(e.check().isValid() && calls.size() == n + 2, "license_expired: after the hour check() asks again and picks up the renewal");
            // A token that is still valid locally: the server's license_expired is reported until a fresh token arrives.
            reply(200, Map.of("token", sign(payload(Map.of("refreshAfter", past)))));
            e.refresh(null);
            reply(403, Map.of("code", "license_expired", "message", "The license has expired."));
            check(e.check().status() == Licensing.Status.Expired && e.evaluateLocal().status() == Licensing.Status.Expired && e.license() != null,
                "license_expired on a locally valid token: Expired");
            n = calls.size();
            check(e.check().status() == Licensing.Status.Expired && calls.size() == n, "license_expired: no request within the hour");
            e.clock = java.time.Clock.offset(java.time.Clock.systemUTC(), Duration.ofMinutes(122));
            reply(403, Map.of("code", "license_expired", "message", "The license has expired."));
            check(e.check().status() == Licensing.Status.Expired && calls.size() == n + 1, "license_expired: check() asks again after the hour");
            reply(403, Map.of("code", "license_expired", "message", "The license has expired."));
            check(ErrorCodes.LICENSE_EXPIRED.equals(e.consume().errorCode()) && e.license() != null, "consume: license_expired keeps the license");
            e.clock = java.time.Clock.offset(java.time.Clock.systemUTC(), Duration.ofMinutes(183));
            reply(200, Map.of("token", sign(payload(Map.of()))));
            check(e.check().isValid(), "license_expired: valid again after a renewal");

            // license_expired survives a restart: the refused token is still locally valid, and a new process used to report it
            // Valid again until refreshAfter.
            Path storage6 = Files.createTempDirectory("licenserail-rules");
            LicenseOptions o6 = LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .detectVirtualMachine(false).storageDir(storage6).fingerprint(() -> DEVICE).build();
            LicenseClient first = new LicenseClient(o6);
            reply(200, Map.of("token", sign(payload(Map.of("refreshAfter", past)))));
            first.activate("LR-TEST");
            reply(403, Map.of("code", "license_expired", "message", "The license has expired."));
            check(first.check().status() == Licensing.Status.Expired, "restart: license_expired → Expired");
            LicenseClient restarted = new LicenseClient(o6);
            n = calls.size();
            check(restarted.evaluateLocal().status() == Licensing.Status.Expired, "restart: the new process is Expired offline");
            check(restarted.check().status() == Licensing.Status.Expired && calls.size() == n, "restart: no request within the hour from the new process");
            restarted.clock = java.time.Clock.offset(java.time.Clock.systemUTC(), Duration.ofMinutes(61));
            reply(403, Map.of("code", "license_expired", "message", "The license has expired."));
            check(restarted.check().status() == Licensing.Status.Expired && calls.size() == n + 1, "restart: asked again after the hour");
            restarted.clock = java.time.Clock.offset(java.time.Clock.systemUTC(), Duration.ofMinutes(122));
            reply(200, Map.of("token", sign(payload(Map.of()))));
            check(restarted.check().isValid(), "restart: a renewal token ends it");
            check(new LicenseClient(o6).evaluateLocal().isValid(), "restart: a later process is Valid with the renewed token");

            // lastErrorCode: "network" after a check() whose refresh couldn't reach the server (the result is unchanged), null after
            // a successful refresh.
            Path storage7 = Files.createTempDirectory("licenserail-rules");
            LicenseClient net = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .refreshOnStartup(true).detectVirtualMachine(false).storageDir(storage7).fingerprint(() -> DEVICE).build());
            reply(200, Map.of("token", sign(payload(Map.of()))));
            net.activate("LR-TEST");
            reply(-1, "");
            check(net.check().isValid() && ErrorCodes.NETWORK.equals(net.lastErrorCode()), "check() offline: still valid, lastErrorCode network");
            reply(200, Map.of("token", sign(payload(Map.of()))));
            check(net.check().isValid() && net.lastErrorCode() == null, "a successful refresh clears lastErrorCode");

            // A suspension (a signed token, not an error) is named in lastErrorCode/lastServerMessage; resumed, both are cleared.
            Path storage9 = Files.createTempDirectory("licenserail-rules");
            LicenseClient sus = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .detectVirtualMachine(false).storageDir(storage9).fingerprint(() -> DEVICE).build());
            reply(200, Map.of("token", sign(payload(Map.of()))));
            sus.activate("LR-TEST");
            reply(200, Map.of("token", sign(payload(Map.of("suspended", true)))));
            sus.refresh(null);
            check(sus.evaluateLocal().status() == Licensing.Status.Suspended && ErrorCodes.LICENSE_SUSPENDED.equals(sus.lastErrorCode())
                && ErrorCodes.message(ErrorCodes.LICENSE_SUSPENDED).equals(sus.lastServerMessage()), "suspended: status, code and message");
            reply(200, Map.of("token", sign(payload(Map.of()))));
            sus.refresh(null);
            check(sus.evaluateLocal().isValid() && sus.lastErrorCode() == null && sus.lastServerMessage() == null, "resumed: valid, both cleared");

            // The test-license warning: System.err, once per process, off with suppressTestLicenseWarning.
            Path storage8 = Files.createTempDirectory("licenserail-rules");
            LicenseOptions.Builder tb = LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .detectVirtualMachine(false).storageDir(storage8).fingerprint(() -> DEVICE);
            LicenseClient quiet = new LicenseClient(tb.suppressTestLicenseWarning(true).build());
            LicenseClient loud = new LicenseClient(tb.suppressTestLicenseWarning(false).build());
            reply(200, Map.of("token", sign(payload(Map.of("test", true)))));
            quiet.activate("LR-TEST");
            java.io.PrintStream err = System.err;
            java.io.ByteArrayOutputStream captured = new java.io.ByteArrayOutputStream();
            LicenseClient.TEST_LICENSE_WARNED.set(false);
            System.setErr(new java.io.PrintStream(captured, true, "UTF-8"));
            try {
                quiet.check();
                check(captured.size() == 0, "suppressTestLicenseWarning: no warning");
                loud.check();
                loud.check();
            } finally {
                System.setErr(err);
            }
            String warned = captured.toString("UTF-8");
            check(warned.equals("[licenserail] Test license: not for production use." + System.lineSeparator()), "test license: warned once on stderr");

            // Virtual machine detection never starts in the constructor, nor from the warm-up when detection is off or the answer is set.
            check(!VirtualMachines.started(), "no probe started by constructors or by clients with detection off / a fixed answer");
            d.warmUpVirtualMachineDetection();
            c.warmUpVirtualMachineDetection();
            check(!VirtualMachines.started(), "warm-up: no-op when detection is off or virtualMachine is set");
            LicenseClient w = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .storageDir(storage4).fingerprint(() -> DEVICE).build());
            check(!VirtualMachines.started(), "constructor with detection on: no probe yet");
            long t0 = System.nanoTime();
            w.warmUpVirtualMachineDetection();
            w.warmUpVirtualMachineDetection();
            check(VirtualMachines.started() && System.nanoTime() - t0 < 1_000_000_000L, "warm-up starts the probe in the background and returns at once");
            Boolean[] fromOther = new Boolean[1];
            Thread waiter = new Thread(() -> fromOther[0] = w.virtualMachine());
            waiter.start();
            Thread.sleep(20);
            long t1 = System.nanoTime();
            w.lastErrorCode(); w.license(); // other calls never wait behind the probe
            check(System.nanoTime() - t1 < 1_000_000_000L, "other calls don't wait for the probe");
            waiter.join(7000);
            check(!waiter.isAlive() && Objects.equals(fromOther[0], w.virtualMachine()), "virtualMachine() gets the probe's answer");
            check(VirtualMachines.detect() != null && VirtualMachines.tryDetect().isPresent() == (VirtualMachines.tryDetect().orElse(null) != null),
                "detect() never null; tryDetect() empty when unknown");
        } finally {
            server.stop(0);
        }
    }

    /** Android (simulated by its VM vendor property): storageDir is required, the fingerprint is a stored install id plus the model. */
    private static void android() throws Exception {
        String vendorProp = System.getProperty("java.vm.vendor");
        java.security.KeyPairGenerator gen = java.security.KeyPairGenerator.getInstance("EC");
        gen.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        String pem = "-----BEGIN PUBLIC KEY-----\n" + java.util.Base64.getEncoder().encodeToString(gen.generateKeyPair().getPublic().getEncoded())
            + "\n-----END PUBLIC KEY-----";
        Path store = Files.createTempDirectory("lr-android");
        try {
            System.setProperty("java.vm.vendor", "The Android Project");
            check(Fingerprints.isAndroid(), "android: detected from java.vm.vendor");
            LicenseOptions.Builder b = LicenseOptions.builder().serverUrl("http://127.0.0.1:9").vendor("ten_x").product("app").publicKeyPem(pem);
            boolean refused = false;
            try { new LicenseClient(b.build()); } catch (IllegalArgumentException e) { refused = e.getMessage().contains("storageDir"); }
            check(refused, "android: a client without storageDir is refused with a clear message");

            Licensing.Fingerprint first = Fingerprints.android("ten_x", "app", store);
            Licensing.Fingerprint again = Fingerprints.android("ten_x", "app", store);
            check("android".equals(first.os) && Files.exists(store.resolve("install.id")), "android: os and a stored install id");
            check(first.machineId.equals(again.machineId) && !Licensing.UNAVAILABLE.equals(first.machineId), "android: the install id is stable");
            check(Licensing.UNAVAILABLE.equals(first.diskId) && Licensing.UNAVAILABLE.equals(first.boardId), "android: no hardware ids");
            Licensing.Fingerprint other = Fingerprints.android("ten_x", "app", Files.createTempDirectory("lr-android2"));
            check(!first.machineId.equals(other.machineId), "android: another install has another id");

            LicenseClient c = new LicenseClient(b.storageDir(store).detectVirtualMachine(false).build());
            check(c.activate("LR-TEST").errorCode().equals("network"), "android: activation reaches the network step (device identified)");
        } finally {
            if (vendorProp == null) System.clearProperty("java.vm.vendor"); else System.setProperty("java.vm.vendor", vendorProp);
        }
        check(!Fingerprints.isAndroid(), "android: not detected on the desktop JVM");
    }

    /** Canned command output and files for one OS; records every command run and file read. */
    private static final class FakeSources implements Fingerprints.Sources {
        private static final List<String> DISK_OR_BOARD = List.of("cmd", "diskutil", "blkid", "powershell", "/proc/self/mountinfo",
            "/sys/class/dmi/id/product_uuid");
        private final String os;
        final List<String> touched = new ArrayList<>();

        FakeSources(String os) { this.os = os; }

        /** The first command or file only the disk or board identifier needs; null when none was touched. */
        String diskOrBoardTouched() { return touched.stream().filter(DISK_OR_BOARD::contains).findFirst().orElse(null); }

        @Override public String run(String... cmd) {
            touched.add(cmd[0]);
            switch (cmd[0]) {
                case "reg": return "    MachineGuid    REG_SZ    abc-123";
                case "cmd": return " Volume Serial Number is ABCD-1234";
                case "powershell": return "4C4C4544-0031-3510-8052-B4C04F333232";
                case "ioreg": return "\"IOPlatformSerialNumber\" = \"C02X\"\n\"IOPlatformUUID\" = \"4C4C4544-0031-3510-8052-B4C04F333232\"";
                case "diskutil": return "Volume UUID: 1234ABCD-0000-1111-2222-333344445555";
                case "blkid": return "1234abcd-0000";
                default: return null;
            }
        }
        @Override public String runChecked(String... cmd) { return run(cmd); }
        @Override public String file(String path) {
            touched.add(path);
            switch (path) {
                case "/etc/machine-id": return "mid";
                case "/proc/self/mountinfo": return "36 35 98:0 / / rw - ext4 /dev/sda1 rw";
                case "/sys/class/dmi/id/product_uuid": return "4C4C4544-0031-3510-8052-B4C04F333232";
                default: return null;
            }
        }
        @Override public String hostName() { return "host-1"; }
        @Override public String osName() { return os; }
    }

    private static void check(boolean ok, String what) {
        checks++;
        if (!ok) { failures++; System.out.println("FAIL: " + what); }
    }
}
