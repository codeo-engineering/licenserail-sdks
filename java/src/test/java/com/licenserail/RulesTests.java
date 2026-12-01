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
        tokens();
        client();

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
        check(VirtualMachines.isVirtualHardware("Amazon EC2", "m5.large"), "amazon");
        check(VirtualMachines.isVirtualHardware("Google", "Google Compute Engine"), "google");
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
    }

    // ------------------------------------------------------------------ client against a local server

    private record Call(String path, Map<String, Object> body) {}

    private static final List<Call> calls = new ArrayList<>();
    private static final Deque<Object[]> replies = new ArrayDeque<>();

    private static void reply(int status, Object body) { replies.add(new Object[] { status, body instanceof String ? body : Json.write(body) }); }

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
            byte[] out = ((String) r[1]).getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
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
            int before = calls.size();
            LicenseClient refreshing = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .appVersion("1.2.0").keyId("key_1").refreshOnStartup(true).storageDir(storage).fingerprint(() -> DEVICE).build());
            check(refreshing.check().isValid() && calls.size() == before, "trial: check() is valid and never refreshes");
            check(c.borrow(2).errorCode().equals(ErrorCodes.BORROW_NOT_ALLOWED) && calls.size() == before, "borrow needs a floating license");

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

            // Use counting
            reply(200, Map.of("uses", 3, "maxUses", 10));
            LicenseClient.UseResult u = c.consume(3);
            check(u.success() && u.uses() == 3 && u.maxUses() == 10, "consume result");
            check(last().path().equals("/api/client/v2/use") && Long.valueOf(3).equals(last().body().get("count"))
                && last().body().get("token") instanceof String && last().body().get("fingerprint") instanceof Map, "use body");
            reply(403, Map.of("code", "use_limit_reached", "message", "All uses of this license are used up."));
            LicenseClient.UseResult full = c.consume();
            check(!full.success() && ErrorCodes.USE_LIMIT_REACHED.equals(full.errorCode()) && Long.valueOf(1).equals(last().body().get("count")),
                "use_limit_reached surfaced");

            // Refresh (node-locked) and detection off
            Path storage2 = Files.createTempDirectory("licenserail-rules");
            LicenseClient d = new LicenseClient(LicenseOptions.builder().serverUrl(url).vendor("ten_x").product("app").publicKeyPem(pem)
                .detectVirtualMachine(false).storageDir(storage2).fingerprint(() -> DEVICE).build());
            reply(200, Map.of("token", sign(payload(Map.of()))));
            check(d.activate("LR-TEST").success() && !last().body().containsKey("virtualMachine") && d.virtualMachine() == null,
                "detection off: no virtualMachine sent");
            reply(200, Map.of("token", sign(payload(Map.of()))));
            d.refresh(List.of("clock_rollback"));
            check(last().path().equals("/api/client/v2/refresh") && isClientTime(last().body().get("clientTime")), "refresh clientTime");
            reply(403, Map.of("code", "device_banned", "message", "This device may not use the license."));
            LicenseClient.ActivationResult banned = d.activate("LR-TEST");
            check(!banned.success() && ErrorCodes.DEVICE_BANNED.equals(banned.errorCode()) && d.license() != null, "device_banned surfaced");
            check(ErrorCodes.message("seat_cooling_down") != null && ErrorCodes.message("license_locked") != null, "default messages");
        } finally {
            server.stop(0);
        }
    }

    private static void check(boolean ok, String what) {
        checks++;
        if (!ok) { failures++; System.out.println("FAIL: " + what); }
    }
}
