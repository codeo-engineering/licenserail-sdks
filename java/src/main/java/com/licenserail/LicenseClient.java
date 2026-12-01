package com.licenserail;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Licensing for a vendor's app (desktop Java, Kotlin, Android): offline verification on every start, online refresh when due,
 * activation, deactivation and floating leases. Needs only the public key; never ship an API key.
 */
public final class LicenseClient {
    public record ActivationResult(boolean success, String errorCode, String message) {}

    public record CheckResult(Licensing.Status status, License license) {
        public boolean isValid() { return status == Licensing.Status.Valid; }
    }

    /** Result of {@link #consume(int)}: the license's counter after the use (null when the server wasn't reached or refused). */
    public record UseResult(boolean success, Integer uses, Integer maxUses, String errorCode, String message) {}

    /** Read-only view of the current license. */
    public record License(Map<String, Object> payload) {
        public String key() { return (String) payload.get("licenseKey"); }
        public String customer() { return (String) payload.get("customer"); }
        /** When the offline check stops accepting the token: the end of grace with grace days; null when it keeps working (or perpetual). */
        public Instant expiresAt() { return Licensing.time(payload.get("expiresAt")); }
        /** The license's own expiry, for showing to the user (null = perpetual or not sent). Never enforced: use {@link #expiresAt()}. */
        public Instant licenseExpiresAt() { return Licensing.time(payload.get("licenseExpiresAt")); }
        public boolean isTest() { return Boolean.TRUE.equals(payload.get("test")); }
        public boolean isFloating() { return Boolean.TRUE.equals(payload.get("floating")); }
        @SuppressWarnings("unchecked")
        public List<String> features() { Object f = payload.get("entitlements"); return f == null ? List.of() : (List<String>) f; }
        @SuppressWarnings("unchecked")
        public Map<String, Object> metadata() { Object m = payload.get("metadata"); return m == null ? Map.of() : (Map<String, Object>) m; }
        public boolean hasFeature(String code) { return features().contains(code); }
        /** "full" or "trial". */
        public String kind() { return (String) payload.get("kind"); }
        /**
         * A keyless trial (startTrial; the token's {@code trial: true}): valid until expiresAt, never refreshed. A keyed license of
         * kind "trial" is not one: it refreshes and deactivates on the server like any license.
         */
        public boolean isTrial() { return Boolean.TRUE.equals(payload.get("trial")); }
        /** Device matching applied offline: "strict", "loose" or null (default). */
        public String matching() { return (String) payload.get("matching"); }
        /** The newest app version this license may run (null = any). */
        public String maxAppVersion() { return (String) payload.get("maxAppVersion"); }
        /** The license has expired but keeps working (expiration strategy maintain or allow); expiresAt is then null. */
        public boolean isExpired() { return Boolean.TRUE.equals(payload.get("expired")); }
        /** The license expired and works until this time (grace period); null when not in grace. */
        public Instant graceUntil() { return Licensing.time(payload.get("graceUntil")); }
        public boolean isInGrace() { return graceUntil() != null; }
        /** Floating: the seat is borrowed for offline use until this time (null = not borrowed). */
        public Instant borrowedUntil() { return Licensing.time(payload.get("borrowedUntil")); }
        /** Use counting: the license's limit and the uses so far when the token was issued (null = not counted). */
        public Integer maxUses() { return payload.get("maxUses") instanceof Number n ? n.intValue() : null; }
        public Integer uses() { return payload.get("uses") instanceof Number n ? n.intValue() : null; }
        /** More devices are active than the license's seats (overdraft). */
        public boolean isOverage() { return Boolean.TRUE.equals(payload.get("overage")); }
    }

    private final LicenseOptions options;
    private final PublicKey key;
    private final HttpClient http;
    private final Path dir;
    private final Supplier<Licensing.Fingerprint> fingerprintSupplier;
    private Licensing.Fingerprint fp;
    private String lastServerMessage, lastErrorCode;
    // Written once (after the probe), read without a lock: waiting for the probe never blocks another call.
    private volatile Boolean virtualMachine;
    private volatile boolean virtualMachineChecked;

    public LicenseClient(LicenseOptions options) {
        this.options = options;
        this.key = Licensing.importPublicKey(options.publicKeyPem());
        this.http = HttpClient.newBuilder().connectTimeout(options.timeout()).build();
        this.dir = options.storageDir() != null ? options.storageDir()
            : Path.of(System.getProperty("user.home"), ".licenserail", options.product());
        this.fingerprintSupplier = options.fingerprint() != null ? options.fingerprint() : () -> Fingerprints.collect(options.vendor(), options.product());
        // Never probes here (docs/saas/license-rules.md, "When"): the virtual machine probe starts the first time virtualMachine() is
        // needed (activate, checkout, trial) or at warmUpVirtualMachineDetection(), once per process.
    }

    private Licensing.Fingerprint fingerprint() { if (fp == null) fp = fingerprintSupplier.get(); return fp; }
    public String lastServerMessage() { return lastServerMessage; }
    /** The error code of the last refused refresh or heartbeat (e.g. clock_offset, app_version_not_allowed); null after a success. */
    public String lastErrorCode() { return lastErrorCode; }

    /**
     * Whether the app runs on a virtual machine or in a container (detected once, best effort), as sent with activations, floating
     * checkouts and trials. The options' virtualMachine wins; null when detection is turned off or can't tell (then nothing is sent).
     * The first call may wait up to about 5 seconds for the probe (once per process); it holds no lock while it waits.
     */
    public Boolean virtualMachine() {
        if (virtualMachineChecked) return virtualMachine;
        Boolean v = options.virtualMachine() != null ? options.virtualMachine()
            : options.detectVirtualMachine() ? VirtualMachines.tryDetect().orElse(null) : null;
        virtualMachine = v; // concurrent first calls all wait for the same probe and store the same answer
        virtualMachineChecked = true;
        return v;
    }

    /**
     * Starts virtual machine detection in the background now (e.g. when the license screen opens), so the first activation, checkout
     * or trial doesn't wait for it. Returns at once; does nothing when detection is off or the options set the answer, or when the
     * probe already ran or is running (once per process).
     */
    public void warmUpVirtualMachineDetection() {
        if (options.virtualMachine() == null && options.detectVirtualMachine()) VirtualMachines.start();
    }

    /** The device clock as the server checks it: UTC, ISO 8601, whole seconds. */
    static String clientTime() { return Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString(); }

    public License license() {
        Map<String, Object> p = Licensing.verifyToken(read("license.lic"), key);
        return p == null ? null : new License(p);
    }

    public CheckResult evaluateLocal() {
        String token = read("license.lic");
        if (token == null) return new CheckResult(Licensing.Status.Missing, null);
        Map<String, Object> payload = Licensing.verifyToken(token, key);
        Instant lastSeen = decodeHistory(read("license.seen"));
        Instant now = Instant.now();
        Licensing.Status status = Licensing.evaluate(payload, options.product(), fingerprint(), now, lastSeen, options.appVersion());
        if ((status == Licensing.Status.Valid || status == Licensing.Status.Expired || status == Licensing.Status.OfflineTooLong)
            && (lastSeen == null || now.isAfter(lastSeen))) write("license.seen", encodeHistory(now));
        return new CheckResult(status, payload == null ? null : new License(payload));
    }

    /** Call on startup: evaluates offline, refreshes online when due or when only the server can clear the state. */
    public CheckResult check() {
        CheckResult r = evaluateLocal();
        boolean trial = r.license() != null && r.license().isTrial();
        boolean due = r.isValid() && (options.refreshOnStartup() || !Instant.now().isBefore(Licensing.time(r.license().payload().get("refreshAfter"))));
        if (trial) {
            // A trial is never refreshed: its token is valid until it ends. Only the run history needs the server: ask for the trial again.
            if (r.status() == Licensing.Status.Unverified || r.status() == Licensing.Status.ClockTampered) {
                startTrial();
                r = evaluateLocal();
            }
        } else if (due || List.of(Licensing.Status.Expired, Licensing.Status.Suspended, Licensing.Status.OfflineTooLong, Licensing.Status.ClockTampered,
            Licensing.Status.Unverified, Licensing.Status.AppVersionNotAllowed).contains(r.status())) {
            List<String> anomalies = r.status() == Licensing.Status.ClockTampered ? List.of("clock_rollback")
                : r.status() == Licensing.Status.Unverified ? List.of("history_missing") : null;
            try { refresh(anomalies); } catch (IOException | InterruptedException e) { /* offline: the local result stands */ }
            r = evaluateLocal();
        }
        if (r.license() != null && r.license().isTest()) System.err.println("[licenserail] Test license: not for production use.");
        return r;
    }

    public ActivationResult activate(String licenseKey) {
        if (licenseKey == null || licenseKey.isBlank()) return new ActivationResult(false, "bad_request", "Enter the license key.");
        if (!Licensing.matches(fingerprint(), fingerprint())) // would only use up a seat
            return new ActivationResult(false, "device_not_identified", "This device can't be identified, so a license can't be activated on it.");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("licenseKey", licenseKey.trim());
        body.put("product", options.product());
        body.put("fingerprint", fingerprint().toMap());
        body.put("machineName", machineName());
        body.put("appVersion", options.appVersion());
        if (virtualMachine() != null) body.put("virtualMachine", virtualMachine());
        body.put("clientTime", clientTime());
        try {
            Map<String, Object> r = post("/api/client/v2/activate", body);
            if (r.get("error") != null && String.valueOf(r.get("message")).toLowerCase().contains("floating"))
                r = post("/api/client/v2/floating/checkout", body);
            if (r.get("error") != null) return new ActivationResult(false, (String) r.get("code"), String.valueOf(r.get("message")));
            if (!saveIfValid(r.get("token"))) return new ActivationResult(false, "invalid_token", "The server returned an invalid license.");
        } catch (IOException | InterruptedException e) {
            return new ActivationResult(false, "network", "Could not connect to the license server.");
        }
        CheckResult c = evaluateLocal();
        return c.isValid() ? new ActivationResult(true, null, "The license has been activated.") : new ActivationResult(false, c.status().name(), c.status().name());
    }

    public ActivationResult deactivate() {
        String token = read("license.lic");
        if (token == null) return new ActivationResult(true, null, "There is no license on this device.");
        Map<String, Object> p = Licensing.verifyToken(token, key);
        boolean floating = p != null && Boolean.TRUE.equals(p.get("floating"));
        if (p != null && new License(p).isTrial()) { // a trial has no seat to free
            delete("license.lic");
            return new ActivationResult(true, null, "The license has been removed from this device.");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        body.put("fingerprint", fingerprint().toMap());
        try {
            Map<String, Object> r = post(floating ? "/api/client/v2/floating/release" : "/api/client/v2/deactivate", body);
            String code = (String) r.get("code");
            if (r.get("error") != null && !Licensing.REVOKING_CODES.contains(code)) return new ActivationResult(false, code, String.valueOf(r.get("message")));
            delete("license.lic");
            return "wrong_machine".equals(code) ? new ActivationResult(false, code, String.valueOf(r.get("message")))
                : new ActivationResult(true, null, "The license has been removed from this device.");
        } catch (IOException | InterruptedException e) {
            return new ActivationResult(false, "network", "Removing the license needs an internet connection.");
        }
    }

    /** Fresh token now (floating licenses: a heartbeat; call it every lease/2 while running). */
    public void refresh(List<String> anomalies) throws IOException, InterruptedException {
        String token = read("license.lic");
        if (token == null) return;
        Map<String, Object> p = Licensing.verifyToken(token, key);
        // A keyless trial is never refreshed: it isn't an activation, so the server would refuse its token with invalid_token (a
        // revoking code) and the trial would be deleted. It stays as it is.
        if (p != null && new License(p).isTrial()) return;
        boolean floating = p != null && Boolean.TRUE.equals(p.get("floating"));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        body.put("fingerprint", fingerprint().toMap());
        body.put("appVersion", options.appVersion());
        body.put("anomalies", anomalies);
        body.put("clientTime", clientTime());
        Map<String, Object> r = post(floating ? "/api/client/v2/floating/heartbeat" : "/api/client/v2/refresh", body);
        lastErrorCode = r.get("error") == null ? null : (String) r.get("code");
        if (r.get("error") == null) saveIfValid(r.get("token"));
        else forgetIfRevoked(r);
    }

    /** Refresh, borrow and consume: the local license is removed only on a revoking code (or an expired floating lease). */
    private void forgetIfRevoked(Map<String, Object> r) {
        if (Licensing.REVOKING_CODES.contains(r.get("code")) || ErrorCodes.LEASE_EXPIRED.equals(r.get("code"))) {
            delete("license.lic");
            lastServerMessage = String.valueOf(r.get("message"));
        }
    }

    /**
     * Starts this device's keyless trial, or gets it back if it already has one (needs keyId in the options). The trial token is
     * stored and checked like a license (kind "trial"); it ends at expiresAt.
     */
    public ActivationResult startTrial() {
        if (options.keyId() == null || options.keyId().isBlank())
            return new ActivationResult(false, ErrorCodes.BAD_REQUEST, "Set keyId in the options to start a trial.");
        if (!Licensing.matches(fingerprint(), fingerprint()))
            return new ActivationResult(false, ErrorCodes.DEVICE_NOT_IDENTIFIED, "This device can't be identified, so a trial can't start on it.");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keyId", options.keyId());
        body.put("product", options.product());
        body.put("fingerprint", fingerprint().toMap());
        body.put("machineName", machineName());
        body.put("appVersion", options.appVersion());
        if (virtualMachine() != null) body.put("virtualMachine", virtualMachine());
        body.put("clientTime", clientTime());
        try {
            Map<String, Object> r = post("/api/client/v2/trial", body);
            if (r.get("error") != null) return new ActivationResult(false, (String) r.get("code"), String.valueOf(r.get("message")));
            if (!saveIfValid(r.get("token"))) return new ActivationResult(false, ErrorCodes.INVALID_TOKEN, "The server returned an invalid license.");
        } catch (IOException | InterruptedException e) {
            return new ActivationResult(false, ErrorCodes.NETWORK, "Could not connect to the license server.");
        }
        CheckResult c = evaluateLocal();
        return c.isValid() ? new ActivationResult(true, null, "The trial has started.") : new ActivationResult(false, c.status().name(), c.status().name());
    }

    /**
     * Floating licenses: keeps this device's seat for offline use for {@code hours} (up to the license's maxBorrowHours). The new
     * token is stored; {@link License#borrowedUntil()} says until when. {@link #returnBorrow()} returns the seat early. bad_request
     * (no request) for hours below 1 and for a keyless trial.
     */
    public ActivationResult borrow(int hours) {
        String token = read("license.lic");
        if (token == null) return new ActivationResult(false, ErrorCodes.NO_LICENSE, "There is no license on this device.");
        Map<String, Object> p = Licensing.verifyToken(token, key);
        if (p != null && new License(p).isTrial())
            return new ActivationResult(false, ErrorCodes.BAD_REQUEST, "A trial can't be borrowed.");
        if (p == null || !Boolean.TRUE.equals(p.get("floating")))
            return new ActivationResult(false, ErrorCodes.BORROW_NOT_ALLOWED, "Only a floating license can be borrowed.");
        if (hours < 1) return new ActivationResult(false, ErrorCodes.BAD_REQUEST, "Borrow for at least one hour.");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        body.put("fingerprint", fingerprint().toMap());
        body.put("hours", hours);
        body.put("appVersion", options.appVersion());
        body.put("clientTime", clientTime());
        try {
            Map<String, Object> r = post("/api/client/v2/floating/borrow", body);
            if (r.get("error") != null) {
                forgetIfRevoked(r);
                return new ActivationResult(false, (String) r.get("code"), String.valueOf(r.get("message")));
            }
            if (!saveIfValid(r.get("token"))) return new ActivationResult(false, ErrorCodes.INVALID_TOKEN, "The server returned an invalid license.");
        } catch (IOException | InterruptedException e) {
            return new ActivationResult(false, ErrorCodes.NETWORK, "Borrowing the license needs an internet connection.");
        }
        return new ActivationResult(true, null, "The license is borrowed for offline use.");
    }

    /**
     * Floating licenses: returns the (borrowed) seat early, the same as releasing it with {@link #deactivate()}; the local license is
     * removed. borrow_not_allowed (no request) when the license isn't floating, so a node-locked device is never deactivated by it.
     */
    public ActivationResult returnBorrow() {
        String token = read("license.lic");
        if (token == null) return new ActivationResult(true, null, "There is no license on this device.");
        Map<String, Object> p = Licensing.verifyToken(token, key);
        if (p == null || !Boolean.TRUE.equals(p.get("floating")) || new License(p).isTrial())
            return new ActivationResult(false, ErrorCodes.BORROW_NOT_ALLOWED, "Only a floating license can be borrowed and returned.");
        return deactivate();
    }

    /**
     * Licenses with a use limit: counts {@code count} uses on the server; use_limit_reached once they're used up. bad_request (no
     * request) for a count below 1 and for a keyless trial.
     */
    public UseResult consume(int count) {
        String token = read("license.lic");
        if (token == null) return new UseResult(false, null, null, ErrorCodes.NO_LICENSE, "There is no license on this device.");
        if (count < 1) return new UseResult(false, null, null, ErrorCodes.BAD_REQUEST, "count must be at least 1.");
        Map<String, Object> p = Licensing.verifyToken(token, key);
        if (p != null && new License(p).isTrial())
            return new UseResult(false, null, null, ErrorCodes.BAD_REQUEST, "Uses can't be counted during a trial.");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        body.put("fingerprint", fingerprint().toMap());
        body.put("count", count);
        try {
            Map<String, Object> r = post("/api/client/v2/use", body);
            if (r.get("error") != null) {
                forgetIfRevoked(r);
                return new UseResult(false, null, null, (String) r.get("code"), String.valueOf(r.get("message")));
            }
            Integer uses = r.get("uses") instanceof Number n ? n.intValue() : null;
            Integer max = r.get("maxUses") instanceof Number m ? m.intValue() : null;
            return new UseResult(true, uses, max, null, uses + " of " + max + " uses.");
        } catch (IOException | InterruptedException e) {
            return new UseResult(false, null, null, ErrorCodes.NETWORK, "Could not connect to the license server.");
        }
    }

    public UseResult consume() { return consume(1); }

    private String machineName() {
        try { return options.machineName() != null ? options.machineName() : InetAddress.getLocalHost().getHostName(); }
        catch (IOException e) { return "Unknown"; }
    }

    /** POSTs JSON; on an HTTP error the map carries "error": true plus the server's code/message. */
    private Map<String, Object> post(String path, Map<String, Object> body) throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder(URI.create(options.serverUrl().replaceAll("/+$", "") + path))
            .timeout(options.timeout()).header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(Json.write(body))).build();
        HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        boolean ok = res.statusCode() >= 200 && res.statusCode() < 300;
        Map<String, Object> map = new LinkedHashMap<>();
        try {
            if (res.body() != null && !res.body().isBlank()) map.putAll(Json.object(res.body()));
        } catch (RuntimeException e) {
            // Not our server (a captive portal, a proxy): the same as being offline.
            if (ok) throw new IOException("Unexpected response from the license server.", e);
        }
        if (!ok) {
            map.put("error", true);
            if (!(map.get("code") instanceof String)) map.put("code", "error");
            if (!(map.get("message") instanceof String)) map.put("message", "Server error (" + res.statusCode() + ").");
        }
        return map;
    }

    private boolean saveIfValid(Object value) {
        if (!(value instanceof String)) return false;
        String token = (String) value;
        Map<String, Object> p = Licensing.verifyToken(token, key);
        if (p == null || !String.valueOf(p.get("product")).equalsIgnoreCase(options.product())) return false;
        write("license.lic", token);
        write("license.seen", encodeHistory(Instant.now()));
        return true;
    }

    private String mac(String ms) {
        try {
            byte[] k = MessageDigest.getInstance("SHA-256").digest(
                (options.vendor() + ":run-history:" + options.product() + ":" + fingerprint().machineId + ":" + fingerprint().boardId).getBytes(StandardCharsets.UTF_8));
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(k, "HmacSHA256"));
            return HexFormat.of().withUpperCase().formatHex(m.doFinal(ms.getBytes(StandardCharsets.US_ASCII))).substring(0, 32);
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    private String encodeHistory(Instant at) { String ms = Long.toString(at.toEpochMilli()); return ms + "." + mac(ms); }

    private Instant decodeHistory(String v) {
        if (v == null) return null;
        String[] p = v.trim().split("\\.");
        if (p.length != 2 || !p[0].matches("\\d{1,15}") || !MessageDigest.isEqual(p[1].getBytes(), mac(p[0]).getBytes())) return null;
        return Instant.ofEpochMilli(Long.parseLong(p[0]));
    }

    private String read(String name) {
        try { Path f = dir.resolve(name); return Files.exists(f) ? Files.readString(f).trim() : null; } catch (IOException e) { return null; }
    }

    private void write(String name, String value) {
        try { Files.createDirectories(dir); Files.writeString(dir.resolve(name), value); } catch (IOException e) { throw new IllegalStateException(e); }
    }

    private void delete(String name) { try { Files.deleteIfExists(dir.resolve(name)); } catch (IOException ignored) { } }

    static Duration defaultTimeout() { return Duration.ofSeconds(10); }
}
