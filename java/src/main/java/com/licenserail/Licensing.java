package com.licenserail;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Offline license logic shared by every LicenseRail SDK (see the test vectors). */
public final class Licensing {
    private Licensing() {}

    public static final String UNAVAILABLE = "none";
    public static final Duration CLOCK_TOLERANCE = Duration.ofMinutes(10);
    public static final Duration ISSUED_AT_TOLERANCE = Duration.ofDays(1);
    /**
     * Error codes on which the local license is deleted; others (network, 402...) keep it. license_expired isn't one: the server keeps
     * the device activated, so the license stays, is reported Expired and is refreshed again; a renewal makes it valid without the key.
     */
    public static final Set<String> REVOKING_CODES = setOf("license_not_found", "activation_revoked",
        "wrong_machine", "invalid_token", "license_revoked");

    /** AppVersionNotAllowed: this app version is newer than the license's maxAppVersion. */
    public enum Status { Valid, Missing, InvalidSignature, WrongProduct, WrongMachine, Expired, OfflineTooLong, ClockTampered, Unverified, Suspended,
        AppVersionNotAllowed }

    /** Platforms whose apps run inside a host (an installation, not a computer); they always match exactly. */
    public static final Set<String> HOST_PLATFORMS = setOf("youtrack");

    // Android compatibility (API 26, see README): no Set.of/List.of (API 30), String.strip (API 33), HexFormat (API 34), Path.of or
    // Files.readString (API 34), java.net.http (absent), and no "SHA256withECDSAinP1363Format" (a JDK-only algorithm name).
    static Set<String> setOf(String... values) {
        return java.util.Collections.unmodifiableSet(new java.util.LinkedHashSet<>(java.util.Arrays.asList(values)));
    }

    /** String.strip(): removes leading and trailing Character.isWhitespace characters. */
    static String strip(String s) {
        int start = 0, end = s.length();
        while (start < end && Character.isWhitespace(s.charAt(start))) start++;
        while (end > start && Character.isWhitespace(s.charAt(end - 1))) end--;
        return s.substring(start, end);
    }

    static boolean isBlank(String s) { return s == null || strip(s).isEmpty(); }

    static String hex(byte[] bytes, boolean upper) {
        char[] digits = (upper ? "0123456789ABCDEF" : "0123456789abcdef").toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) { out[i * 2] = digits[(bytes[i] >> 4) & 0xF]; out[i * 2 + 1] = digits[bytes[i] & 0xF]; }
        return new String(out);
    }

    /** IEEE P1363 r||s (64 bytes) to the DER SEQUENCE of two INTEGERs that "SHA256withECDSA" verifies on every Java platform. */
    static byte[] p1363ToDer(byte[] sig) {
        byte[] r = derInteger(sig, 0), s = derInteger(sig, 32);
        byte[] der = new byte[2 + r.length + s.length];
        der[0] = 0x30; der[1] = (byte) (r.length + s.length); // at most 2 * 35 bytes: short form length
        System.arraycopy(r, 0, der, 2, r.length);
        System.arraycopy(s, 0, der, 2 + r.length, s.length);
        return der;
    }

    private static byte[] derInteger(byte[] sig, int offset) {
        int start = offset, end = offset + 32;
        while (start < end - 1 && sig[start] == 0) start++; // minimal encoding: no leading zero bytes
        boolean pad = (sig[start] & 0x80) != 0;             // a set high bit would read as negative
        int len = end - start + (pad ? 1 : 0);
        byte[] out = new byte[2 + len];
        out[0] = 0x02; out[1] = (byte) len;
        System.arraycopy(sig, start, out, 2 + (pad ? 1 : 0), end - start);
        return out;
    }

    /** Hashed device components. */
    public static final class Fingerprint {
        public final String machineId, diskId, hostName, boardId, os;

        public Fingerprint(String machineId, String diskId, String hostName, String boardId, String os) {
            this.machineId = machineId; this.diskId = diskId; this.hostName = hostName; this.boardId = boardId; this.os = os;
        }

        public static Fingerprint fromMap(Map<?, ?> m) {
            return new Fingerprint((String) m.get("machineId"), (String) m.get("diskId"), (String) m.get("hostName"), (String) m.get("boardId"),
                (String) m.get("os"));
        }

        public Map<String, Object> toMap() {
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("machineId", machineId); m.put("diskId", diskId); m.put("hostName", hostName); m.put("boardId", boardId);
            if (os != null) m.put("os", os);
            return m;
        }
    }

    public static PublicKey importPublicKey(String pem) {
        try {
            String b64 = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
            return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid public key PEM", e);
        }
    }

    /** Verifies ECDSA P-256 / SHA-256 (IEEE P1363 r||s) over the ASCII encoded body; returns the payload or null. */
    public static Map<String, Object> verifyToken(String token, PublicKey key) {
        if (token == null) return null;
        String[] parts = token.trim().split("\\.", -1);
        if (parts.length != 2 || !parts[0].matches("[A-Za-z0-9_-]*") || !parts[1].matches("[A-Za-z0-9_-]*")) return null;
        try {
            byte[] sig = Base64.getUrlDecoder().decode(parts[1]);
            if (sig.length != 64) return null;
            Signature v = Signature.getInstance("SHA256withECDSA");
            v.initVerify(key);
            v.update(parts[0].getBytes(StandardCharsets.US_ASCII));
            if (!v.verify(p1363ToDer(sig))) return null;
            Map<String, Object> payload = Json.object(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8));
            return payload.get("fingerprint") instanceof Map ? payload : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** hex(SHA256(vendor + ":" + product + ":" + part + ":" + upper(trim(raw)))); vendor = the organization ID (ten_..., never changes). */
    public static String hashComponent(String vendor, String product, String part, String raw) {
        if (raw == null || strip(raw).isEmpty()) return UNAVAILABLE;
        try {
            byte[] h = MessageDigest.getInstance("SHA-256")
                .digest((vendor + ":" + product + ":" + part + ":" + strip(raw).toUpperCase(Locale.ROOT)).getBytes(StandardCharsets.UTF_8));
            return hex(h, false);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static boolean available(String v) { return v != null && !v.isEmpty() && !UNAVAILABLE.equals(v); }
    private static boolean same(String a, String b) { return available(a) && a.equals(b); }

    private static boolean hasOs(String os) { return os != null && !os.isEmpty(); }
    private static boolean isHost(Fingerprint f) { return hasOs(f.os) && HOST_PLATFORMS.contains(f.os.toLowerCase(Locale.ROOT)); }

    /** Default matching: board id + one other, or 2 of 3 without a board id (see match.json). */
    public static boolean matches(Fingerprint registered, Fingerprint presented) { return matches(registered, presented, null); }

    /**
     * Whether {@code presented} is the device {@code registered} was issued for, with the token's {@code matching} strategy:
     * null/"default" as above, "strict" every registered part must be equal, "loose" any one part (see match-strategies.json).
     */
    public static boolean matches(Fingerprint registered, Fingerprint presented, String strategy) {
        if (isHost(registered) || isHost(presented))
            return registered.os != null && registered.os.equalsIgnoreCase(presented.os) && same(registered.machineId, presented.machineId);
        if (hasOs(registered.os) && hasOs(presented.os) && !registered.os.equalsIgnoreCase(presented.os)) return false;
        if ("strict".equals(strategy) || "loose".equals(strategy)) {
            String[][] parts = { { registered.machineId, presented.machineId }, { registered.diskId, presented.diskId },
                { registered.hostName, presented.hostName }, { registered.boardId, presented.boardId } };
            int have = 0, equal = 0;
            for (String[] p : parts) if (available(p[0])) { have++; if (same(p[0], p[1])) equal++; }
            return "strict".equals(strategy) ? have > 0 && equal == have : equal > 0;
        }
        int n = 0;
        if (same(registered.machineId, presented.machineId)) n++;
        if (same(registered.diskId, presented.diskId)) n++;
        if (same(registered.hostName, presented.hostName)) n++;
        return available(registered.boardId) ? same(registered.boardId, presented.boardId) && n >= 1 : n >= 2;
    }

    /** "1.10.2" &gt; "1.9"; missing parts are 0; a leading v and anything after the numbers (-beta, +build) are ignored. */
    public static int compareVersions(String a, String b) {
        int[] x = versionParts(a), y = versionParts(b);
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            int c = Integer.compare(i < x.length ? x[i] : 0, i < y.length ? y[i] : 0);
            if (c != 0) return c;
        }
        return 0;
    }

    /**
     * A version the server compares (versions.json): after trimming Unicode whitespace (incl. U+00A0), 1-50 UTF-16 code units and the
     * first is an ASCII digit.
     */
    public static boolean isVersion(String v) {
        if (v == null) return false;
        String t = trimVersion(v);
        return !t.isEmpty() && t.length() <= 50 && isAsciiDigit(t.charAt(0));
    }

    /**
     * Trims as the server does (.NET string.Trim, char.IsWhiteSpace): U+0009-U+000D, U+0085 and the Unicode space, line and paragraph
     * separators (incl. U+00A0 no-break space). Java's strip() leaves U+00A0, U+2007 and U+202F in place.
     */
    static String trimVersion(String v) {
        int start = 0, end = v.length();
        while (start < end && isTrimmed(v.charAt(start))) start++;
        while (end > start && isTrimmed(v.charAt(end - 1))) end--;
        return v.substring(start, end);
    }

    private static boolean isTrimmed(char c) {
        if ((c >= '\u0009' && c <= '\r') || c == '\u0085') return true;
        int t = Character.getType(c);
        return t == Character.SPACE_SEPARATOR || t == Character.LINE_SEPARATOR || t == Character.PARAGRAPH_SEPARATOR;
    }

    private static boolean isAsciiDigit(char c) { return c >= '0' && c <= '9'; }

    /** The leading run of ASCII digits and dots, split on '.'; a part above 2147483647 counts as 0, as on the server. */
    private static int[] versionParts(String v) {
        String t = v == null ? "" : trimVersion(v).replaceFirst("^[vV]+", "");
        int end = 0;
        while (end < t.length() && (isAsciiDigit(t.charAt(end)) || t.charAt(end) == '.')) end++;
        return java.util.Arrays.stream(t.substring(0, end).split("\\.")).filter(p -> !p.isEmpty())
            .mapToInt(p -> { try { return Integer.parseInt(p); } catch (NumberFormatException e) { return 0; } }).toArray();
    }

    /** False when {@code appVersion} is newer than the token's maxAppVersion (absent or unparsable on either side: allowed). */
    public static boolean appVersionAllowed(Map<String, Object> payload, String appVersion) {
        Object max = payload == null ? null : payload.get("maxAppVersion");
        return !(max instanceof String) || !isVersion((String) max) || !isVersion(appVersion) || compareVersions(appVersion, (String) max) <= 0;
    }

    public static Instant time(Object iso) { return iso == null ? null : OffsetDateTime.parse((String) iso).toInstant(); }

    public static Status evaluate(Map<String, Object> payload, String product, Fingerprint machine, Instant now, Instant lastSeen) {
        return evaluate(payload, product, machine, now, lastSeen, null);
    }

    /**
     * The offline check. The token's {@code matching} strategy is applied to the device, and {@code appVersion} (null = not checked)
     * against its {@code maxAppVersion}. Tokens with {@code expired: true} (maintain/allow) or {@code graceUntil} stay Valid.
     */
    public static Status evaluate(Map<String, Object> payload, String product, Fingerprint machine, Instant now, Instant lastSeen, String appVersion) {
        if (payload == null) return Status.InvalidSignature;
        if (!Objects.toString(payload.get("product"), "").equalsIgnoreCase(product)) return Status.WrongProduct;
        Object matching = payload.get("matching");
        if (!matches(Fingerprint.fromMap((Map<?, ?>) payload.get("fingerprint")), machine, matching instanceof String ? (String) matching : null))
            return Status.WrongMachine;
        if (Boolean.TRUE.equals(payload.get("suspended"))) return Status.Suspended;
        if (!appVersionAllowed(payload, appVersion)) return Status.AppVersionNotAllowed;
        if (lastSeen == null) return Status.Unverified;
        if (now.plus(ISSUED_AT_TOLERANCE).isBefore(time(payload.get("issuedAt"))) || now.plus(CLOCK_TOLERANCE).isBefore(lastSeen)) return Status.ClockTampered;
        Instant expires = time(payload.get("expiresAt"));
        if (expires != null && !now.isBefore(expires)) return Status.Expired;
        if (!now.isBefore(time(payload.get("offlineUntil")))) return Status.OfflineTooLong;
        return Status.Valid;
    }
}
