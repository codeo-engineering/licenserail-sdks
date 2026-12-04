<?php

declare(strict_types=1);

namespace LicenseRail;

/** Offline license logic shared by every LicenseRail SDK (see the test vectors). */
final class Licensing
{
    public const UNAVAILABLE = 'none';
    /**
     * Refusals that remove the local license. license_expired isn't one: the server keeps the site activated, so the license stays,
     * is reported Expired and is refreshed again; a renewal makes it valid without the key.
     */
    public const REVOKING_CODES = ['license_not_found', 'activation_revoked', 'wrong_machine', 'invalid_token', 'license_revoked'];

    private static function b64(string $text): ?string
    {
        if (!preg_match('/^[A-Za-z0-9_-]*$/', $text) || strlen($text) % 4 === 1) {
            return null;
        }
        $decoded = base64_decode(strtr($text, '-_', '+/') . str_repeat('=', (4 - strlen($text) % 4) % 4), true);
        return $decoded === false ? null : $decoded;
    }

    /** IEEE P1363 r||s (64 bytes) → DER, which openssl_verify expects. */
    private static function p1363ToDer(string $sig): string
    {
        $int = static function (string $x): string {
            $x = ltrim($x, "\x00");
            if ($x === '' || (ord($x[0]) & 0x80)) {
                $x = "\x00" . $x;
            }
            return "\x02" . chr(strlen($x)) . $x;
        };
        $seq = $int(substr($sig, 0, 32)) . $int(substr($sig, 32, 32));
        return "\x30" . chr(strlen($seq)) . $seq;
    }

    /** Verifies ECDSA P-256 / SHA-256 over the ASCII encoded body; returns the payload array or null. */
    public static function verifyToken(?string $token, string $publicKeyPem): ?array
    {
        if ($token === null) {
            return null;
        }
        $parts = explode('.', trim($token));
        if (count($parts) !== 2) {
            return null;
        }
        $sig = self::b64($parts[1]);
        $body = self::b64($parts[0]);
        if ($sig === null || $body === null || strlen($sig) !== 64) {
            return null;
        }
        $key = openssl_pkey_get_public($publicKeyPem);
        if ($key === false || openssl_verify($parts[0], self::p1363ToDer($sig), $key, OPENSSL_ALGO_SHA256) !== 1) {
            return null;
        }
        $payload = json_decode($body, true);
        return is_array($payload) && isset($payload['fingerprint']) ? $payload : null;
    }

    /** hex(SHA256(vendor . ':' . product . ':' . part . ':' . upper(trim(raw)))); \$vendor is the organization ID (ten_..., never changes). */
    public static function hashComponent(string $vendor, string $product, string $part, ?string $raw): string
    {
        if ($raw === null || trim($raw) === '') {
            return self::UNAVAILABLE;
        }
        return hash('sha256', "{$vendor}:{$product}:{$part}:" . mb_strtoupper(trim($raw), 'UTF-8'));
    }

    private static function available(?string $v): bool
    {
        return $v !== null && $v !== '' && $v !== self::UNAVAILABLE;
    }

    private static function same(?string $a, ?string $b): bool
    {
        return self::available($a) && $a === $b;
    }

    /** Platforms whose apps run inside a host (an installation, not a computer); they always match exactly. */
    public const HOST_PLATFORMS = ['youtrack'];

    /**
     * Whether $presented is the device $registered was issued for. $strategy is the token's 'matching': null/'default' (board id +
     * one other, or 2 of 3), 'strict' (every registered part equal) or 'loose' (any one part). See match-strategies.json.
     */
    public static function matches(array $registered, array $presented, ?string $strategy = null): bool
    {
        $ro = $registered['os'] ?? null;
        $po = $presented['os'] ?? null;
        $isHost = static fn(?string $os): bool => $os !== null && in_array(strtolower($os), self::HOST_PLATFORMS, true);
        if ($isHost($ro) || $isHost($po)) {
            return $ro !== null && $po !== null && strcasecmp($ro, $po) === 0 && self::same($registered['machineId'] ?? null, $presented['machineId'] ?? null);
        }
        if ($ro && $po && strcasecmp($ro, $po) !== 0) {
            return false;
        }
        if ($strategy === 'strict' || $strategy === 'loose') {
            $have = 0;
            $equal = 0;
            foreach (['machineId', 'diskId', 'hostName', 'boardId'] as $k) {
                if (self::available($registered[$k] ?? null)) {
                    $have++;
                    if (self::same($registered[$k], $presented[$k] ?? null)) {
                        $equal++;
                    }
                }
            }
            return $strategy === 'strict' ? $have > 0 && $equal === $have : $equal > 0;
        }
        $n = 0;
        foreach (['machineId', 'diskId', 'hostName'] as $k) {
            if (self::same($registered[$k] ?? null, $presented[$k] ?? null)) {
                $n++;
            }
        }
        return self::available($registered['boardId'] ?? null)
            ? self::same($registered['boardId'], $presented['boardId'] ?? null) && $n >= 1
            : $n >= 2;
    }

    public static function time(?string $iso): ?\DateTimeImmutable
    {
        // .NET writes up to 7 fractional digits; keep PHP's 6.
        return $iso === null ? null : new \DateTimeImmutable(preg_replace('/(\.\d{6})\d+/', '$1', $iso));
    }

    /** "1.10.2" > "1.9"; missing parts are 0; a leading v and anything after the numbers (-beta, +build) are ignored. */
    public static function compareVersions(string $a, string $b): int
    {
        $x = self::versionParts($a);
        $y = self::versionParts($b);
        for ($i = 0; $i < max(count($x), count($y)); $i++) {
            $c = ($x[$i] ?? 0) <=> ($y[$i] ?? 0);
            if ($c !== 0) {
                return $c;
            }
        }
        return 0;
    }

    /**
     * A version the server compares (versions.json): after trimming Unicode whitespace (incl. U+00A0), 1-50 UTF-16 code units and the
     * first is an ASCII digit. UTF-8 in.
     */
    public static function isVersion(?string $v): bool
    {
        if ($v === null) {
            return false;
        }
        $t = self::trimVersion($v);
        return $t !== '' && self::utf16Length($t) <= 50 && preg_match('/^[0-9]/', $t) === 1;
    }

    /** Whitespace as the server trims it (.NET char.IsWhiteSpace): U+0009-U+000D, U+0085 and the Unicode space separators. */
    private const SPACE = '[\x{0009}-\x{000D}\x{0020}\x{0085}\x{00A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}]';

    /** Trims as the server does; text that isn't valid UTF-8 loses ASCII whitespace only. */
    private static function trimVersion(string $v): string
    {
        $t = preg_replace('/^' . self::SPACE . '+|' . self::SPACE . '+$/u', '', $v);
        return $t ?? trim($v, " \t\n\r\x0B\x0C");
    }

    /** The length the server counts: UTF-16 code units (a code point above U+FFFF counts 2); bytes when it isn't valid UTF-8. */
    private static function utf16Length(string $t): int
    {
        $all = preg_match_all('/./su', $t);
        $astral = preg_match_all('/[\x{10000}-\x{10FFFF}]/u', $t);
        return $all === false || $astral === false ? strlen($t) : $all + $astral;
    }

    /** The leading run of ASCII digits and dots, split on '.'; a part above 2147483647 counts as 0, as on the server. */
    private static function versionParts(string $v): array
    {
        preg_match('/^[0-9.]*/', ltrim(self::trimVersion($v), 'vV'), $m);
        $parts = array_values(array_filter(explode('.', $m[0]), static fn(string $p): bool => $p !== ''));
        return array_map(static function (string $p): int {
            $d = ltrim($p, '0');
            return $d === '' ? 0 : (strlen($d) > 10 || (int) $d > 2147483647 ? 0 : (int) $d);
        }, $parts);
    }

    /** False when $appVersion is newer than the token's maxAppVersion (absent or not a version on either side: allowed). */
    public static function appVersionAllowed(?array $payload, ?string $appVersion): bool
    {
        $max = $payload['maxAppVersion'] ?? null;
        return !is_string($max) || !self::isVersion($max) || !self::isVersion($appVersion) || self::compareVersions($appVersion, $max) <= 0;
    }

    /**
     * The offline check. The token's 'matching' is applied, and $appVersion (null = not checked) against its maxAppVersion
     * ('AppVersionNotAllowed'). Tokens with 'expired' => true (maintain/allow) or 'graceUntil' stay 'Valid'.
     */
    public static function evaluate(?array $payload, string $product, array $machine, \DateTimeImmutable $now, ?\DateTimeImmutable $lastSeen,
        ?string $appVersion = null): string
    {
        if ($payload === null) return 'InvalidSignature';
        if (strcasecmp((string) ($payload['product'] ?? ''), $product) !== 0) return 'WrongProduct';
        $matching = $payload['matching'] ?? null;
        if (!self::matches($payload['fingerprint'], $machine, is_string($matching) ? $matching : null)) return 'WrongMachine';
        if (!empty($payload['suspended'])) return 'Suspended';
        if (!self::appVersionAllowed($payload, $appVersion)) return 'AppVersionNotAllowed';
        if ($lastSeen === null) return 'Unverified';
        if ($now->modify('+1 day') < self::time($payload['issuedAt']) || $now->modify('+10 minutes') < $lastSeen) return 'ClockTampered';
        $expires = self::time($payload['expiresAt'] ?? null);
        if ($expires !== null && $now >= $expires) return 'Expired';
        if ($now >= self::time($payload['offlineUntil'])) return 'OfflineTooLong';
        return 'Valid';
    }
}
