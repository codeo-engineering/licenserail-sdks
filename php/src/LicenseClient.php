<?php

declare(strict_types=1);

namespace LicenseRail;

final class ActivationResult
{
    /** $retryAfterSeconds: the server's Retry-After on a refusal (rate_limited), null when it sent none. */
    public function __construct(public readonly bool $success, public readonly string $message, public readonly ?string $errorCode = null,
        public readonly ?int $retryAfterSeconds = null) {}
}

final class CheckResult
{
    public function __construct(public readonly string $status, public readonly ?License $license) {}

    public function isValid(): bool
    {
        return $this->status === 'Valid';
    }
}

/** consume(): the license's use counter after the use (null when the server wasn't reached or refused). */
final class UseResult
{
    public function __construct(public readonly bool $success, public readonly string $message, public readonly ?int $uses = null,
        public readonly ?int $maxUses = null, public readonly ?string $errorCode = null, public readonly ?int $retryAfterSeconds = null) {}
}

final class License
{
    public function __construct(public readonly array $payload) {}

    public function key(): string { return $this->payload['licenseKey']; }
    public function customer(): string { return $this->payload['customer']; }
    public function isTest(): bool { return ($this->payload['test'] ?? false) === true; }
    public function features(): array { return $this->payload['entitlements'] ?? []; }
    public function metadata(): array { return $this->payload['metadata'] ?? []; }
    public function hasFeature(string $code): bool { return in_array($code, $this->features(), true); }
    /** When the offline check stops accepting the token: the end of grace with grace days; null when it keeps working (or perpetual). */
    public function expiresAt(): ?\DateTimeImmutable { return Licensing::time($this->payload['expiresAt'] ?? null); }
    /** The license's own expiry, for showing to the user (null = perpetual or not sent). Never enforced: use expiresAt(). */
    public function licenseExpiresAt(): ?\DateTimeImmutable { return Licensing::time($this->payload['licenseExpiresAt'] ?? null); }
    /** 'full' or 'trial'. */
    public function kind(): string { return (string) ($this->payload['kind'] ?? ''); }
    /**
     * A keyless trial (startTrial; the token's trial: true): valid until expiresAt, never refreshed. A keyed license of kind 'trial'
     * is not one: it refreshes and deactivates on the server like any license.
     */
    public function isTrial(): bool { return ($this->payload['trial'] ?? false) === true; }
    /** Device matching applied offline: 'strict', 'loose' or null (default). */
    public function matching(): ?string { return $this->payload['matching'] ?? null; }
    /** The newest app version this license may run (null = any). */
    public function maxAppVersion(): ?string { return $this->payload['maxAppVersion'] ?? null; }
    /** The license has expired but keeps working (expiration strategy maintain or allow); expiresAt is then null. */
    public function isExpired(): bool { return ($this->payload['expired'] ?? false) === true; }
    /** The license expired and works until this time (grace period); null when not in grace. */
    public function graceUntil(): ?\DateTimeImmutable { return Licensing::time($this->payload['graceUntil'] ?? null); }
    public function isInGrace(): bool { return isset($this->payload['graceUntil']); }
    /** Floating: the seat is borrowed for offline use until this time. */
    public function borrowedUntil(): ?\DateTimeImmutable { return Licensing::time($this->payload['borrowedUntil'] ?? null); }
    /** Use counting: the license's limit and the uses so far when the token was issued (null = not counted). */
    public function maxUses(): ?int { return isset($this->payload['maxUses']) ? (int) $this->payload['maxUses'] : null; }
    public function uses(): ?int { return isset($this->payload['uses']) ? (int) $this->payload['uses'] : null; }
    /** More devices are active than the license's seats (overdraft). */
    public function isOverage(): bool { return ($this->payload['overage'] ?? false) === true; }
}

/**
 * Licensing for PHP apps and WordPress plugins. Licenses are per site by default: the fingerprint is built from the site's
 * host and an install id stored with the license, so a copied plugin folder on another site doesn't validate. In WordPress the
 * license is stored in the site's options (database), never in a folder the web server could serve; elsewhere in storageDir.
 * Needs only the public key; never ship an API key.
 */
final class LicenseClient
{
    private string $server;
    /** Your organization ID from the dashboard (ten_...; part of every device identity). */
    private string $vendor;
    private string $product;
    private string $publicKey;
    private string $dir;
    /** The default folder (no storageDir): in the shared temp folder, so only used when it is this user's own (26007-312). */
    private bool $sharedTemp = false;
    /** Up to 0.1.9 the default folder was <temp>/licenserail/<product> for every user; files there are read once if they are ours. */
    private ?string $legacyDir = null;
    /** Why the last write failed (the folder isn't usable): returned by activate, startTrial and borrow instead of an exception. */
    private ?string $storageError = null;
    private static ?int $uid = null;
    /** WordPress: option name prefix the license is stored under (no storageDir given); null stores files in $dir. */
    private ?string $optionPrefix = null;
    private ?string $appVersion;
    private bool $refreshOnStartup;
    private ?array $fingerprint;
    private int $timeout;
    private ?string $keyId;
    private ?bool $virtualMachine;
    private bool $detectVirtualMachine;
    private bool $virtualMachineChecked = false;
    /** @var null|callable(string,string,int):?array{0:int,1:string} */
    private $transport;
    public ?string $lastServerMessage = null;
    /** Retry-After (seconds) of the last refused request; null when it had none. */
    private ?int $retryAfter = null;
    /**
     * The error code of the last refused refresh or heartbeat (e.g. clock_offset, app_version_not_allowed; 'network' when the server
     * couldn't be reached); null after a success.
     */
    public ?string $lastErrorCode = null;
    private bool $suppressTestLicenseWarning;
    private bool $sendMachineName;
    /** The test-license warning goes to error_log once per process. */
    private static bool $testLicenseWarned = false;
    /** The token the server last refused with license_expired: kept, but Expired until a fresh token replaces it. */
    private ?string $expiredToken = null;
    /**
     * After a license_expired answer the automatic check() asks the server again at most once an hour. Every page load is a new
     * PHP process, so the time is stored next to the license ("license.expired": a hash of the refused token and the time), like
     * other WordPress licensing clients cache license checks; without it an expired site asked the server on every page load.
     */
    public const EXPIRED_RETRY_SECONDS = 3600;
    /** @var callable(): int Unix time; replaceable in tests. */
    private $clock;

    /**
     * keyId: the environment's public signing key id (startTrial). virtualMachine: sent instead of detecting it. detectVirtualMachine:
     * true detects virtual machines and containers on the server PHP runs on; off by default, because almost every web host is a
     * virtual machine or a container (with it on, a product that refuses virtual machines would refuse nearly every site); off sends
     * no virtualMachine field. transport: fn(string $url, string $json, int $timeout): ?array [status, body] or [status, body, headers], null when
     * the server couldn't be reached (default: wp_remote_post or PHP streams).
     * sendMachineName: true (default) sends the server's host name as the device name when the app passes none to activate() or
     * startTrial(); false sends no device name unless the app passes one, and the dashboard shows a new device as "Unknown" (a
     * device already registered keeps the name it had).
     * The site fingerprint never reads disk or board identifiers (they are always sent as the "none" placeholder), so there are no
     * includeDiskId / includeBoardId options here.
     *
     * @param array{serverUrl:string,vendor:string,product:string,publicKeyPem:string,storageDir?:string,appVersion?:string,refreshOnStartup?:bool,fingerprint?:array,siteUrl?:string,timeout?:int,keyId?:string,virtualMachine?:bool,detectVirtualMachine?:bool,transport?:callable,suppressTestLicenseWarning?:bool,sendMachineName?:bool} $options
     */
    public function __construct(array $options)
    {
        foreach (['serverUrl', 'vendor', 'product', 'publicKeyPem'] as $k) {
            if (empty($options[$k])) {
                throw new \InvalidArgumentException("$k is required");
            }
        }
        $this->server = rtrim($options['serverUrl'], '/');
        $this->vendor = $options['vendor'];
        $this->product = $options['product'];
        $this->publicKey = $options['publicKeyPem'];
        $this->appVersion = $options['appVersion'] ?? null;
        $this->refreshOnStartup = $options['refreshOnStartup'] ?? false;
        $this->timeout = $options['timeout'] ?? 10;
        $this->keyId = $options['keyId'] ?? null;
        $this->virtualMachine = $options['virtualMachine'] ?? null;
        $this->detectVirtualMachine = $options['detectVirtualMachine'] ?? false; // server-side: off by default (license-rules.md)
        $this->transport = $options['transport'] ?? null;
        $this->suppressTestLicenseWarning = $options['suppressTestLicenseWarning'] ?? false;
        $this->sendMachineName = $options['sendMachineName'] ?? true;
        $this->clock = $options['clock'] ?? static fn(): int => time();
        if (isset($options['storageDir'])) {
            $this->dir = $options['storageDir'];
        } else {
            $this->dir = sys_get_temp_dir() . '/licenserail-' . self::uid() . '/' . $this->product;
            $this->legacyDir = sys_get_temp_dir() . '/licenserail/' . $this->product;
            $this->sharedTemp = true;
        }
        if (!isset($options['storageDir']) && function_exists('get_option') && function_exists('update_option')) {
            $this->optionPrefix = 'licenserail_' . preg_replace('/[^a-z0-9_-]/', '_', strtolower($this->vendor . '_' . $this->product)) . '_';
            $this->moveFromUploads();
        }
        $this->fingerprint = $options['fingerprint'] ?? $this->siteFingerprint($options['siteUrl'] ?? null);
    }

    /** Site-bound fingerprint: the normalized site host and an install id (WordPress: home_url() and wp_salt()); disk and board are always "none". */
    private function siteFingerprint(?string $siteUrl): array
    {
        $url = $siteUrl ?? (function_exists('home_url') ? home_url() : ($_SERVER['HTTP_HOST'] ?? gethostname()));
        $host = strtolower((string) (parse_url(str_contains((string) $url, '://') ? (string) $url : 'https://' . $url, PHP_URL_HOST) ?: $url));
        $host = preg_replace('/^www\./', '', $host);
        $install = $this->read('install.id') ?? '';
        if ($install === '') {
            $install = function_exists('wp_salt') ? hash('sha256', wp_salt('auth') . $host) : bin2hex(random_bytes(16));
            try {
                $this->write('install.id', $install);
            } catch (\Throwable) {
                // not writable: the WordPress install id is derived again next time; elsewhere the license won't survive a restart
            }
        }
        return [
            'machineId' => Licensing::hashComponent($this->vendor, $this->product, 'machine', $install),
            'diskId' => Licensing::UNAVAILABLE,
            'hostName' => Licensing::hashComponent($this->vendor, $this->product, 'host', $host),
            'boardId' => Licensing::UNAVAILABLE,
            'os' => 'linux',
        ];
    }

    /**
     * Whether the site runs on a virtual machine or in a container (detected once, best effort), as sent with activations, floating
     * checkouts and trials. The virtualMachine option wins; null when detection is off (the default) or nothing could be read.
     */
    public function virtualMachine(): ?bool
    {
        if (!$this->virtualMachineChecked) {
            $this->virtualMachine ??= $this->detectVirtualMachine ? VirtualMachine::detect() : null;
            $this->virtualMachineChecked = true;
        }
        return $this->virtualMachine;
    }

    /** The server clock check: UTC, ISO 8601, whole seconds. */
    private static function clientTime(): string
    {
        return gmdate('Y-m-d\TH:i:s\Z');
    }

    public function license(): ?License
    {
        $p = Licensing::verifyToken($this->read('license.lic'), $this->publicKey);
        return $p === null ? null : new License($p);
    }

    public function evaluateLocal(): CheckResult
    {
        $token = $this->read('license.lic');
        if ($token === null) {
            return new CheckResult('Missing', null);
        }
        $p = Licensing::verifyToken($token, $this->publicKey);
        $last = $this->decodeHistory($this->read('license.seen'));
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $status = Licensing::evaluate($p, $this->product, $this->fingerprint, $now, $last, $this->appVersion);
        if ($this->expiredToken === null && $this->expiredRefusal($token) !== null) {
            $this->expiredToken = $token; // refused in an earlier request
        }
        if ($status === 'Valid' && $token === $this->expiredToken) { // the server said license_expired: valid only after a renewal
            $status = 'Expired';
        }
        if (in_array($status, ['Valid', 'Expired', 'OfflineTooLong'], true) && ($last === null || $now > $last)) {
            $this->tryWrite('license.seen', $this->encodeHistory($now));
        }
        return new CheckResult($status, $p === null ? null : new License($p));
    }

    /** Call on load: evaluates offline, refreshes online when due or when only the server can clear the state. */
    public function check(): CheckResult
    {
        $r = $this->evaluateLocal();
        $due = $r->isValid() && ($this->refreshOnStartup || new \DateTimeImmutable() >= Licensing::time($r->license->payload['refreshAfter']));
        if ($r->license !== null && $r->license->isTrial()) {
            // A trial is never refreshed: its token is valid until it ends. Only the run history needs the server: ask for the trial again.
            if (in_array($r->status, ['Unverified', 'ClockTampered'], true)) {
                $this->startTrial();
                $r = $this->evaluateLocal();
            }
        } elseif ($r->status === 'Expired' && $this->askedRecently()) {
            // The server said license_expired less than an hour ago: don't make this page load wait for the same answer.
        } elseif ($due || in_array($r->status, ['Expired', 'Suspended', 'OfflineTooLong', 'ClockTampered', 'Unverified', 'AppVersionNotAllowed'], true)) {
            $anomalies = $r->status === 'ClockTampered' ? ['clock_rollback'] : ($r->status === 'Unverified' ? ['history_missing'] : null);
            $this->refresh($anomalies);
            $r = $this->evaluateLocal();
        }
        if ($r->license !== null && $r->license->isTest() && !$this->suppressTestLicenseWarning && !self::$testLicenseWarned) {
            self::$testLicenseWarned = true;
            error_log('[licenserail] Test license: not for production use.');
        }
        return $r;
    }

    /** The device name to send: the app's own, else the host name unless sendMachineName is off (then null: not sent). */
    private function machineName(?string $name): ?string
    {
        return $name ?? ($this->sendMachineName ? (string) gethostname() : null);
    }

    public function activate(string $licenseKey, ?string $machineName = null): ActivationResult
    {
        if (trim($licenseKey) === '') {
            return new ActivationResult(false, 'Enter the license key.', 'bad_request');
        }
        if (!Licensing::matches($this->fingerprint, $this->fingerprint)) { // would only use up a seat
            return new ActivationResult(false, "This device can't be identified, so a license can't be activated on it.", 'device_not_identified');
        }
        $body = ['licenseKey' => trim($licenseKey), 'product' => $this->product, 'fingerprint' => $this->fingerprint,
            'machineName' => $this->machineName($machineName), 'appVersion' => $this->appVersion];
        // With it the server refuses a key of the other environment (Test or Live) before it takes a seat. Only
        // the base64 between the PEM lines: other text in the file may not even be valid UTF-8.
        if (preg_match('~-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----~', $this->publicKey, $m) === 1) {
            $body['publicKey'] = preg_replace('/\s+/', '', $m[1]);
        }
        if ($body['machineName'] === null) {
            unset($body['machineName']); // sendMachineName off and no name from the app: none is sent
        }
        if ($this->virtualMachine() !== null) {
            $body['virtualMachine'] = $this->virtualMachine();
        }
        $body['clientTime'] = self::clientTime();
        [$ok, $data] = $this->post('/api/client/v2/activate', $body);
        if (!$ok && ($data['code'] ?? '') === 'bad_request' && stripos($data['message'] ?? '', 'floating') !== false) {
            [$ok, $data] = $this->post('/api/client/v2/floating/checkout', $body);
        }
        if ($data === null) {
            return new ActivationResult(false, 'Could not connect to the license server.', 'network');
        }
        if (!$ok) {
            return new ActivationResult(false, ErrorCodes::messageOr($data['code'] ?? null, $data['message'] ?? null), $data['code'] ?? null, $this->retryAfter);
        }
        $this->storageError = null;
        if (!$this->saveIfValid($data['token'] ?? '')) {
            return $this->storageError !== null ? new ActivationResult(false, $this->storageError)
                : new ActivationResult(false, 'The server returned an invalid license.', 'invalid_token');
        }
        $r = $this->evaluateLocal();
        return $r->isValid() ? new ActivationResult(true, 'The license has been activated.') : new ActivationResult(false, $r->status, $r->status);
    }

    public function deactivate(): ActivationResult
    {
        $token = $this->read('license.lic');
        if ($token === null) {
            return new ActivationResult(true, 'There is no license on this site.');
        }
        $p = Licensing::verifyToken($token, $this->publicKey);
        if ($p !== null && (new License($p))->isTrial()) { // a trial has no seat to free
            $this->remove('license.lic');
            return new ActivationResult(true, 'The license has been removed from this site.');
        }
        $floating = ($p['floating'] ?? false) === true;
        [$ok, $data] = $this->post($floating ? '/api/client/v2/floating/release' : '/api/client/v2/deactivate', ['token' => $token, 'fingerprint' => $this->fingerprint]);
        if ($data === null && !$ok) {
            return new ActivationResult(false, 'Removing the license needs an internet connection.', 'network');
        }
        $code = $data['code'] ?? null;
        if (!$ok && !in_array($code, Licensing::REVOKING_CODES, true)) {
            return new ActivationResult(false, ErrorCodes::messageOr($code, $data['message'] ?? null), $code, $this->retryAfter);
        }
        $this->remove('license.lic');
        return new ActivationResult(true, 'The license has been removed from this site.');
    }

    public function refresh(?array $anomalies = null): void
    {
        $token = $this->read('license.lic');
        if ($token === null) {
            return;
        }
        $p = Licensing::verifyToken($token, $this->publicKey);
        if ($p !== null && (new License($p))->isTrial()) {
            // A keyless trial is never refreshed: it isn't an activation, so the server would refuse its token with invalid_token (a
            // revoking code) and the trial would be deleted. It stays as it is.
            return;
        }
        $floating = ($p['floating'] ?? false) === true;
        [$ok, $data] = $this->post($floating ? '/api/client/v2/floating/heartbeat' : '/api/client/v2/refresh',
            ['token' => $token, 'fingerprint' => $this->fingerprint, 'appVersion' => $this->appVersion, 'anomalies' => $anomalies,
                'clientTime' => self::clientTime()]);
        $this->lastErrorCode = $ok ? null : ($data['code'] ?? ErrorCodes::NETWORK); // no answer from the license server: 'network'
        if ($ok) {
            $fresh = $data['token'] ?? '';
            $this->saveIfValid($fresh);
            // A suspension comes as a signed token, not an error: name it, so the app can say why (both were empty), and clear
            // an older message once the license is fine again (it stayed after a successful refresh).
            $suspended = (Licensing::verifyToken($fresh, $this->publicKey)['suspended'] ?? false) === true;
            $this->lastErrorCode = $suspended ? ErrorCodes::LICENSE_SUSPENDED : null;
            $this->lastServerMessage = $suspended ? ErrorCodes::message(ErrorCodes::LICENSE_SUSPENDED) : null;
        } else {
            $this->forgetIfRevoked($data, $token);
        }
    }

    /**
     * Refresh, borrow and consume: the local license is removed only on a revoking code (or an expired floating lease).
     * license_expired keeps it (the site stays activated on the server) but marks this token Expired, so the app is told; the next
     * check() refreshes again (the stored token is expired or due), and a renewal is picked up without entering the key.
     */
    private function forgetIfRevoked(?array $data, string $token): void
    {
        $code = $data['code'] ?? null;
        if ($data !== null && (in_array($code, Licensing::REVOKING_CODES, true) || $code === ErrorCodes::LEASE_EXPIRED)) {
            $this->remove('license.lic');
            $this->lastServerMessage = $data['message'] ?? null;
        } elseif ($code === ErrorCodes::LICENSE_EXPIRED) {
            $this->expiredToken = $token;
            $this->lastServerMessage = $data['message'] ?? null;
            $this->tryWrite('license.expired', json_encode(['token' => hash('sha256', $token), 'at' => ($this->clock)()]));
        }
    }

    /** When the stored token was refused with license_expired (unix time), or null. A new token makes the record irrelevant. */
    private function expiredRefusal(string $token): ?int
    {
        $raw = $this->read('license.expired');
        $record = $raw === null ? null : json_decode($raw, true);
        return is_array($record) && ($record['token'] ?? null) === hash('sha256', $token) && is_int($record['at'] ?? null) ? $record['at'] : null;
    }

    private function askedRecently(): bool
    {
        $token = $this->read('license.lic');
        $at = $token === null ? null : $this->expiredRefusal($token);
        return $at !== null && ($this->clock)() - $at < self::EXPIRED_RETRY_SECONDS;
    }

    /**
     * Starts (or gets back) this site's keyless trial (needs the keyId option); stored and checked like a license, kind 'trial'.
     * $machineName is the name shown to the vendor; the server's host name by default (none with sendMachineName off).
     */
    public function startTrial(?string $machineName = null): ActivationResult
    {
        if ($this->keyId === null || trim($this->keyId) === '') {
            return new ActivationResult(false, 'Set the keyId option to start a trial.', ErrorCodes::BAD_REQUEST);
        }
        if (!Licensing::matches($this->fingerprint, $this->fingerprint)) {
            return new ActivationResult(false, "This device can't be identified, so a trial can't start on it.", ErrorCodes::DEVICE_NOT_IDENTIFIED);
        }
        $body = ['keyId' => $this->keyId, 'product' => $this->product, 'fingerprint' => $this->fingerprint, 'machineName' => $this->machineName($machineName),
            'appVersion' => $this->appVersion];
        if ($body['machineName'] === null) {
            unset($body['machineName']); // sendMachineName off and no name from the app: none is sent
        }
        if ($this->virtualMachine() !== null) {
            $body['virtualMachine'] = $this->virtualMachine();
        }
        $body['clientTime'] = self::clientTime();
        [$ok, $data] = $this->post('/api/client/v2/trial', $body);
        if ($data === null) {
            return new ActivationResult(false, 'Could not connect to the license server.', ErrorCodes::NETWORK);
        }
        if (!$ok) {
            return new ActivationResult(false, ErrorCodes::messageOr($data['code'] ?? null, $data['message'] ?? null), $data['code'] ?? null, $this->retryAfter);
        }
        $this->storageError = null;
        if (!$this->saveIfValid($data['token'] ?? '')) {
            return $this->storageError !== null ? new ActivationResult(false, $this->storageError)
                : new ActivationResult(false, 'The server returned an invalid license.', ErrorCodes::INVALID_TOKEN);
        }
        $r = $this->evaluateLocal();
        return $r->isValid() ? new ActivationResult(true, 'The trial has started.') : new ActivationResult(false, $r->status, $r->status);
    }

    /**
     * Floating: keeps this site's seat for offline use for $hours (License::borrowedUntil()); returnBorrow() returns it early.
     * bad_request (no request) for hours below 1 and during a keyless trial.
     */
    public function borrow(int $hours): ActivationResult
    {
        $token = $this->read('license.lic');
        if ($token === null) {
            return new ActivationResult(false, 'There is no license on this site.', ErrorCodes::NO_LICENSE);
        }
        $p = Licensing::verifyToken($token, $this->publicKey);
        if ($p !== null && (new License($p))->isTrial()) {
            return new ActivationResult(false, "A trial can't be borrowed.", ErrorCodes::BAD_REQUEST);
        }
        if ($p === null || ($p['floating'] ?? false) !== true) {
            return new ActivationResult(false, 'Only a floating license can be borrowed.', ErrorCodes::BORROW_NOT_ALLOWED);
        }
        if ($hours < 1) {
            return new ActivationResult(false, 'Borrow for at least one hour.', ErrorCodes::BAD_REQUEST);
        }
        [$ok, $data] = $this->post('/api/client/v2/floating/borrow', ['token' => $token, 'fingerprint' => $this->fingerprint, 'hours' => $hours,
            'appVersion' => $this->appVersion, 'clientTime' => self::clientTime()]);
        if ($data === null) {
            return new ActivationResult(false, 'Borrowing the license needs an internet connection.', ErrorCodes::NETWORK);
        }
        if (!$ok) {
            $this->forgetIfRevoked($data, $token);
            return new ActivationResult(false, ErrorCodes::messageOr($data['code'] ?? null, $data['message'] ?? null), $data['code'] ?? null, $this->retryAfter);
        }
        $this->storageError = null;
        if (!$this->saveIfValid($data['token'] ?? '')) {
            return $this->storageError !== null ? new ActivationResult(false, $this->storageError)
                : new ActivationResult(false, 'The server returned an invalid license.', ErrorCodes::INVALID_TOKEN);
        }
        return new ActivationResult(true, 'The license is borrowed for offline use.');
    }

    /**
     * Floating: returns the (borrowed) seat early, the same as releasing it with deactivate(); the local license is removed.
     * borrow_not_allowed (no request) when the license isn't floating, so a node-locked site is never deactivated by it.
     */
    public function returnBorrow(): ActivationResult
    {
        $token = $this->read('license.lic');
        if ($token === null) {
            return new ActivationResult(true, 'There is no license on this site.');
        }
        $p = Licensing::verifyToken($token, $this->publicKey);
        if ($p === null || ($p['floating'] ?? false) !== true || (new License($p))->isTrial()) {
            return new ActivationResult(false, 'Only a floating license can be borrowed and returned.', ErrorCodes::BORROW_NOT_ALLOWED);
        }
        return $this->deactivate();
    }

    /**
     * Licenses with a use limit: counts $count uses on the server; errorCode use_limit_reached once they're used up. bad_request (no
     * request) for a count below 1 and during a keyless trial.
     */
    public function consume(int $count = 1): UseResult
    {
        $token = $this->read('license.lic');
        if ($token === null) {
            return new UseResult(false, 'There is no license on this site.', null, null, ErrorCodes::NO_LICENSE);
        }
        if ($count < 1) {
            return new UseResult(false, 'count must be at least 1.', null, null, ErrorCodes::BAD_REQUEST);
        }
        $p = Licensing::verifyToken($token, $this->publicKey);
        if ($p !== null && (new License($p))->isTrial()) {
            return new UseResult(false, "Uses can't be counted during a trial.", null, null, ErrorCodes::BAD_REQUEST);
        }
        [$ok, $data] = $this->post('/api/client/v2/use', ['token' => $token, 'fingerprint' => $this->fingerprint, 'count' => $count]);
        if ($data === null) {
            return new UseResult(false, 'Could not connect to the license server.', null, null, ErrorCodes::NETWORK);
        }
        if (!$ok) {
            $this->forgetIfRevoked($data, $token);
            return new UseResult(false, ErrorCodes::messageOr($data['code'] ?? null, $data['message'] ?? null), null, null, $data['code'] ?? null, $this->retryAfter);
        }
        $uses = isset($data['uses']) ? (int) $data['uses'] : null;
        $max = isset($data['maxUses']) ? (int) $data['maxUses'] : null;
        return new UseResult(true, "$uses of $max uses.", $uses, $max);
    }

    /** @return array{0:bool,1:?array} [ok, decoded body] — body null when the server couldn't be reached. */
    private function post(string $path, array $body): array
    {
        $json = json_encode($body, JSON_UNESCAPED_SLASHES);
        $this->retryAfter = null;
        $retryAfter = null;
        if ($this->transport !== null) {
            $r = ($this->transport)($this->server . $path, $json, $this->timeout);
            if ($r === null) {
                return [false, null];
            }
            [$status, $text] = $r;
            $retryAfter = $r[2]['Retry-After'] ?? $r[2]['retry-after'] ?? null;
        } elseif (function_exists('wp_remote_post')) {
            $r = wp_remote_post($this->server . $path, ['headers' => ['Content-Type' => 'application/json'], 'body' => $json, 'timeout' => $this->timeout]);
            if (is_wp_error($r)) {
                return [false, null];
            }
            $status = (int) wp_remote_retrieve_response_code($r);
            $text = (string) wp_remote_retrieve_body($r);
            $retryAfter = wp_remote_retrieve_header($r, 'retry-after');
        } else {
            $ctx = stream_context_create(['http' => ['method' => 'POST', 'header' => "Content-Type: application/json\r\n", 'content' => $json,
                'timeout' => $this->timeout, 'ignore_errors' => true]]);
            $text = @file_get_contents($this->server . $path, false, $ctx);
            if ($text === false) {
                return [false, null];
            }
            $status = isset($http_response_header[0]) && preg_match('/\s(\d{3})\s?/', $http_response_header[0], $m) ? (int) $m[1] : 0;
            foreach ($http_response_header ?? [] as $h) {
                if (preg_match('/^Retry-After:\s*(.*)$/i', $h, $m)) {
                    $retryAfter = $m[1];
                }
            }
        }
        $ok = $status >= 200 && $status < 300;
        if (!$ok && is_scalar($retryAfter) && preg_match('/^\s*(\d{1,9})\s*$/', (string) $retryAfter, $m)) {
            $this->retryAfter = (int) $m[1]; // the seconds form only; an HTTP date is ignored
        }
        $data = $text === '' ? [] : json_decode($text, true);
        if ($ok && !is_array($data)) {
            // Not our server (a captive portal, a proxy): the same as being offline.
            return [false, null];
        }
        return [$ok, is_array($data) ? $data : []];
    }

    private function saveIfValid(mixed $token): bool
    {
        $p = is_string($token) ? Licensing::verifyToken($token, $this->publicKey) : null;
        if ($p === null || strcasecmp($p['product'], $this->product) !== 0) {
            return false;
        }
        if (!$this->tryWrite('license.lic', $token)) {
            return false;
        }
        $this->tryWrite('license.seen', $this->encodeHistory(new \DateTimeImmutable('now', new \DateTimeZone('UTC'))));
        return true;
    }

    /** write() that doesn't throw: false (and storageError set) when the folder can't be used. */
    private function tryWrite(string $name, string $value): bool
    {
        try {
            $this->write($name, $value);
            $this->storageError = null;
            return true;
        } catch (\RuntimeException $e) {
            $this->storageError = $e->getMessage();
            return false;
        }
    }

    private function mac(string $ms): string
    {
        $key = hash('sha256', "{$this->vendor}:run-history:{$this->product}:{$this->fingerprint['machineId']}:{$this->fingerprint['boardId']}", true);
        return strtoupper(substr(hash_hmac('sha256', $ms, $key), 0, 32));
    }

    private function encodeHistory(\DateTimeImmutable $at): string
    {
        $ms = (string) intdiv((int) $at->format('Uv'), 1);
        return $ms . '.' . $this->mac($ms);
    }

    private function decodeHistory(?string $v): ?\DateTimeImmutable
    {
        if ($v === null || !preg_match('/^(\d{1,15})\.([0-9A-F]{32})$/', trim($v), $m) || !hash_equals($this->mac($m[1]), $m[2])) {
            return null;
        }
        return (new \DateTimeImmutable('@' . intdiv((int) $m[1], 1000)))->setTimezone(new \DateTimeZone('UTC'));
    }

    private function read(string $name): ?string
    {
        if ($this->optionPrefix !== null) {
            $v = get_option($this->optionPrefix . str_replace('.', '_', $name), '');
            $v = is_string($v) ? trim($v) : '';
        } else {
            $f = $this->dir . '/' . $name;
            if ($this->sharedTemp && (file_exists($this->dir) || is_link($this->dir)) && !$this->ownFolders($this->dir)) {
                $v = ''; // someone else's folder: nothing in it is trusted
            } elseif (is_file($f)) {
                $v = trim((string) file_get_contents($f));
            } else {
                $old = $this->legacyDir === null || DIRECTORY_SEPARATOR === '\\' ? null : $this->legacyDir . '/' . $name;
                $v = $old !== null && $this->ownFolders($this->legacyDir) && !is_link($old) && is_file($old) && @fileowner($old) === self::uid()
                    ? trim((string) file_get_contents($old)) : '';
                if ($v !== '') {
                    try {
                        $this->write($name, $v); // moved to the new folder (the install id with it, so the site stays the same device)
                        @unlink($old);
                    } catch (\Throwable) {
                        // not writable: read from the old folder again next time
                    }
                }
            }
        }
        return $v === '' ? null : $v;
    }

    /** The current user's id (the web server's user under PHP-FPM or mod_php). */
    private static function uid(): int
    {
        if (self::$uid === null) {
            // Without the posix extension: the owner of a file this process creates (getmyuid() is the script file's owner).
            $probe = function_exists('posix_geteuid') ? null : @tempnam(sys_get_temp_dir(), 'lr');
            self::$uid = function_exists('posix_geteuid') ? posix_geteuid() : (is_string($probe) ? (int) fileowner($probe) : (int) getmyuid());
            if (is_string($probe)) {
                @unlink($probe);
            }
        }
        return self::$uid;
    }

    /**
     * True when the folder and its parent are this user's own, not links, and closed to others (0700). Creates them that way
     * when missing; on Windows the temp folder is already per user.
     */
    private function ownFolders(string $dir, bool $create = false): bool
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            return !$create || is_dir($dir) || @mkdir($dir, 0700, true);
        }
        foreach ([dirname($dir), $dir] as $d) {
            if ($create && !file_exists($d) && !is_link($d)) {
                @mkdir($d, 0700);
            }
            clearstatcache(true, $d);
            if (is_link($d) || !is_dir($d) || @fileowner($d) !== self::uid() || (@fileperms($d) & 0077) !== 0) {
                return false;
            }
        }
        return true;
    }

    private function write(string $name, string $value): void
    {
        if ($this->optionPrefix !== null) {
            update_option($this->optionPrefix . str_replace('.', '_', $name), $value, false); // not autoloaded
            return;
        }
        if ($this->sharedTemp) {
            if (!$this->ownFolders($this->dir, true)) {
                throw new \RuntimeException("The license folder {$this->dir} belongs to another user or is open to others: pass 'storageDir' (a folder only this site's user can read, outside the web root).");
            }
        } elseif (!is_dir($this->dir)) {
            @mkdir($this->dir, 0700, true);
        }
        // Only this user can read the file (the license key is in it): written 0600 to a new name and moved into place, so an
        // existing file's wider mode, or a link planted under its name, is replaced rather than followed.
        $f = $this->dir . '/' . $name;
        $temp = $f . '.' . bin2hex(random_bytes(6)) . '.tmp';
        $h = @fopen($temp, 'x');
        if ($h === false) {
            throw new \RuntimeException("Can't write the license file in {$this->dir}.");
        }
        @chmod($temp, 0600);
        $ok = fwrite($h, $value) === strlen($value);
        $ok = fclose($h) && $ok;
        if (!$ok || !@rename($temp, $f)) {
            @unlink($temp);
            throw new \RuntimeException("Can't write the license file in {$this->dir}.");
        }
    }

    private function remove(string $name): void
    {
        if ($this->optionPrefix !== null) {
            if (function_exists('delete_option')) {
                delete_option($this->optionPrefix . str_replace('.', '_', $name));
            } else {
                update_option($this->optionPrefix . str_replace('.', '_', $name), '', false);
            }
            return;
        }
        @unlink($this->dir . '/' . $name);
        if ($this->legacyDir !== null && $this->ownFolders($this->legacyDir)) {
            @unlink($this->legacyDir . '/' . $name);
        }
    }

    /**
     * SDK 0.1.7 and older stored the license in wp-content/uploads/licenserail/<product>, which web servers often serve to anyone.
     * Moves those files into options (keeping the install id, so the site stays the same device) and deletes them.
     */
    private function moveFromUploads(): void
    {
        if (!function_exists('wp_upload_dir')) {
            return;
        }
        $base = (string) (wp_upload_dir()['basedir'] ?? '');
        $old = $base . '/licenserail/' . $this->product;
        if ($base === '' || !is_dir($old)) {
            return;
        }
        foreach (['license.lic', 'license.seen', 'install.id'] as $name) {
            $f = $old . '/' . $name;
            if (is_file($f)) {
                $v = trim((string) file_get_contents($f));
                if ($v !== '' && $this->read($name) === null) {
                    $this->write($name, $v);
                }
                @unlink($f);
            }
        }
        @rmdir($old);
        @rmdir($base . '/licenserail');
    }
}
