<?php

declare(strict_types=1);

// License rules (docs/saas/license-rules.md): virtual machine detection parsing, app versions, expired/grace tokens, and the
// request bodies of trial, activate, borrow, use and refresh through a mock transport.

require __DIR__ . '/../src/Licensing.php';
require __DIR__ . '/../src/ErrorCodes.php';
require __DIR__ . '/../src/VirtualMachine.php';
require __DIR__ . '/../src/LicenseClient.php';

use LicenseRail\ErrorCodes;
use LicenseRail\License;
use LicenseRail\LicenseClient;
use LicenseRail\Licensing;
use LicenseRail\VirtualMachine;

$fail = 0;
$checks = 0;
$check = static function (bool $ok, string $what) use (&$fail, &$checks): void {
    $checks++;
    if (!$ok) {
        $fail++;
        echo "FAIL: $what\n";
    }
};

// ------------------------------------------------------------------ detection
$check(VirtualMachine::isVirtualHardware('VMware, Inc.', 'VMware7,1'), 'vmware');
$check(VirtualMachine::isVirtualHardware('innotek GmbH', 'VirtualBox'), 'virtualbox');
$check(VirtualMachine::isVirtualHardware('Microsoft Corporation', 'Virtual Machine'), 'hyper-v');
$check(!VirtualMachine::isVirtualHardware('Microsoft Corporation', 'Surface Laptop 5'), 'surface');
$check(!VirtualMachine::isVirtualHardware('Amazon EC2', 'm5.metal'), 'amazon: cloud vendor names don\'t count');
$check(!VirtualMachine::isVirtualHardware('Google', 'Google Compute Engine'), 'google: cloud vendor names don\'t count');
$check(!VirtualMachine::isVirtualHardware('DigitalOcean', 'Droplet') && !VirtualMachine::isVirtualHardware('Hetzner', 'vServer'), 'digitalocean/hetzner');
$check(VirtualMachine::isVirtualHardware('Amazon EC2', 'KVM'), 'amazon with a hypervisor name');
$check(!VirtualMachine::isVirtualHardware('Contoso', 'Virtual Machine'), 'virtual machine without microsoft');
$check(VirtualMachine::isVirtualHardware('microsoft corporation', 'VIRTUAL MACHINE'), 'hyper-v guest case-insensitive');
$check(!VirtualMachine::isVirtualHardware('Xenon Systems', 'Kvmax 3') && !VirtualMachine::isVirtualHardware('ACME', 'QEMUX'), 'whole words only');
$check(VirtualMachine::isVirtualHardware('BOCHS', 'bochs') && VirtualMachine::isVirtualHardware('FreeBSD', 'BHYVE'), 'bochs/bhyve');
$check(!VirtualMachine::isVirtualHardware('Dell Inc.', 'Precision 5570'), 'windows host with Hyper-V/VBS reports its own hardware');
$check(VirtualMachine::isVirtualHardware('Xen', 'HVM domU'), 'xen');
$check(VirtualMachine::isVirtualHardware('QEMU', 'Standard PC (Q35 + ICH9, 2009)'), 'qemu');
$check(!VirtualMachine::isVirtualHardware('Dell Inc.', 'OptiPlex 7090'), 'dell');
$check(!VirtualMachine::isVirtualHardware(null, null), 'nothing readable');
$cpuHost = "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu vme de pse tsc msr pae\n";
$cpuVm = "processor\t: 0\nflags\t\t: fpu vme de pse tsc hypervisor lahf_lm\n";
$check(!VirtualMachine::hasHypervisorFlag($cpuHost), 'cpuinfo host');
$check(VirtualMachine::hasHypervisorFlag($cpuVm), 'cpuinfo hypervisor');
$check(!VirtualMachine::hasHypervisorFlag("flags : fpu hypervisorx\n"), 'cpuinfo partial word');
$check(VirtualMachine::isContainer(true, null), 'dockerenv');
$check(VirtualMachine::isContainer(false, "12:memory:/docker/3f1a2b\n"), 'cgroup docker');
$check(VirtualMachine::isContainer(false, "1:name=systemd:/kubepods/burstable/pod1\n"), 'cgroup kubepods');
$check(!VirtualMachine::isContainer(false, "0::/init.scope\n"), 'cgroup host');
$check(VirtualMachine::fromLinux('QEMU', 'Standard PC (i440FX + PIIX, 1996)', $cpuHost, false, '0::/'), 'linux qemu');
$check(!VirtualMachine::fromLinux('Dell Inc.', 'OptiPlex 7090', $cpuHost, false, '0::/init.scope'), 'linux host');
$check(VirtualMachine::fromLinux(null, null, $cpuVm, false, null, '6.5.0-generic'), 'linux hypervisor flag only');
$check(VirtualMachine::isContainer(false, "0::/system.slice/containerd.service\n") && VirtualMachine::isContainer(false, "5:cpu:/lxc/web\n"), 'cgroup containerd/lxc');
$wsl = "5.15.153.1-microsoft-standard-WSL2\n";
$check(VirtualMachine::isWsl($wsl) && VirtualMachine::isWsl('4.4.0-19041-Microsoft') && !VirtualMachine::isWsl('6.5.0-generic'), 'wsl osrelease');
$check(!VirtualMachine::fromLinux('Microsoft Corporation', 'Virtual Machine', $cpuVm, false, '0::/', $wsl), 'wsl2: not virtual (hypervisor flag)');
$check(VirtualMachine::fromLinux(null, null, $cpuVm, true, "12:memory:/docker/1", $wsl), 'container on a wsl2 host (Docker Desktop): virtual');
$check(VirtualMachine::fromLinux(null, null, $cpuVm, false, '0::/docker/abc', $wsl), 'container on wsl2 by cgroup: virtual');
$check(VirtualMachine::fromLinux('Microsoft Corporation', 'Virtual Machine', $cpuHost, false, '0::/', '6.5.0-azure'), 'linux hyper-v guest');
$d1 = VirtualMachine::detect();
$check(($d1 === null || is_bool($d1)) && VirtualMachine::detect() === $d1, 'detect runs once and caches');

// ------------------------------------------------------------------ versions
$check(Licensing::compareVersions('1.10.2', '1.9') > 0, '1.10.2 > 1.9');
$check(Licensing::compareVersions('2.0', '2.0.0') === 0, '2.0 == 2.0.0');
$check(Licensing::compareVersions('v2.1', '2.1.0-beta') === 0, 'v2.1 == 2.1.0-beta');
$check(Licensing::compareVersions('2.0.1', '2.1') < 0, '2.0.1 < 2.1');
$check(Licensing::isVersion('3.4') && !Licensing::isVersion('beta') && !Licensing::isVersion('') && !Licensing::isVersion(null), 'isVersion');
$check(Licensing::appVersionAllowed(['maxAppVersion' => '2.0'], '2.0.0'), '2.0.0 allowed up to 2.0');
$check(!Licensing::appVersionAllowed(['maxAppVersion' => '2.0'], '2.0.1'), '2.0.1 not allowed up to 2.0');
$check(Licensing::appVersionAllowed(['maxAppVersion' => '2.0'], null), 'no app version: allowed');
$check(Licensing::appVersionAllowed([], '9.9'), 'no maxAppVersion: allowed');
$check(Licensing::compareVersions("1.0\n", "\t1.0 ") === 0 && Licensing::isVersion("\n2.0\r\n"), 'trims newlines and tabs');
$check(Licensing::isVersion("\u{00A0}\u{2007}\u{202F}\u{3000}\u{2028}1.0\u{2029}\u{0085}") && Licensing::compareVersions("\u{00A0}v1.2\u{00A0}", '1.2') === 0,
    'trims Unicode whitespace (NBSP, figure/narrow spaces, separators, NEL)');
$check(!Licensing::isVersion("\u{200B}1.0") && !Licensing::isVersion("\x001.0") && !Licensing::isVersion("\x1C1.0"), 'zero-width space, NUL and U+001C are not whitespace');
$check(Licensing::isVersion('1' . str_repeat("\u{00E9}", 49)) && !Licensing::isVersion('1' . str_repeat("\u{00E9}", 49) . 'x')
    && !Licensing::isVersion('1' . str_repeat("\u{1F600}", 25)) && Licensing::isVersion('1' . str_repeat("\u{1F600}", 24)), '50 UTF-16 code units, not bytes');
$check(Licensing::isVersion("1.0\xC2") && !Licensing::isVersion("\u{00A0}"), 'invalid UTF-8 still checked');
$check(!Licensing::isVersion("\u{FEFF}1.0"), 'U+FEFF is not whitespace (not trimmed)');
$check(Licensing::compareVersions('2.3000000000', '2.5') < 0 && Licensing::compareVersions('1.0.2147483647', '1.0.2147483646') > 0, 'int32 overflow part is 0');

// ------------------------------------------------------------------ signed tokens
$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
$pem = openssl_pkey_get_details($key)['key'];
$b64 = static fn(string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
$sign = static function (array $payload) use ($key, $b64): string {
    $body = $b64(json_encode($payload, JSON_UNESCAPED_SLASHES));
    openssl_sign($body, $der, $key, OPENSSL_ALGO_SHA256);
    // DER SEQUENCE { INTEGER r, INTEGER s } → r||s (32 bytes each)
    $i = 2;
    $int = static function () use ($der, &$i): string {
        $len = ord($der[$i + 1]);
        $v = substr($der, $i + 2, $len);
        $i += 2 + $len;
        return str_pad(ltrim($v, "\x00"), 32, "\x00", STR_PAD_LEFT);
    };
    $r = $int();
    $s = $int();
    return $body . '.' . $b64($r . $s);
};
$device = ['machineId' => 'm', 'diskId' => 'd', 'hostName' => 'h', 'boardId' => 'b', 'os' => 'linux'];
$payload = static function (array $extra) use ($device): array {
    $now = time();
    return array_merge(['licenseId' => '00000000-0000-0000-0000-000000000001', 'activationId' => '00000000-0000-0000-0000-000000000002',
        'licenseKey' => 'LR-TEST', 'product' => 'app', 'customer' => 'Acme', 'kind' => 'full', 'issuedAt' => gmdate('c', $now - 60),
        'refreshAfter' => gmdate('c', $now + 86400), 'offlineUntil' => gmdate('c', $now + 30 * 86400), 'fingerprint' => $device,
        'suspended' => false], $extra);
};
$now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
$seen = $now->modify('-30 seconds');
$otherHost = ['machineId' => 'm', 'diskId' => 'd', 'hostName' => 'x', 'boardId' => 'b', 'os' => 'linux'];
$verify = static fn(array $extra): ?array => Licensing::verifyToken($sign($payload($extra)), $pem);

$check(Licensing::evaluate($verify([]), 'app', $otherHost, $now, $seen) === 'Valid', 'default matching: one part changed');
$check(Licensing::evaluate($verify(['matching' => 'strict']), 'app', $otherHost, $now, $seen) === 'WrongMachine', 'strict matching: one part changed');
$check(Licensing::evaluate($verify(['matching' => 'strict']), 'app', $device, $now, $seen) === 'Valid', 'strict matching: same device');
$check(Licensing::evaluate($verify(['matching' => 'loose']), 'app', ['machineId' => 'z', 'diskId' => 'z', 'hostName' => 'h', 'boardId' => 'z', 'os' => 'linux'],
    $now, $seen) === 'Valid', 'loose matching');
$capped = $verify(['maxAppVersion' => '2.0']);
$check(Licensing::evaluate($capped, 'app', $device, $now, $seen, '2.1') === 'AppVersionNotAllowed', 'maxAppVersion: newer app');
$check(Licensing::evaluate($capped, 'app', $device, $now, $seen, '2.0.0') === 'Valid', 'maxAppVersion: same version');
$check(Licensing::evaluate($capped, 'app', $device, $now, $seen) === 'Valid', 'maxAppVersion: not given');
$expired = $verify(['expired' => true]);
$check(Licensing::evaluate($expired, 'app', $device, $now, $seen) === 'Valid', 'expired (maintain/allow) stays valid');
$check((new License($expired))->isExpired() && (new License($expired))->expiresAt() === null, 'expired exposed');
$graceEnd = gmdate('c', time() + 3 * 86400);
$grace = $verify(['graceUntil' => $graceEnd, 'expiresAt' => $graceEnd]);
$check(Licensing::evaluate($grace, 'app', $device, $now, $seen) === 'Valid', 'grace: valid');
$check(Licensing::evaluate($grace, 'app', $device, $now->modify('+4 days'), $seen) === 'Expired', 'grace: expired after');
$check((new License($grace))->isInGrace() && (new License($grace))->graceUntil() == new DateTimeImmutable($graceEnd), 'grace exposed');
$extra = new License($verify(['borrowedUntil' => $graceEnd, 'maxUses' => 10, 'uses' => 4, 'overage' => true, 'matching' => 'loose']));
$check($extra->borrowedUntil() == new DateTimeImmutable($graceEnd) && $extra->maxUses() === 10 && $extra->uses() === 4, 'borrowedUntil/maxUses/uses');
$check($extra->isOverage() && $extra->matching() === 'loose' && !$extra->isTrial(), 'overage/matching');
$realEnd = gmdate('c', time() - 10 * 86400);
$dated = $verify(['expired' => true, 'licenseExpiresAt' => $realEnd]);
$check((new License($dated))->licenseExpiresAt() == new DateTimeImmutable($realEnd) && (new License($dated))->expiresAt() === null
    && Licensing::evaluate($dated, 'app', $device, $now, $seen) === 'Valid', 'licenseExpiresAt exposed, never enforced');
$check((new License($verify([])))->licenseExpiresAt() === null, 'licenseExpiresAt absent = perpetual');

// ------------------------------------------------------------------ client through a mock transport
$calls = [];
$replies = [];
$transport = static function (string $url, string $json, int $timeout) use (&$calls, &$replies): ?array {
    $calls[] = ['url' => $url, 'body' => json_decode($json, true)];
    $r = array_shift($replies) ?? [500, '{"code":"error","message":"no reply"}'];
    return $r === 'offline' ? null : $r; // 'offline': the license server can't be reached
};
$last = static function () use (&$calls): array { return $calls[count($calls) - 1]; };
$isClientTime = static fn($v): bool => is_string($v) && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $v) === 1
    && abs(strtotime($v) - time()) < 120;
$dir = sys_get_temp_dir() . '/licenserail-rules-' . bin2hex(random_bytes(4));
$client = new LicenseClient(['serverUrl' => 'https://licensing.test/', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'appVersion' => '1.2.0', 'keyId' => 'key_1', 'virtualMachine' => true, 'storageDir' => $dir, 'fingerprint' => $device, 'transport' => $transport]);

$end = gmdate('c', time() + 14 * 86400);
$replies[] = [200, json_encode(['token' => $sign($payload(['licenseKey' => '', 'customer' => '', 'kind' => 'trial', 'trial' => true,
    'expiresAt' => $end, 'refreshAfter' => $end, 'offlineUntil' => $end]))])];
$t = $client->startTrial();
$check($t->success, 'startTrial succeeds: ' . $t->message);
$tb = $last()['body'];
$check($last()['url'] === 'https://licensing.test/api/client/v2/trial', 'trial url');
$check($tb['keyId'] === 'key_1' && $tb['product'] === 'app' && $tb['appVersion'] === '1.2.0' && is_array($tb['fingerprint']) && is_string($tb['machineName']),
    'trial body');
$check($tb['virtualMachine'] === true && $isClientTime($tb['clientTime']), 'trial virtualMachine/clientTime');
$check($client->license()?->isTrial() === true && $client->license()->kind() === 'trial', 'trial stored as kind trial');
$before = count($calls);
$refreshing = new LicenseClient(['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'refreshOnStartup' => true, 'storageDir' => $dir, 'fingerprint' => $device, 'transport' => $transport]);
$check($refreshing->check()->isValid() && count($calls) === $before, 'trial: check() is valid and never refreshes');
$check($client->borrow(2)->errorCode === ErrorCodes::BAD_REQUEST && count($calls) === $before, 'keyless trial: borrow is bad_request, no request');
$check($client->consume()->errorCode === ErrorCodes::BAD_REQUEST && count($calls) === $before, 'keyless trial: consume is bad_request, no request');
$check($client->returnBorrow()->errorCode === ErrorCodes::BORROW_NOT_ALLOWED && count($calls) === $before, 'keyless trial: returnBorrow, no request');
$replies[] = [403, '{"code":"invalid_token","message":"Not an activation."}'];
$client->refresh();
$check(count($calls) === $before && $client->license()?->isTrial() === true, 'keyless trial: refresh() sends nothing and keeps the trial');
$replies = [];
$replies[] = [403, '{"code":"virtual_machine_not_allowed","message":"No trials on virtual machines."}'];
$check($client->startTrial()->errorCode === ErrorCodes::VIRTUAL_MACHINE_NOT_ALLOWED, 'trial refusal surfaced');

$replies[] = [400, '{"code":"bad_request","message":"This is a floating license; check it out instead."}'];
$replies[] = [200, json_encode(['token' => $sign($payload(['floating' => true]))])];
$a = $client->activate('LR-TEST');
$check($a->success, 'activate floating succeeds: ' . $a->message);
foreach ([$calls[count($calls) - 2], $last()] as $k) {
    $check($k['body']['virtualMachine'] === true && $isClientTime($k['body']['clientTime']) && $k['body']['licenseKey'] === 'LR-TEST', $k['url'] . ' body');
    $check(($k['body']['publicKey'] ?? null) === preg_replace('/-----[^-]+-----|\s+/', '', $pem), $k['url'] . ' publicKey');
}
$check(str_ends_with($last()['url'], '/api/client/v2/floating/checkout'), 'checkout after activate');
// Text around the key that isn't UTF-8 (a comment saved in Windows-1254) must not break the request.
$commented = new LicenseClient(['serverUrl' => 'https://licensing.test/', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => "Anahtar: \xC7a\xF0atay\n" . $pem,
    'storageDir' => sys_get_temp_dir() . '/lr-commented-' . bin2hex(random_bytes(4)), 'fingerprint' => $device, 'transport' => $transport]);
$replies[] = [200, json_encode(['token' => $sign($payload([]))])];
$check($commented->activate('LR-TEST')->success && $last()['body']['publicKey'] === $k['body']['publicKey'], 'comment around the public key');

$replies[] = [200, json_encode(['token' => $sign($payload(['floating' => true]))])];
$client->refresh();
$check(str_ends_with($last()['url'], '/floating/heartbeat') && $isClientTime($last()['body']['clientTime']), 'heartbeat clientTime');
$replies[] = [403, '{"code":"clock_offset","message":"Wrong clock."}'];
$client->refresh();
$check($client->lastErrorCode === 'clock_offset' && $client->license() !== null, 'clock_offset keeps the license');

$until = gmdate('c', time() + 8 * 3600);
$replies[] = [200, json_encode(['token' => $sign($payload(['floating' => true, 'borrowedUntil' => $until]))])];
$b = $client->borrow(8);
$bb = $last()['body'];
$check($b->success && str_ends_with($last()['url'], '/api/client/v2/floating/borrow'), 'borrow url');
$check($bb['hours'] === 8 && $bb['appVersion'] === '1.2.0' && $isClientTime($bb['clientTime']) && is_string($bb['token']), 'borrow body');
$check($client->license()->borrowedUntil() == new DateTimeImmutable($until), 'borrowed token stored');
$replies[] = [400, '{"code":"borrow_not_allowed","message":"Up to 4 hours."}'];
$check($client->borrow(100)->errorCode === ErrorCodes::BORROW_NOT_ALLOWED && $client->license() !== null, 'borrow_not_allowed surfaced, license kept');
$n0 = count($calls);
$check($client->borrow(0)->errorCode === ErrorCodes::BAD_REQUEST && $client->borrow(-3)->errorCode === ErrorCodes::BAD_REQUEST && count($calls) === $n0,
    'borrow(hours < 1): bad_request, no request');
$check($client->consume(0)->errorCode === ErrorCodes::BAD_REQUEST && $client->consume(-1)->errorCode === ErrorCodes::BAD_REQUEST && count($calls) === $n0,
    'consume(count < 1): bad_request, no request');

$replies[] = [200, '{"uses":3,"maxUses":10}'];
$u = $client->consume(3);
$check($u->success && $u->uses === 3 && $u->maxUses === 10, 'consume result');
$check(str_ends_with($last()['url'], '/api/client/v2/use') && $last()['body']['count'] === 3 && is_string($last()['body']['token']), 'use body');
$replies[] = [403, '{"code":"use_limit_reached","message":"All uses of this license are used up."}'];
$full = $client->consume();
$check(!$full->success && $full->errorCode === ErrorCodes::USE_LIMIT_REACHED && $last()['body']['count'] === 1 && $client->license() !== null,
    'use_limit_reached surfaced, license kept');

// returnBorrow = release of the floating seat; revoking codes from use/borrow remove the license.
$replies[] = [204, ''];
$check($client->returnBorrow()->success && str_ends_with($last()['url'], '/api/client/v2/floating/release') && $client->license() === null,
    'returnBorrow releases the floating seat');
$replies[] = [200, json_encode(['token' => $sign($payload(['floating' => true]))])];
$client->activate('LR-TEST');
$replies[] = [403, '{"code":"license_revoked","message":"Revoked."}'];
$check($client->consume()->errorCode === ErrorCodes::LICENSE_REVOKED && $client->license() === null, 'consume: a revoking code removes the license');
$replies[] = [200, json_encode(['token' => $sign($payload(['floating' => true]))])];
$client->activate('LR-TEST');
$replies[] = [403, '{"code":"license_suspended","message":"Suspended."}'];
$check($client->borrow(2)->errorCode === ErrorCodes::LICENSE_SUSPENDED && $client->license() !== null, 'borrow: a suspension keeps the license (it is temporary)');

$dir2 = $dir . '-2';
$off = new LicenseClient(['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'detectVirtualMachine' => false, 'storageDir' => $dir2, 'fingerprint' => $device, 'transport' => $transport]);
$replies[] = [200, json_encode(['token' => $sign($payload([]))])];
$check($off->activate('LR-TEST')->success && !array_key_exists('virtualMachine', $last()['body']) && $off->virtualMachine() === null, 'detection off');
$replies[] = [200, json_encode(['token' => $sign($payload([]))])];
$off->refresh(['clock_rollback']);
$check(str_ends_with($last()['url'], '/api/client/v2/refresh') && $isClientTime($last()['body']['clientTime']), 'refresh clientTime');
$replies[] = [403, '{"code":"device_banned","message":"This device may not use the license."}'];
$banned = $off->activate('LR-TEST');
$check(!$banned->success && $banned->errorCode === ErrorCodes::DEVICE_BANNED && $off->license() !== null, 'device_banned surfaced');
$check(ErrorCodes::message('seat_cooling_down') !== null && ErrorCodes::message('license_locked') !== null, 'default messages');

// sendMachineName off: no host name in activate and trial bodies; a name the app passes is still sent.
$dirNames = $dir . '-names';
$unnamed = static fn() => new LicenseClient(['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'keyId' => 'key_1', 'sendMachineName' => false, 'storageDir' => $dirNames, 'fingerprint' => $device, 'transport' => $transport]);
$trialToken = [200, json_encode(['token' => $sign($payload(['licenseKey' => '', 'customer' => '', 'kind' => 'trial', 'trial' => true,
    'expiresAt' => $end, 'refreshAfter' => $end, 'offlineUntil' => $end]))])];
$replies[] = [200, json_encode(['token' => $sign($payload([]))])];
$check($unnamed()->activate('LR-TEST')->success && !array_key_exists('machineName', $last()['body']), 'sendMachineName off: no machineName in activate');
$replies[] = $trialToken;
$check($unnamed()->startTrial()->success && !array_key_exists('machineName', $last()['body']), 'sendMachineName off: no machineName in trial');
$replies[] = [200, json_encode(['token' => $sign($payload([]))])];
$unnamed()->activate('LR-TEST', 'Front desk');
$check(($last()['body']['machineName'] ?? null) === 'Front desk', 'sendMachineName off: an app-given name is sent in activate');
$replies[] = $trialToken;
$unnamed()->startTrial('Front desk');
$check(($last()['body']['machineName'] ?? null) === 'Front desk', 'sendMachineName off: an app-given name is sent in trial');
// The site fingerprint never reads disk or board ids: always the placeholder.
$site = new LicenseClient(['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'siteUrl' => 'https://www.example.com', 'storageDir' => $dirNames, 'transport' => $transport]);
$replies[] = [200, json_encode(['token' => $sign($payload([]))])];
$site->activate('LR-TEST');
$fpSent = $last()['body']['fingerprint'];
$check($fpSent['diskId'] === Licensing::UNAVAILABLE && $fpSent['boardId'] === Licensing::UNAVAILABLE && $fpSent['hostName'] !== Licensing::UNAVAILABLE,
    'site fingerprint: disk and board are the placeholder');

// Server-side SDK: virtual machine detection is off unless the vendor turns it on.
$dir3 = $dir . '-3';
$k = new LicenseClient(['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'refreshOnStartup' => true, 'storageDir' => $dir3, 'fingerprint' => $device, 'transport' => $transport]);
$check($k->virtualMachine() === null, 'detection off by default');
$check($k->borrow(2)->errorCode === ErrorCodes::NO_LICENSE && $k->consume()->errorCode === ErrorCodes::NO_LICENSE, 'no license: no_license');

// A keyed license of kind "trial" (no trial flag) is an ordinary license: it refreshes and deactivates on the server.
$replies[] = [200, json_encode(['token' => $sign($payload(['kind' => 'trial']))])];
$ka = $k->activate('LR-TRIAL');
$check($ka->success && !array_key_exists('virtualMachine', $last()['body']) && !$k->license()->isTrial() && $k->license()->kind() === 'trial',
    'keyed trial: activated, not a keyless trial');
$replies[] = [200, json_encode(['token' => $sign($payload(['kind' => 'trial']))])];
$n = count($calls);
$check($k->check()->isValid() && count($calls) === $n + 1 && str_ends_with($last()['url'], '/api/client/v2/refresh'), 'keyed trial: check() refreshes');
$replies[] = [403, '{"code":"license_suspended","message":"Suspended."}'];
$k->refresh();
$check(str_ends_with($last()['url'], '/api/client/v2/refresh') && $k->license() !== null, 'keyed trial: refresh picks up a suspension and keeps the license');
$replies[] = [200, json_encode(['token' => $sign($payload(['kind' => 'trial']))])];
$k->activate('LR-TRIAL');
$replies[] = [204, ''];
$n = count($calls);
$check($k->deactivate()->success && count($calls) === $n + 1 && str_ends_with($last()['url'], '/api/client/v2/deactivate') && $k->license() === null,
    'keyed trial: deactivate frees the seat on the server');
$replies[] = [200, json_encode(['token' => $sign($payload(['kind' => 'trial', 'trial' => true]))])];
$k->activate('LR-TRIAL');
$n = count($calls);
$check($k->check()->isValid() && count($calls) === $n, 'keyless trial: check() never refreshes');
$check($k->deactivate()->success && count($calls) === $n && $k->license() === null, 'keyless trial: deactivate is local');
$replies[] = [200, json_encode(['token' => $sign($payload([]))])];
$k->activate('LR-TEST');
$n = count($calls);
$check($k->returnBorrow()->errorCode === ErrorCodes::BORROW_NOT_ALLOWED && count($calls) === $n && $k->license() !== null,
    'returnBorrow on a node-locked license: borrow_not_allowed, no request');

// When rule: never in the constructor; the first activation, checkout or trial runs the probe (a few file reads, no child process).
$probed = new ReflectionProperty(VirtualMachine::class, 'probed');
$probed->setValue(null, false);
$dir4 = sys_get_temp_dir() . '/licenserail-rules-' . bin2hex(random_bytes(4));
$v = new LicenseClient(['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'appVersion' => '1.2.0', 'detectVirtualMachine' => true, 'storageDir' => $dir4, 'fingerprint' => $device, 'transport' => $transport]);
$check($probed->getValue() === false, 'detection: not run in the constructor');
$replies[] = [200, json_encode(['token' => $sign($payload(['maxAppVersion' => '1.1']))])];
$v->activate('LR-TEST');
$check($probed->getValue() === true && ($last()['body']['virtualMachine'] ?? null) === VirtualMachine::detect(), 'detection: run by the first activation');

// T-S1: an app updated past a maintain license's cap refreshes online at once, not only when refreshAfter is due.
$check($v->evaluateLocal()->status === 'AppVersionNotAllowed', 'maxAppVersion below the app: AppVersionNotAllowed offline');
$replies[] = [200, json_encode(['token' => $sign($payload(['maxAppVersion' => '1.2.0']))])];
$n = count($calls);
$check($v->check()->isValid() && count($calls) === $n + 1 && str_ends_with($last()['url'], '/api/client/v2/refresh'),
    'AppVersionNotAllowed: check() refreshes at once and gets the new cap');

// license_expired keeps the license (the server doesn't deactivate the site): Expired, refreshed again on the next check() (a
// new request: a new client), and a renewal is picked up without the key.
$dir6 = sys_get_temp_dir() . '/licenserail-rules-' . bin2hex(random_bytes(4));
$clockNow = time();
$request = static function () use ($pem, $dir6, $device, $transport, &$clockNow): LicenseClient {
    return new LicenseClient(['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
        'storageDir' => $dir6, 'fingerprint' => $device, 'transport' => $transport, 'clock' => static function () use (&$clockNow): int { return $clockNow; }]);
};
$past = gmdate('c', time() - 3600);
$expiredReply = [403, '{"code":"license_expired","message":"The license has expired."}'];
$x = $request();
$replies = [[200, json_encode(['token' => $sign($payload(['expiresAt' => $past, 'refreshAfter' => $past]))])]];
$x->activate('LR-TEST');
$replies = [$expiredReply];
$n = count($calls);
$xr = $request()->check();
$check(count($calls) === $n + 1 && str_ends_with($last()['url'], '/api/client/v2/refresh'), 'license_expired: an expired token is still refreshed');
$check($xr->status === 'Expired' && $xr->license !== null && $x->license() !== null, 'license_expired: the license is kept, Expired');
// Within the hour a new page load doesn't ask again (it would wait on the server every time); after it, the renewal is picked up.
$check($request()->check()->status === 'Expired' && count($calls) === $n + 1, 'license_expired: no server call within the hour');
$clockNow += LicenseClient::EXPIRED_RETRY_SECONDS;
$replies = [[200, json_encode(['token' => $sign($payload([]))])]];
$check($request()->check()->isValid() && count($calls) === $n + 2, 'license_expired: the renewal is picked up after the hour');
// A token still valid offline: the server's license_expired is reported, and every later check() asks again.
$replies = [[200, json_encode(['token' => $sign($payload(['refreshAfter' => $past]))])], $expiredReply];
$x = $request();
$x->refresh();
$xr = $x->check();
$check($xr->status === 'Expired' && $x->evaluateLocal()->status === 'Expired' && $x->lastErrorCode === ErrorCodes::LICENSE_EXPIRED
    && $x->lastServerMessage === 'The license has expired.' && $x->license() !== null, 'license_expired on a locally valid token: Expired, kept');
$n = count($calls);
$check($x->check()->status === 'Expired' && count($calls) === $n, 'license_expired: check() waits an hour');
$check($request()->check()->status === 'Expired' && count($calls) === $n, 'license_expired: a new request waits too');
$clockNow += LicenseClient::EXPIRED_RETRY_SECONDS;
$replies = [$expiredReply];
$check($request()->check()->status === 'Expired' && count($calls) === $n + 1, 'license_expired: asks again after the hour');
$replies = [$expiredReply];
$check($x->consume()->errorCode === ErrorCodes::LICENSE_EXPIRED && $x->license() !== null && $x->evaluateLocal()->status === 'Expired',
    'consume: license_expired keeps the license');
$clockNow += LicenseClient::EXPIRED_RETRY_SECONDS;
$replies = [[200, json_encode(['token' => $sign($payload([]))])]];
$check($x->check()->isValid(), 'license_expired: valid again after a renewal');

// ------------------------------------------------------------------ error codes and their fallback messages
$messages = json_decode(file_get_contents(__DIR__ . '/../../test-vectors/error-messages.json'), true);
$constants = (new ReflectionClass(ErrorCodes::class))->getConstants();
$expected = $messages['serverCodes'] + $messages['clientCodes'];
$table = ErrorCodes::MESSAGES;
ksort($table);
ksort($expected);
$check($table === $expected, 'the message table is exactly test-vectors/error-messages.json');
foreach ($messages['serverCodes'] as $code => $text) {
    $check(in_array($code, $constants, true), "constant for $code");
    $check(ErrorCodes::message($code) === $text && ErrorCodes::messageOr($code, null) === $text && ErrorCodes::messageOr($code, '') === $text,
        "fallback message for $code");
    $check(ErrorCodes::messageOr($code, 'From the server.') === 'From the server.', "server message wins for $code");
}
$check(ErrorCodes::message('no_such_code') === null && ErrorCodes::messageOr('no_such_code', null) === $messages['unknownMessage']
    && ErrorCodes::messageOr(null, null) === $messages['unknownMessage'], 'unknown code: Server error.');

$dir5 = sys_get_temp_dir() . '/licenserail-rules-' . bin2hex(random_bytes(4));
$e = new LicenseClient(['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'storageDir' => $dir5, 'fingerprint' => $device, 'transport' => $transport]);
$replies = [[429, '{"code":"rate_limited"}', ['Retry-After' => '30']]];
$r = $e->activate('KEY-1');
$check(!$r->success && $r->errorCode === 'rate_limited' && $r->message === $messages['serverCodes']['rate_limited'] && $r->retryAfterSeconds === 30,
    '429 without a message: fallback text and Retry-After');
$replies = [[409, '{"code":"license_in_use","message":"In use on PC-1."}']];
$r = $e->activate('KEY-1');
$check($r->errorCode === 'license_in_use' && $r->message === 'In use on PC-1.' && $r->retryAfterSeconds === null, 'server message wins, no Retry-After');
$replies = [[403, '{"code":"host_user_limit_exceeded"}']];
$check($e->activate('KEY-1')->message === $messages['serverCodes']['host_user_limit_exceeded'], 'host_user_limit_exceeded fallback');
$replies = [[502, '']];
$r = $e->activate('KEY-1');
$check(!$r->success && $r->message === $messages['unknownMessage'], 'empty error body: Server error.');

// lastErrorCode: 'network' after a check() whose refresh couldn't reach the server (the result is unchanged), null after a success.
$dir7 = sys_get_temp_dir() . '/licenserail-rules-' . bin2hex(random_bytes(4));
$net = new LicenseClient(['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'refreshOnStartup' => true, 'storageDir' => $dir7, 'fingerprint' => $device, 'transport' => $transport]);
$replies = [[200, json_encode(['token' => $sign($payload([]))])]];
$net->activate('KEY-1');
$replies = ['offline'];
$check($net->check()->isValid() && $net->lastErrorCode === 'network', "check() offline: still valid, lastErrorCode 'network'");
$replies = [[200, json_encode(['token' => $sign($payload([]))])]];
$check($net->check()->isValid() && $net->lastErrorCode === null, 'a successful refresh clears lastErrorCode');

// A suspension comes as a signed token, not an error: it is named, and cleared when the license is resumed.
$replies = [[200, json_encode(['token' => $sign($payload(['suspended' => true]))])]];
$net->refresh();
$check($net->evaluateLocal()->status === 'Suspended' && $net->lastErrorCode === ErrorCodes::LICENSE_SUSPENDED
    && $net->lastServerMessage === ErrorCodes::message(ErrorCodes::LICENSE_SUSPENDED), 'a suspension sets lastErrorCode and lastServerMessage');
$replies = [[200, json_encode(['token' => $sign($payload([]))])]];
$net->refresh();
$check($net->evaluateLocal()->isValid() && $net->lastErrorCode === null && $net->lastServerMessage === null, 'a resumed license clears both');

// The test-license warning: error_log, once per process, off with suppressTestLicenseWarning.
$dir8 = sys_get_temp_dir() . '/licenserail-rules-' . bin2hex(random_bytes(4));
$logFile = $dir8 . '-error.log';
$previousLog = ini_set('error_log', $logFile);
$testOptions = ['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => 'app', 'publicKeyPem' => $pem,
    'storageDir' => $dir8, 'fingerprint' => $device, 'transport' => $transport];
$quiet = new LicenseClient($testOptions + ['suppressTestLicenseWarning' => true]);
$replies = [[200, json_encode(['token' => $sign($payload(['test' => true]))])]];
$quiet->activate('KEY-1');
$quiet->check();
$check(!is_file($logFile) || trim((string) file_get_contents($logFile)) === '', 'suppressTestLicenseWarning: no warning');
$loud = new LicenseClient($testOptions);
$loud->check();
(new LicenseClient($testOptions))->check();
$logged = is_file($logFile) ? (string) file_get_contents($logFile) : '';
$check(substr_count($logged, '[licenserail] Test license: not for production use.') === 1, 'test license: error_log once per process');
ini_set('error_log', $previousLog === false ? '' : $previousLog);
@unlink($logFile);

foreach ([$dir, $dir2, $dir3, $dir4, $dir5, $dir6, $dir7, $dir8, $dirNames] as $d) {
    array_map('unlink', glob("$d/*") ?: []);
    @rmdir($d);
}

echo $fail === 0 ? "All $checks rule checks passed.\n" : "$fail of $checks rule check(s) failed.\n";
exit($fail === 0 ? 0 : 1);
