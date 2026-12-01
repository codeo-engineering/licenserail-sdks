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
$check(VirtualMachine::isVirtualHardware('Amazon EC2', 'm5.large'), 'amazon');
$check(VirtualMachine::isVirtualHardware('Google', 'Google Compute Engine'), 'google');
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
$check(VirtualMachine::fromLinux(null, null, $cpuVm, false, null), 'linux hypervisor flag only');
$check(is_bool(VirtualMachine::detect()), 'detect runs');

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

// ------------------------------------------------------------------ client through a mock transport
$calls = [];
$replies = [];
$transport = static function (string $url, string $json, int $timeout) use (&$calls, &$replies): ?array {
    $calls[] = ['url' => $url, 'body' => json_decode($json, true)];
    return array_shift($replies) ?? [500, '{"code":"error","message":"no reply"}'];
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
$check($client->borrow(2)->errorCode === ErrorCodes::BORROW_NOT_ALLOWED && count($calls) === $before, 'borrow needs a floating license');
$replies[] = [403, '{"code":"virtual_machine_not_allowed","message":"No trials on virtual machines."}'];
$check($client->startTrial()->errorCode === ErrorCodes::VIRTUAL_MACHINE_NOT_ALLOWED, 'trial refusal surfaced');

$replies[] = [400, '{"code":"bad_request","message":"This is a floating license; check it out instead."}'];
$replies[] = [200, json_encode(['token' => $sign($payload(['floating' => true]))])];
$a = $client->activate('LR-TEST');
$check($a->success, 'activate floating succeeds: ' . $a->message);
foreach ([$calls[count($calls) - 2], $last()] as $k) {
    $check($k['body']['virtualMachine'] === true && $isClientTime($k['body']['clientTime']) && $k['body']['licenseKey'] === 'LR-TEST', $k['url'] . ' body');
}
$check(str_ends_with($last()['url'], '/api/client/v2/floating/checkout'), 'checkout after activate');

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

$replies[] = [200, '{"uses":3,"maxUses":10}'];
$u = $client->consume(3);
$check($u->success && $u->uses === 3 && $u->maxUses === 10, 'consume result');
$check(str_ends_with($last()['url'], '/api/client/v2/use') && $last()['body']['count'] === 3 && is_string($last()['body']['token']), 'use body');
$replies[] = [403, '{"code":"use_limit_reached","message":"All uses of this license are used up."}'];
$full = $client->consume();
$check(!$full->success && $full->errorCode === ErrorCodes::USE_LIMIT_REACHED && $last()['body']['count'] === 1, 'use_limit_reached surfaced');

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

foreach ([$dir, $dir2] as $d) {
    array_map('unlink', glob("$d/*") ?: []);
    @rmdir($d);
}

echo $fail === 0 ? "All $checks rule checks passed.\n" : "$fail of $checks rule check(s) failed.\n";
exit($fail === 0 ? 0 : 1);
