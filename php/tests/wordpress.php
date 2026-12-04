<?php

declare(strict_types=1);

// WordPress storage: the license lives in options, never in wp-content/uploads (which web servers often serve), and files left there
// by SDK 0.1.7 and older are moved into options and deleted, keeping the install id so the site stays the same device.
// Runs on its own because it defines WordPress functions.

require __DIR__ . '/../src/Licensing.php';
require __DIR__ . '/../src/ErrorCodes.php';
require __DIR__ . '/../src/VirtualMachine.php';
require __DIR__ . '/../src/LicenseClient.php';

use LicenseRail\LicenseClient;
use LicenseRail\Licensing;

$GLOBALS['wp_options'] = [];
$GLOBALS['wp_uploads'] = sys_get_temp_dir() . '/licenserail-wp-' . bin2hex(random_bytes(4));
function get_option(string $name, mixed $default = false): mixed { return $GLOBALS['wp_options'][$name] ?? $default; }
function update_option(string $name, mixed $value, ?bool $autoload = null): bool { $GLOBALS['wp_options'][$name] = $value; return true; }
function delete_option(string $name): bool { unset($GLOBALS['wp_options'][$name]); return true; }
function wp_upload_dir(): array { return ['basedir' => $GLOBALS['wp_uploads']]; }
function wp_salt(string $scheme = 'auth'): string { return 'salt-' . $scheme; }
function home_url(): string { return 'https://www.example.com'; }

$fail = 0;
$checks = 0;
$check = static function (bool $ok, string $what) use (&$fail, &$checks): void {
    $checks++;
    if (!$ok) {
        $fail++;
        echo "FAIL: $what\n";
    }
};

$bodies = [];
$transport = static function (string $url, string $json, int $timeout) use (&$bodies): ?array {
    $bodies[] = json_decode($json, true);
    return [403, '{"code":"license_not_found","message":"No such license."}'];
};
$options = ['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_X', 'product' => 'app', 'publicKeyPem' => 'unused', 'transport' => $transport];

// ------------------------------------------------------------------ old files in uploads are moved
$old = $GLOBALS['wp_uploads'] . '/licenserail/app';
mkdir($old, 0777, true);
file_put_contents("$old/install.id", "legacy-install\n");
file_put_contents("$old/license.lic", 'TOKEN');
file_put_contents("$old/license.seen", 'SEEN');
$client = new LicenseClient($options);
$o = $GLOBALS['wp_options'];
$check(($o['licenserail_ten_x_app_install_id'] ?? null) === 'legacy-install', 'install id moved into options');
$check(($o['licenserail_ten_x_app_license_lic'] ?? null) === 'TOKEN' && ($o['licenserail_ten_x_app_license_seen'] ?? null) === 'SEEN',
    'license and history moved into options');
$check(!is_dir($old) && !is_dir($GLOBALS['wp_uploads'] . '/licenserail'), 'old files and folders deleted');
$client->activate('LR-TEST');
$check(($bodies[0]['fingerprint']['machineId'] ?? null) === Licensing::hashComponent('ten_X', 'app', 'machine', 'legacy-install'),
    'the moved install id keeps the same device identity');
$check(($bodies[0]['fingerprint']['hostName'] ?? null) === Licensing::hashComponent('ten_X', 'app', 'host', 'example.com'), 'site host');

// ------------------------------------------------------------------ a new site writes nothing to uploads
$GLOBALS['wp_options'] = [];
$fresh = new LicenseClient($options);
$check(($GLOBALS['wp_options']['licenserail_ten_x_app_install_id'] ?? null) === hash('sha256', 'salt-authexample.com'),
    'new install id derived from the salt and kept in options');
$check(!is_dir($GLOBALS['wp_uploads'] . '/licenserail'), 'nothing written to uploads');
$check($fresh->license() === null, 'no license yet');

// ------------------------------------------------------------------ storageDir still means files
$dir = sys_get_temp_dir() . '/licenserail-wpdir-' . bin2hex(random_bytes(4));
$GLOBALS['wp_options'] = [];
new LicenseClient($options + ['storageDir' => $dir]);
$check(is_file("$dir/install.id") && $GLOBALS['wp_options'] === [], 'storageDir given: files, no options');

array_map('unlink', glob("$dir/*") ?: []);
@rmdir($dir);
@rmdir($GLOBALS['wp_uploads']);

echo $fail === 0 ? "All $checks WordPress checks passed.\n" : "$fail of $checks WordPress check(s) failed.\n";
exit($fail === 0 ? 0 : 1);
