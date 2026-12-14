<?php

declare(strict_types=1);

// File storage outside WordPress (26007-312): files only this user can read, the default folder in the shared temp folder used
// only when it is this user's own, a link planted under a file's name replaced rather than followed, and files from the old
// shared default folder moved (keeping the install id). POSIX only; run as root in CI's container to set another owner.

require __DIR__ . '/../src/Licensing.php';
require __DIR__ . '/../src/ErrorCodes.php';
require __DIR__ . '/../src/VirtualMachine.php';
require __DIR__ . '/../src/LicenseClient.php';

use LicenseRail\LicenseClient;

if (DIRECTORY_SEPARATOR === '\\') {
    echo "Skipped on Windows.\n";
    exit(0);
}

$fail = 0;
$checks = 0;
$check = static function (bool $ok, string $what) use (&$fail, &$checks): void {
    $checks++;
    if (!$ok) {
        $fail++;
        echo "FAIL: $what\n";
    }
};
$mode = static fn(string $p): int => fileperms($p) & 0777;
$call = static function (LicenseClient $c, string $method, mixed ...$args): mixed {
    $m = new ReflectionMethod($c, $method);
    return $m->invoke($c, ...$args);
};
$transport = static fn(string $url, string $json, int $timeout): ?array => [403, '{"code":"license_not_found","message":"No such license."}'];
$uid = function_exists('posix_geteuid') ? posix_geteuid() : getmyuid();
umask(022);

// ------------------------------------------------------------------ the default folder: per user, 0700, files 0600
$product = 'app' . bin2hex(random_bytes(4));
$options = ['serverUrl' => 'https://licensing.test', 'vendor' => 'ten_x', 'product' => $product, 'publicKeyPem' => 'unused', 'transport' => $transport];
$client = new LicenseClient($options);
$dir = sys_get_temp_dir() . "/licenserail-$uid/$product";
$call($client, 'write', 'license.lic', 'TOKEN');
$check(is_file("$dir/license.lic") && $mode($dir) === 0700 && $mode("$dir/license.lic") === 0600, 'folder 0700, file 0600 despite umask 022');
$check($call($client, 'read', 'license.lic') === 'TOKEN', 'read back');
$check(count(glob("$dir/*.tmp")) === 0, 'no temporary file left');

// A link planted under the file's name is replaced, and what it pointed to is left alone.
$scratch = tempnam(sys_get_temp_dir(), 'scratch');
file_put_contents($scratch, 'UNTOUCHED');
unlink("$dir/license.lic");
symlink($scratch, "$dir/license.lic");
$call($client, 'write', 'license.lic', 'NEW');
$check(!is_link("$dir/license.lic") && file_get_contents($scratch) === 'UNTOUCHED', 'a planted link is replaced, not followed');
// An existing file with a wider mode is replaced by a 0600 one.
chmod("$dir/license.lic", 0644);
$call($client, 'write', 'license.lic', 'AGAIN');
$check($mode("$dir/license.lic") === 0600, 'a file left 0644 becomes 0600');

// ------------------------------------------------------------------ a default folder someone else made first is not used
if ($uid === 0) {
    $product = 'app' . bin2hex(random_bytes(4));
    $foreign = sys_get_temp_dir() . "/licenserail-$uid/$product";
    mkdir($foreign, 0777);
    chmod($foreign, 0777);
    chown($foreign, 4321);
    file_put_contents("$foreign/license.lic", 'PLANTED');
    $client = new LicenseClient(['product' => $product] + $options);
    $check($call($client, 'read', 'license.lic') === null, "a file in another user's folder is not read");
    $threw = false;
    try {
        $call($client, 'write', 'license.lic', 'TOKEN');
    } catch (RuntimeException) {
        $threw = true;
    }
    $check($threw && file_get_contents("$foreign/license.lic") === 'PLANTED', "nothing is written to another user's folder");
    // A check() or a refused save doesn't throw: the app gets a result saying to pass storageDir.
    $check($client->check() !== null, 'check() with an unusable folder does not throw');
    $saved = $call($client, 'saveIfValid', 'not-a-token');
    $check($saved === false, 'an invalid token is not saved');
} else {
    echo "Not root: the other-owner checks are skipped.\n";
}

// ------------------------------------------------------------------ files in the old shared default folder are moved
$product = 'app' . bin2hex(random_bytes(4));
$old = sys_get_temp_dir() . "/licenserail/$product";
@mkdir(sys_get_temp_dir() . '/licenserail', 0700);
if (fileowner(sys_get_temp_dir() . '/licenserail') === $uid) {
    mkdir($old, 0700);
    file_put_contents("$old/install.id", 'legacy-install');
    $client = new LicenseClient(['product' => $product] + $options);
    $new = sys_get_temp_dir() . "/licenserail-$uid/$product";
    $check(trim((string) @file_get_contents("$new/install.id")) === 'legacy-install' && !file_exists("$old/install.id"), 'install id moved from the old folder');
} else {
    echo "The old shared folder is another user's: the move check is skipped.\n";
}

echo $fail === 0 ? "All $checks storage checks passed.\n" : "$fail of $checks storage checks failed.\n";
exit($fail === 0 ? 0 : 1);
