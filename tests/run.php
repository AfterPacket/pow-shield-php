<?php
declare(strict_types=1);

/**
 * pow-shield test runner (plain PHP CLI, no dependencies).
 *
 *   php tests/run.php                      everything
 *   php tests/run.php --suite=unit         unit tests only
 *   php tests/run.php --suite=integration  localhost integration tests only
 *   php tests/run.php --filter=replay      only tests whose name contains "replay"
 *   php tests/run.php --full-tiers         also solve a REAL tier-3 (24-bit) challenge
 *
 * All network traffic goes to 127.0.0.1 only (tests/lib/Loopback.php refuses anything else).
 */
if (PHP_SAPI !== 'cli') {
    exit("CLI only\n");
}
error_reporting(E_ALL);
set_error_handler(static function (int $no, string $str, string $file, int $line): bool {
    if (!(error_reporting() & $no)) {
        return false;           // honour the @ operator
    }
    throw new ErrorException($str, 0, $no, $file, $line);
});
define('AB_GATE_NO_RUN', 1);

$root = dirname(__DIR__);
require $root . '/__ab/lib/bootstrap.php';
require __DIR__ . '/lib/T.php';
require __DIR__ . '/lib/Http.php';
require __DIR__ . '/lib/Server.php';
require __DIR__ . '/lib/Tools.php';

$opts = getopt('', ['suite::', 'filter::', 'full-tiers']);
$suite = (string)($opts['suite'] ?? 'all');
$filter = isset($opts['filter']) ? (string)$opts['filter'] : null;
define('AB_TEST_FULL_TIERS', isset($opts['full-tiers']));

T::$secret = bin2hex(random_bytes(32));       // fresh random secret every run; nothing is committed

echo "pow-shield tests  (PHP " . PHP_VERSION . ", suite=$suite)\n\n";
if ($suite === 'all' || $suite === 'unit') {
    foreach (glob(__DIR__ . '/unit/*Test.php') ?: [] as $f) {
        require $f;
    }
}
if ($suite === 'all' || $suite === 'integration') {
    foreach (glob(__DIR__ . '/integration/*Test.php') ?: [] as $f) {
        require $f;
    }
}
exit(T::run($filter));
