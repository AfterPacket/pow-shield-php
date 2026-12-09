#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Keeps the product version in sync everywhere it is printed.
 *
 *   php scripts/set-version.php --check          verify every location equals ./VERSION (exit 1 on drift)
 *   php scripts/set-version.php 3.1.0            write the new version into VERSION and every location
 *   php scripts/set-version.php --list           show the locations
 *
 * It never creates tags or releases; add the CHANGELOG heading `## [X.Y.Z] - date` yourself.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
$root = dirname(__DIR__);

/** file => [regex with ONE capture group around the version, badge-escape?] */
$locations = [
    '__ab/lib/Version.php'      => ['/const VERSION = \'([^\']+)\'/', false],
    '__ab/gate.php'             => ['/@version\s+(\S+)/', false],
    '__ab/pow.php'              => ['/@version\s+(\S+)/', false],
    '__ab/pow-verify.php'       => ['/@version\s+(\S+)/', false],
    '__ab/pow-check.php'        => ['/@version\s+(\S+)/', false],
    '__ab/pow_tier.php'         => ['/@version\s+(\S+)/', false],
    '__ab/action.php'           => ['/@version\s+(\S+)/', false],
    '__ab/action.js'            => ['/@version\s+(\S+)/', false],
    '__ab/beacon.php'           => ['/@version\s+(\S+)/', false],
    '__ab/honeypot.php'         => ['/@version\s+(\S+)/', false],
    'examples/login.php'        => ['/@version\s+(\S+)/', false],
    '__ab/solver.js'            => ['/@version\s+(\S+)/', false],
    'scripts/ab-cli.php'        => ['/@version\s+(\S+)/', false],
    'install.sh'                => ['/^# Version:\s*(\S+)/m', false],
    'uninstall.sh'              => ['/^# Version:\s*(\S+)/m', false],
    'README.md'                 => ['/badge\/version-([0-9A-Za-z.\-]+?)-orange/', true],
    'apache/sites-available/example.com.conf.example' => ['/pow-shield-php v(\S+)/', false],
    'nginx/sites-available/example.com.conf.example'  => ['/pow-shield-php v(\S+)/', false],
];

$version = trim((string)@file_get_contents($root . '/VERSION'));
$mode = $argv[1] ?? '--check';

if ($mode === '--list') {
    foreach (array_keys($locations) as $f) {
        echo $f, "\n";
    }
    exit(0);
}

$semver = '/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$/';
$bad = 0;

if ($mode === '--check') {
    if (!preg_match($semver, $version)) {
        fwrite(STDERR, "VERSION is not semantic: '$version'\n");
        exit(1);
    }
    foreach ($locations as $f => [$re, $badge]) {
        $s = (string)@file_get_contents($root . '/' . $f);
        if (!preg_match($re, $s, $m)) {
            fwrite(STDERR, "MISSING  $f (no version marker)\n");
            $bad++;
            continue;
        }
        $found = $badge ? str_replace('--', '-', $m[1]) : $m[1];
        if ($found !== $version) {
            fwrite(STDERR, "DRIFT    $f has $found, VERSION is $version\n");
            $bad++;
        }
    }
    $cl = (string)@file_get_contents($root . '/CHANGELOG.md');
    if (strpos($cl, '## [' . $version . ']') === false) {
        fwrite(STDERR, "CHANGELOG.md has no heading '## [$version]'\n");
        $bad++;
    }
    echo $bad === 0 ? "version $version is consistent in " . count($locations) . " locations + CHANGELOG\n" : '';
    exit($bad === 0 ? 0 : 1);
}

if (!preg_match($semver, $mode)) {
    fwrite(STDERR, "usage: set-version.php --check | --list | MAJOR.MINOR.PATCH[-pre]\n");
    exit(2);
}
file_put_contents($root . '/VERSION', $mode . "\n");
foreach ($locations as $f => [$re, $badge]) {
    $p = $root . '/' . $f;
    $s = (string)file_get_contents($p);
    $new = $badge ? str_replace('-', '--', $mode) : $mode;
    $out = preg_replace_callback($re, static function (array $m) use ($new): string {
        return str_replace($m[1], $new, $m[0]);
    }, $s, -1, $n);
    if ($n < 1) {
        fwrite(STDERR, "no marker in $f\n");
        $bad++;
        continue;
    }
    file_put_contents($p, $out);
    echo "updated $f\n";
}
echo "VERSION -> $mode.  Now add a '## [$mode]' heading to CHANGELOG.md and run --check.\n";
exit($bad === 0 ? 0 : 1);
