<?php
declare(strict_types=1);

T::suite('Version');

function t_root(): string
{
    return dirname(__DIR__, 2);
}

T::test('VERSION file, PowVersion::VERSION and every printed location agree (scripts/set-version.php --check)', function () {
    $file = trim((string)file_get_contents(t_root() . '/VERSION'));
    T::ok(preg_match('/^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$/', $file) === 1, "semantic version, got '$file'");
    T::eq($file, PowVersion::VERSION);
    T::eq($file, POW_SHIELD_VERSION);
    T::eq(3, PowVersion::TOKEN_FORMAT);
    $out = [];
    $rc = 0;
    exec('"' . PHP_BINARY . '" ' . escapeshellarg(t_root() . '/scripts/set-version.php') . ' --check 2>&1', $out, $rc);
    T::eq(0, $rc, implode("\n", $out));
    T::contains($file, implode("\n", $out));
});

T::test('set-version.php rewrites every location (round trip on a scratch copy) and --check detects drift', function () {
    $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abver_' . bin2hex(random_bytes(4));
    $files = ['VERSION', 'CHANGELOG.md', 'scripts/set-version.php'];
    $list = [];
    exec('"' . PHP_BINARY . '" ' . escapeshellarg(t_root() . '/scripts/set-version.php') . ' --list', $list);
    foreach (array_merge($files, $list) as $f) {
        @mkdir(dirname($tmp . '/' . $f), 0700, true);
        copy(t_root() . '/' . $f, $tmp . '/' . $f);
    }
    $run = function (string $arg) use ($tmp): array {
        $o = [];
        $rc = 0;
        exec('"' . PHP_BINARY . '" ' . escapeshellarg($tmp . '/scripts/set-version.php') . ' ' . $arg . ' 2>&1', $o, $rc);
        return [$rc, implode("\n", $o)];
    };
    T::eq(0, $run('--check')[0]);
    [$rc, $out] = $run('9.8.7-rc.1');
    T::eq(0, $rc, $out);
    T::eq(1, $run('--check')[0], 'CHANGELOG heading is still missing');
    file_put_contents($tmp . '/CHANGELOG.md', "## [9.8.7-rc.1] - test\n" . file_get_contents($tmp . '/CHANGELOG.md'));
    [$rc, $out] = $run('--check');
    T::eq(0, $rc, $out);
    T::eq('9.8.7-rc.1', trim((string)file_get_contents($tmp . '/VERSION')));
    T::contains("const VERSION = '9.8.7-rc.1'", (string)file_get_contents($tmp . '/__ab/lib/Version.php'));
    T::contains('version-9.8.7--rc.1-orange', (string)file_get_contents($tmp . '/README.md'), 'badge escapes the dash');
    // drift: edit one location by hand
    file_put_contents($tmp . '/__ab/solver.js', str_replace('@version 9.8.7-rc.1', '@version 1.0.0', (string)file_get_contents($tmp . '/__ab/solver.js')));
    [$rc, $out] = $run('--check');
    T::eq(1, $rc);
    T::contains('DRIFT    __ab/solver.js', $out);
    T::eq(2, $run('not-a-version')[0]);
    // cleanup
    foreach (array_reverse(array_merge($files, $list)) as $f) {
        @unlink($tmp . '/' . $f);
    }
    foreach (['__ab/lib', '__ab', 'scripts', 'apache/sites-available', 'apache', 'nginx/sites-available', 'nginx'] as $d) {
        @rmdir($tmp . '/' . $d);
    }
    @rmdir($tmp);
});

T::test('the version is shown on the challenge page (footer + generator meta) and can be hidden with AB_SHOW_VERSION=0', function () {
    $r = PowRequest::fromServer(['REMOTE_ADDR' => '198.51.100.7', 'REQUEST_URI' => '/', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Firefox/128.0', 'REQUEST_METHOD' => 'GET'], []);
    ob_start();
    PowChallenge::render($r, PowChallenge::context($r, 't'));
    $html = ob_get_clean();
    T::contains('PoW Shield v' . PowVersion::VERSION, $html, 'footer');
    T::contains('<meta name="generator" content="PoW Shield v' . PowVersion::VERSION . '">', $html, 'generator meta');
    T::reset(['AB_SHOW_VERSION' => '0']);
    ob_start();
    PowChallenge::render($r, PowChallenge::context($r, 't'));
    $html = ob_get_clean();
    T::notContains(PowVersion::VERSION, $html, 'hidden when AB_SHOW_VERSION=0');
    T::contains('PoW Shield', $html);
});
