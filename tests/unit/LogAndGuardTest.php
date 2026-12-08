<?php
declare(strict_types=1);

T::suite('Log+Loopback');

T::test('decision log: JSONL, hashed IPs that rotate daily, no raw IP/UA/query/cookie, retention prune', function () {
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ablog_' . bin2hex(random_bytes(5));
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_LOG_DIR' => $dir, 'AB_LOG_LEVEL' => 'decisions', 'AB_LOG_RETENTION_DAYS' => '7']);
    PowTime::set(gmmktime(12, 0, 0, 3, 10, 2025));
    $r = PowRequest::fromServer([
        'REMOTE_ADDR' => '198.51.100.77', 'REQUEST_URI' => '/search?q=secret-term&token=abc',
        'HTTP_USER_AGENT' => 'SuperSecretAgent/9', 'REQUEST_METHOD' => 'GET', 'HTTP_COOKIE' => 'abp=shhh',
    ], ['abp' => 'shhh']);
    PowLog::event('gate', 'cookie-sig', ['dec' => 'challenge', 'cid' => 'CID-123', 'mode' => 'enforce'], $r);
    PowLog::event('allow', 'ok', [], $r);                                  // not logged at level "decisions"
    $recs = PowLog::readDay($dir);
    T::eq(1, count($recs), 'allow events are not written at the default level');
    $raw = (string)file_get_contents($dir . '/decisions-20250310.jsonl');
    foreach (['198.51.100.77', 'SuperSecretAgent', 'secret-term', 'token=abc', 'shhh', 'CID-123'] as $leak) {
        T::notContains($leak, $raw, "leaks $leak");
    }
    T::eq('/search', $recs[0]['path']);
    T::eq(16, strlen($recs[0]['ipp']));
    T::eq(16, strlen($recs[0]['cidh']));
    T::eq('cookie-sig', $recs[0]['why']);
    $day1 = $recs[0]['ipp'];
    T::eq(PowLog::hash('198.51.100.77'), $day1, 'stable within a day');
    PowTime::set(gmmktime(12, 0, 0, 3, 11, 2025));
    T::ok(PowLog::hash('198.51.100.77') !== $day1, 'hash rotates daily: no cross-day correlation');
    // retention
    PowTime::set(gmmktime(12, 0, 0, 3, 20, 2025));
    PowLog::prune($dir);
    T::eq([], glob($dir . '/decisions-*.jsonl') ?: [], 'files older than the retention window are deleted');
    @rmdir($dir);
});

T::test('log level off writes nothing; "all" writes allow events', function () {
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ablog_' . bin2hex(random_bytes(5));
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_LOG_DIR' => $dir, 'AB_LOG_LEVEL' => 'off']);
    PowLog::event('gate', 'x');
    T::eq(0, count(PowLog::readDay($dir)));
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_LOG_DIR' => $dir, 'AB_LOG_LEVEL' => 'all']);
    PowLog::event('allow', 'ok');
    T::eq(1, count(PowLog::readDay($dir)));
    foreach (glob($dir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($dir);
});

T::test('test harness hard-refuses every non-loopback target', function () {
    foreach (['example.com', 'lassiter.eu', 'www.lassiter.eu', '10.0.0.1', '192.168.1.10', '8.8.8.8', '0.0.0.0', '169.254.169.254', '::2', '2001:db8::1', '::ffff:8.8.8.8', 'localhost.evil.com', ''] as $h) {
        T::throws(fn() => Loopback::assert($h), RuntimeException::class, "must refuse $h");
        T::throws(fn() => Http::request($h, 80, 'GET', '/'), RuntimeException::class, "Http must refuse $h");
    }
    foreach (['127.0.0.1', '127.1.2.3', 'localhost', '::1', '[::1]', '::ffff:127.0.0.1'] as $h) {
        T::eq(true, strlen(Loopback::assert($h)) > 0, "allows $h");
    }
});
