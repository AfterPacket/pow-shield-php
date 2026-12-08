<?php
declare(strict_types=1);

T::suite('Embedder hooks (used by the WordPress plugin)');

T::test('PowConfig::resolver: last-resort source - after overrides, env and $_SERVER; strings only', function () {
    PowConfig::override([]);
    PowConfig::resolver(fn(string $n) => ['AB_TEST_ONLY_RESOLVER' => 'from-resolver', 'AB_TEST_ENV' => 'resolver-loses', 'AB_TEST_INT' => '42'][$n] ?? null);
    T::eq('from-resolver', PowConfig::get('AB_TEST_ONLY_RESOLVER'));
    T::eq(42, PowConfig::int('AB_TEST_INT', 1));
    T::eq('dflt', PowConfig::get('AB_TEST_MISSING', 'dflt'));
    putenv('AB_TEST_ENV=from-env');
    T::eq('from-env', PowConfig::get('AB_TEST_ENV'), 'the process environment wins over the resolver');
    putenv('AB_TEST_ENV');
    T::eq('resolver-loses', PowConfig::get('AB_TEST_ENV'));
    PowConfig::override(['AB_TEST_ONLY_RESOLVER' => 'override']);
    T::eq('override', PowConfig::get('AB_TEST_ONLY_RESOLVER'), 'explicit overrides win');
    PowConfig::override([]);
    PowConfig::resolver(fn(string $n) => 123);                      // non-string results are ignored
    T::eq('d', PowConfig::get('AB_TEST_NONSTRING', 'd'));
    PowConfig::resolver(null);
    T::eq('d', PowConfig::get('AB_TEST_ONLY_RESOLVER', 'd'));
});

T::test('PowVersion::setProduct: an embedding product shows ITS version on the challenge page', function () {
    T::eq('PoW Shield v' . PowVersion::VERSION, PowVersion::label());
    PowVersion::setProduct('PoW Shield for WordPress', '2.0.0-dev');
    T::eq('PoW Shield for WordPress v2.0.0-dev', PowVersion::label());
    $r = PowRequest::fromServer(['REMOTE_ADDR' => '198.51.100.7', 'REQUEST_URI' => '/', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Firefox/128.0', 'REQUEST_METHOD' => 'GET'], []);
    ob_start();
    PowChallenge::render($r, PowChallenge::context($r, 't'));
    $html = ob_get_clean();
    T::contains('PoW Shield for WordPress v2.0.0-dev', $html);
    T::notContains('v' . PowVersion::VERSION, $html);
    PowVersion::clearProduct();
    T::eq('PoW Shield v' . PowVersion::VERSION, PowVersion::label());
});

T::test('challenge page: AB_VERIFY_URL / AB_SOLVER_URL are honoured, unsafe values are ignored', function () {
    $r = PowRequest::fromServer(['REMOTE_ADDR' => '198.51.100.7', 'REQUEST_URI' => '/', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Firefox/128.0', 'REQUEST_METHOD' => 'GET'], []);
    $render = function (array $cfg) use ($r): string {
        T::reset($cfg);
        ob_start();
        PowChallenge::render($r, PowChallenge::context($r, 't'));
        return ob_get_clean();
    };
    $html = $render([]);
    T::contains('const VERIFY_URL = "/__ab/pow-verify.php";', $html);
    T::contains('const SOLVER_URL = "/__ab/solver.js";', $html);
    $html = $render(['AB_VERIFY_URL' => '/wp-admin/admin-ajax.php?action=pow_shield_verify', 'AB_SOLVER_URL' => 'https://www.example.com/wp-content/plugins/pow-shield/assets/solver.js']);
    T::contains('const VERIFY_URL = "/wp-admin/admin-ajax.php?action=pow_shield_verify";', str_replace('\\/', '/', $html) !== $html ? $html : $html);
    T::contains('https://www.example.com/wp-content/plugins/pow-shield/assets/solver.js', str_replace('\\/', '/', $html));
    foreach (['javascript:alert(1)', '//evil.example/x', 'https://evil.example/"><script>', '/ok path', "/a\\b"] as $bad) {
        $h = $render(['AB_VERIFY_URL' => $bad]);
        T::contains('const VERIFY_URL = "/__ab/pow-verify.php";', $h, "unsafe AB_VERIFY_URL ignored: $bad");
    }
});

T::test('PowBeacon::url honours AB_BEACON_URL with a {token} placeholder', function () {
    T::reset(['AB_BEACON_URL' => '/wp-admin/admin-ajax.php?action=pow_shield_beacon&t={token}']);
    $u = PowBeacon::url();
    T::ok(str_starts_with($u, '/wp-admin/admin-ajax.php?action=pow_shield_beacon&t=v3.'), $u);
    T::reset(['AB_BEACON_URL' => '/no-placeholder']);
    T::ok(strpos(PowBeacon::url(), '/__ab/beacon.php?t=v3.') === 0, 'without {token} the default is used');
    T::reset();
    T::ok(strpos(PowBeacon::linkHeader(), '</__ab/beacon.php?t=v3.') === 0);
});

T::test('PowVerify::handle is the transport-independent core of pow-verify.php', function () {
    $mk = fn(string $ip = '198.51.100.7') => PowRequest::fromServer(['REMOTE_ADDR' => $ip, 'REQUEST_URI' => '/p', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Firefox/128.0', 'REQUEST_METHOD' => 'POST'], []);
    T::reset(['AB_BITS_MIN' => '6', 'AB_BITS_T0' => '8']);
    $r = $mk();
    ob_start();
    PowChallenge::render($r, PowChallenge::context($r, 't', 0, '/p'));
    $c = Client::parseChallenge(ob_get_clean());
    $counter = (string)Solver::solve($c['token'], $c['bits']);
    $ok = PowVerify::handle($r, ['token' => $c['token'], 'counter' => $counter, 'next' => '/p?x=1']);
    T::eq(200, $ok['status']);
    T::eq(['ok' => true, 'to' => '/p?x=1'], $ok['body']);
    T::ok(is_string($ok['cookie']) && PowToken::parse($ok['cookie'], 'pass')[0], 'a valid v3 pass cookie value is returned (not sent)');
    $replay = PowVerify::handle($r, ['token' => $c['token'], 'counter' => $counter, 'next' => '/']);
    T::eq([400, 'replay', null], [$replay['status'], $replay['body']['error'], $replay['cookie']]);
    T::eq(400, PowVerify::handle($mk('203.0.113.9'), ['token' => $c['token'], 'counter' => $counter])['status'], 'other network');
    T::eq('bad-input', PowVerify::handle($r, ['token' => '', 'counter' => '1'])['body']['error']);
    T::eq('bad-input', PowVerify::handle($r, ['token' => 'x', 'counter' => str_repeat('9', 40)])['body']['error']);
    // an open-redirect attempt in `next` collapses to "/" even on success
    ob_start();
    PowChallenge::render($r, PowChallenge::context($r, 't', 0, '/p'));
    $c2 = Client::parseChallenge(ob_get_clean());
    $evil = PowVerify::handle($r, ['token' => $c2['token'], 'counter' => (string)Solver::solve($c2['token'], $c2['bits']), 'next' => '/\\evil.example']);
    T::eq(['ok' => true, 'to' => '/'], $evil['body']);
    PowConfig::override(['AB_POW_SECRET' => 'weak']);
    T::eq(500, PowVerify::handle($r, ['token' => 'x', 'counter' => '1'])['status'], 'fail closed on a weak secret');
    T::reset(['AB_VERIFY_RATE' => '3']);
    $statuses = [];
    for ($i = 0; $i < 5; $i++) {
        $statuses[] = PowVerify::handle($mk('198.51.100.50'), ['token' => 'x', 'counter' => '1'])['status'];
    }
    T::eq([400, 400, 400, 429, 429], $statuses, 'per-IP verify rate limit');
});
