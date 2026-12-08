<?php
declare(strict_types=1);

T::suite('TLS fingerprint binding');

const T_JA4_CHROME = 't13d1516h2_8daaf6152771_b186095e22b0';
const T_JA4_CURL   = 't13d3112h2_e8f1e7e78f70_6c4e0c0f9e53';
const T_JA3_A      = '579ccef312d18482fc42e2b822467aa7';
const T_JA3_B      = 'e7d705a3286e19ea42f587b344ee6865';

function t_cfg(array $extra = []): void
{
    PowConfig::override(array_merge(['AB_POW_SECRET' => T::$secret, 'AB_LOG_LEVEL' => 'off'], $extra));
    PowKeys::resetCache();
}

T::test('JA4 / JA3 parsing is strict', function () {
    $p = PowTls::parseJa4(T_JA4_CHROME);
    T::eq(['kind' => 'ja4', 'a' => 't13d1516h2', 'b' => '8daaf6152771', 'c' => 'b186095e22b0'], $p);
    T::eq('q', PowTls::parseJa4('q13d1516h3_8daaf6152771_b186095e22b0')['a'][0]);
    foreach (['', 'garbage', 't13d1516h2_8daaf6152771', 't13d1516h2_8daaf6152771_b186095e22b0_extra', 't13d1516h2_8DAAF6152771_b186095e22b0x', "t13d1516h2_8daaf6152771_b186095e22b0\n;", 'x13d1516h2_8daaf6152771_b186095e22b0', 't13d1516h2_zzzzzzzzzzzz_b186095e22b0'] as $bad) {
        T::eq(null, PowTls::parseJa4($bad), "reject '$bad'");
    }
    T::eq('ja3', PowTls::parseJa3(T_JA3_A)['kind']);
    T::eq(null, PowTls::parseJa3('xyz'));
    T::eq(null, PowTls::parseJa3(T_JA3_A . 'aa'));
});

T::test('source trust: header only from a trusted proxy, server variables always, untrusted copies stripped', function () {
    $base = ['REMOTE_ADDR' => '203.0.113.5', 'REQUEST_URI' => '/', 'HTTP_CF_JA4' => T_JA4_CHROME];
    t_cfg(['AB_TLS_BIND' => 'enforce']);                                        // no trusted proxies configured
    $r = PowRequest::fromServer($base, []);
    T::eq(null, $r->fp, 'untrusted peer: header ignored');
    T::ok($r->fpSpoofed);
    T::eq(['HTTP_CF_JA4'], $r->stripKeys);
    T::eq('', $r->header('cf-ja4'), 'removed from the request view too');

    t_cfg(['AB_TLS_BIND' => 'enforce', 'AB_TRUSTED_PROXIES' => '203.0.113.0/24']);
    $r = PowRequest::fromServer($base, []);
    T::eq('ja4', $r->fp['kind'] ?? null, 'trusted peer: header believed');
    T::ok(!$r->fpSpoofed);

    t_cfg(['AB_TLS_BIND' => 'enforce', 'AB_TRUSTED_PROXIES' => '203.0.113.0/24', 'AB_FP_TRUST' => 'never']);
    T::eq(null, PowRequest::fromServer($base, [])->fp, 'AB_FP_TRUST=never');

    t_cfg(['AB_TLS_BIND' => 'enforce', 'AB_FP_TRUST' => 'always']);
    T::eq('ja4', PowRequest::fromServer($base, [])->fp['kind'] ?? null, 'AB_FP_TRUST=always (origin locked, inbound copies stripped upstream)');

    // server-set variable (nginx fastcgi_param AB_TLS_JA4 ...) needs no proxy trust and wins over a header
    t_cfg(['AB_TLS_BIND' => 'enforce']);
    $r = PowRequest::fromServer(['REMOTE_ADDR' => '203.0.113.5', 'REQUEST_URI' => '/', 'AB_TLS_JA4' => T_JA4_CURL, 'HTTP_CF_JA4' => T_JA4_CHROME], []);
    T::eq('e8f1e7e78f70', $r->fp['b'] ?? null);
    // JA3 fallback
    t_cfg(['AB_TLS_BIND' => 'enforce', 'AB_FP_TRUST' => 'always']);
    $r = PowRequest::fromServer(['REMOTE_ADDR' => '203.0.113.5', 'REQUEST_URI' => '/', 'HTTP_CF_JA3_HASH' => T_JA3_A], []);
    T::eq('ja3', $r->fp['kind'] ?? null);
    // invalid values are ignored; mode off disables everything (but untrusted headers are still stripped)
    $r = PowRequest::fromServer(['REMOTE_ADDR' => '203.0.113.5', 'REQUEST_URI' => '/', 'HTTP_CF_JA4' => 'nonsense'], []);
    T::eq(null, $r->fp);
    t_cfg(['AB_TLS_BIND' => 'off']);
    $r = PowRequest::fromServer($base, []);
    T::eq(null, $r->fp);
    T::eq(['HTTP_CF_JA4'], $r->stripKeys);
});

T::test('fromGlobals removes forged fingerprint headers from $_SERVER', function () {
    t_cfg(['AB_TLS_BIND' => 'enforce']);
    $save = $_SERVER;
    $_SERVER['REMOTE_ADDR'] = '203.0.113.5';
    $_SERVER['REQUEST_URI'] = '/';
    $_SERVER['HTTP_CF_JA4'] = T_JA4_CHROME;
    $_SERVER['HTTP_CF_JA3_HASH'] = T_JA3_A;
    PowRequest::fromGlobals();
    $left = [isset($_SERVER['HTTP_CF_JA4']), isset($_SERVER['HTTP_CF_JA3_HASH'])];
    $_SERVER = $save;
    T::eq([false, false], $left);
});

T::test('JA4 compare uses the STABLE segments (cipher + extension hashes), tolerant of h2<->h3', function () {
    t_cfg();
    $claims = PowBind::tlsClaims(PowTls::parseJa4(T_JA4_CHROME));
    foreach (['fk', 'fb', 'fc', 'ft'] as $k) {
        T::ok(isset($claims[$k]), "claim $k");
    }
    foreach ([T_JA4_CHROME, '8daaf6152771', 'b186095e22b0'] as $raw) {
        T::notContains($raw, json_encode($claims), 'raw fingerprint never stored in the cookie');
    }
    $cmp = fn(string $ja4) => PowBind::tlsCompare($claims, PowTls::parseJa4($ja4));
    T::eq('match', $cmp(T_JA4_CHROME));
    T::eq('match', $cmp('t13d1517h2_8daaf6152771_b186095e22b0'), 'ext count in the prefix churns');
    T::eq('match', $cmp('t13i1516h2_8daaf6152771_b186095e22b0'), 'SNI flag in the prefix');
    T::eq('match', $cmp('q13d1516h3_8daaf6152771_a1b2c3d4e5f6'), 'h2/TCP -> h3/QUIC: transport letter differs, c is ignored');
    T::eq('mismatch', $cmp('t13d1516h2_8daaf6152771_000000000000'), 'same transport, different extension hash');
    T::eq('mismatch', $cmp(T_JA4_CURL), 'different TLS stack (curl)');
    T::eq('mismatch', $cmp('q13d1516h3_e8f1e7e78f70_b186095e22b0'), 'cipher hash differs even over QUIC');
    T::eq('none', PowBind::tlsCompare($claims, null), 'no fingerprint now => never a failure');
    T::eq('none', PowBind::tlsCompare([], PowTls::parseJa4(T_JA4_CHROME)), 'no fingerprint in the cookie');
    T::eq('none', PowBind::tlsCompare($claims, PowTls::parseJa3(T_JA3_A)), 'kinds differ');
});

T::test('JA3 mismatch is soft unless AB_TLS_JA3_ENFORCE=1 (Chrome randomises extension order)', function () {
    t_cfg();
    $claims = PowBind::tlsClaims(PowTls::parseJa3(T_JA3_A));
    T::eq('match', PowBind::tlsCompare($claims, PowTls::parseJa3(T_JA3_A)));
    T::eq('soft', PowBind::tlsCompare($claims, PowTls::parseJa3(T_JA3_B)));
    t_cfg(['AB_TLS_JA3_ENFORCE' => '1']);
    T::eq('mismatch', PowBind::tlsCompare($claims, PowTls::parseJa3(T_JA3_B)));
});

T::test('tags survive a secret rotation', function () {
    t_cfg();
    $claims = PowBind::tlsClaims(PowTls::parseJa4(T_JA4_CHROME));
    PowConfig::override(['AB_POW_SECRET' => bin2hex(random_bytes(32)), 'AB_POW_SECRET_PREV' => T::$secret]);
    PowKeys::resetCache();
    T::eq('match', PowBind::tlsCompare($claims, PowTls::parseJa4(T_JA4_CHROME)));
    T::eq('mismatch', PowBind::tlsCompare($claims, PowTls::parseJa4(T_JA4_CURL)));
});
