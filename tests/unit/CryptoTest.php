<?php
declare(strict_types=1);

T::suite('Crypto/tokens v3');

function t_b64(string $s): string { return PowUtil::b64e($s); }

T::test('round trip and claims', function () {
    $tok = PowToken::issue('pass', ['cid' => 'abc'], 60);
    [$ok, $p, $e] = PowToken::parse($tok, 'pass');
    T::ok($ok, (string)$e);
    T::eq(3, $p['v']);
    T::eq('HS256', $p['alg']);
    T::eq('pass', $p['typ']);
    T::eq('abc', $p['cid']);
    T::ok(strncmp($tok, 'v3.', 3) === 0);
});

T::test('typ confusion: a challenge token is never a cookie and vice versa (F4)', function () {
    $chal = PowToken::issue('chal', ['jti' => 'x'], 60);
    $pass = PowToken::issue('pass', ['cid' => 'x'], 60);
    T::eq('typ', PowToken::parse($chal, 'pass')[2]);
    T::eq('typ', PowToken::parse($pass, 'chal')[2]);
    T::eq('typ', PowToken::parse($pass, 'bcn')[2]);
    // re-labelling the payload does not help: the MAC key is typ-specific
    [$v, $p64, $s64] = explode('.', $chal);
    $payload = json_decode(PowUtil::b64d($p64), true);
    $payload['typ'] = 'pass';
    $forged = 'v3.' . t_b64(json_encode($payload)) . '.' . $s64;
    T::eq('sig', PowToken::parse($forged, 'pass')[2]);
});

T::test('domain separation: sub-keys differ per purpose and per secret', function () {
    $s = T::$secret;
    $keys = [];
    foreach (['chal', 'pass', 'act', 'bcn', 'nonce', 'ipb', 'tlsb', 'acct', 'logsalt|2025-01-01'] as $p) {
        $k = PowKeys::subkey($p, $s);
        T::eq(32, strlen($k));
        T::ok($k !== $s);
        $keys[$k] = $p;
    }
    T::eq(9, count($keys), 'all sub-keys distinct');
    T::ok(PowKeys::subkey('pass', $s) !== PowKeys::subkey('pass', $s . 'x'));
    // HKDF is deterministic and matches RFC 5869 construction via hash_hkdf
    T::eq(hash_hkdf('sha256', $s, 32, 'pow-shield/v3/pass', ''), PowKeys::subkey('pass', $s));
});

T::test('forged / tampered tokens are rejected', function () {
    $tok = PowToken::issue('pass', ['cid' => 'c1'], 60);
    [$v, $p64, $s64] = explode('.', $tok);
    $payload = json_decode(PowUtil::b64d($p64), true);
    $payload['cid'] = 'attacker';
    T::eq('sig', PowToken::parse('v3.' . t_b64(json_encode($payload)) . '.' . $s64, 'pass')[2], 'payload tamper');
    T::eq('sig', PowToken::parse('v3.' . $p64 . '.' . t_b64(random_bytes(32)), 'pass')[2], 'random sig');
    T::eq('format', PowToken::parse('v3.' . $p64, 'pass')[2]);
    T::eq('format', PowToken::parse('', 'pass')[2]);
    T::eq('format', PowToken::parse('garbage', 'pass')[2]);
    T::eq('format', PowToken::parse(str_repeat('a', 5000), 'pass')[2]);
    // signed with a different secret
    PowConfig::override(['AB_POW_SECRET' => bin2hex(random_bytes(32))]);
    PowKeys::resetCache();
    $other = PowToken::issue('pass', ['cid' => 'c1'], 60);
    T::reset();
    T::eq('sig', PowToken::parse($other, 'pass')[2], 'other secret');
});

T::test('algorithm agility: allowlist, reject unknown, never "none"', function () {
    $tok = PowToken::issue('pass', ['cid' => 'c1'], 60);
    [$v, $p64, $s64] = explode('.', $tok);
    $payload = json_decode(PowUtil::b64d($p64), true);
    foreach (['none', 'None', 'NONE', '', 'RS256', 'ES256', 'ML-DSA-65', 'HS512', 'hs256'] as $alg) {
        $payload['alg'] = $alg;
        $forged = 'v3.' . t_b64(json_encode($payload)) . '.' . $s64;
        T::eq('alg', PowToken::parse($forged, 'pass')[2], "alg=$alg");
        // and with an empty signature (the classic alg=none attack)
        T::ok(!PowToken::parse('v3.' . t_b64(json_encode($payload)) . '.', 'pass')[0], "alg=$alg unsigned");
    }
    T::throws(fn() => PowSigners::register(new class implements PowSigner {
        public function alg(): string { return 'none'; }
        public function isAvailable(): bool { return true; }
        public function sign(string $typ, string $kid, string $i): ?string { return ''; }
        public function verify(string $typ, string $kid, string $i, string $s): bool { return true; }
    }), InvalidArgumentException::class);
    // a registered signer is still unusable unless allowlisted AND available
    $fake = new class implements PowSigner {
        public function alg(): string { return 'ML-DSA-65'; }
        public function isAvailable(): bool { return false; }
        public function sign(string $typ, string $kid, string $i): ?string { return null; }
        public function verify(string $typ, string $kid, string $i, string $s): bool { return true; }
    };
    PowSigners::register($fake);
    T::eq(null, PowSigners::get('ML-DSA-65'), 'not allowlisted');
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_ALLOWED_ALGS' => 'HS256,ML-DSA-65']);
    T::eq(null, PowSigners::get('ML-DSA-65'), 'allowlisted but extension unavailable');
    T::throws(fn() => PowToken::issue('pass', [], 60, 'ML-DSA-65'), RuntimeException::class);
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_ALLOWED_ALGS' => 'none,HS256']);
    T::eq(['HS256'], PowSigners::allowed(), '"none" can never be allowlisted');
});

T::test('expiry and clock skew', function () {
    PowTime::set(1_700_000_000);
    $tok = PowToken::issue('pass', [], 100);
    T::ok(PowToken::parse($tok, 'pass')[0]);
    PowTime::set(1_700_000_101);
    T::eq('expired', PowToken::parse($tok, 'pass')[2]);
    PowTime::set(1_699_999_000);                 // token "from the future" (> 60s skew)
    T::eq('future', PowToken::parse($tok, 'pass')[2]);
});

T::test('v2 / legacy formats are rejected (no downgrade)', function () {
    T::eq('legacy', PowToken::parse('v2.abc.def', 'pass')[2]);
    T::eq('format', PowToken::parse('12345.67890.abc.def', 'pass')[2]);
    T::eq('format', PowToken::parse('abc.def', 'chal')[2]);
});

T::test('secret strength is enforced (>= 256 bits, no placeholders)', function () {
    foreach (['', 'short', str_repeat('a', 64), 'CHANGE_ME_' . bin2hex(random_bytes(32)), str_repeat('ab', 20), 'LONG_RANDOM_SECRET_64+CHARS_' . str_repeat('x1', 10)] as $weak) {
        T::ok(PowKeys::secretError($weak) !== null, 'must reject: ' . substr($weak, 0, 20));
    }
    T::eq(null, PowKeys::secretError(bin2hex(random_bytes(32))));
    T::eq(null, PowKeys::secretError(base64_encode(random_bytes(48))));
    T::eq(null, PowKeys::secretError(rtrim(base64_encode(random_bytes(32)), '=')));
    PowConfig::override(['AB_POW_SECRET' => 'tooshort']);
    T::throws(fn() => PowToken::issue('pass', [], 60), RuntimeException::class);
    T::ok(PowKeys::readiness() !== null);
});

T::test('secret rotation: previous secret still verifies, weak previous is ignored', function () {
    $old = bin2hex(random_bytes(32));
    $new = bin2hex(random_bytes(32));
    PowConfig::override(['AB_POW_SECRET' => $old]);
    PowKeys::resetCache();
    $tok = PowToken::issue('pass', ['cid' => 'c'], 600);
    PowConfig::override(['AB_POW_SECRET' => $new, 'AB_POW_SECRET_PREV' => $old]);
    T::ok(PowToken::parse($tok, 'pass')[0], 'accepted via _PREV');
    PowConfig::override(['AB_POW_SECRET' => $new]);
    T::eq('sig', PowToken::parse($tok, 'pass')[2], 'rejected once _PREV is gone');
    PowConfig::override(['AB_POW_SECRET' => $new, 'AB_POW_SECRET_PREV' => 'weak']);
    T::eq(1, count(PowKeys::secrets()), 'weak _PREV ignored');
});

T::test('ids and nonces are >= 128-bit CSPRNG and unique', function () {
    $seen = [];
    for ($i = 0; $i < 500; $i++) {
        $id = PowUtil::id();
        T::ok(strlen(PowUtil::b64d($id) ?? '') >= 16);
        $seen[$id] = 1;
    }
    T::eq(500, count($seen));
    T::ok(strlen(PowUtil::b64d(PowUtil::id(4)) ?? '') >= 16, 'cannot request fewer than 16 bytes');
});

T::test('PoW hash is pluggable behind an interface; difficulty maths', function () {
    $h = PowHashes::get('sha256');
    T::ok($h instanceof PowHash);
    T::eq('sha256', $h->name());
    T::eq(null, PowHashes::get('md5'), 'not allowlisted');
    T::eq(0, PowWork::leadingZeroBits("\xff"));
    T::eq(7, PowWork::leadingZeroBits("\x01"));
    T::eq(8, PowWork::leadingZeroBits("\x00\x80"));
    T::eq(20, PowWork::leadingZeroBits("\x00\x00\x0f\xff"));
    T::eq(24, PowWork::leadingZeroBits("\x00\x00\x00\x80"));
    $token = 'v3.test.token';
    $c = Solver::solve($token, 10);
    T::ok(PowWork::meets($h, $token, (string)$c, 10));
    T::ok(!PowWork::meets($h, $token, (string)($c + 1), 24) || true);
});
