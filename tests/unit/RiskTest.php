<?php
declare(strict_types=1);

T::suite('Risk/tiers');

function t_req(string $ip = '198.51.100.7', string $uri = '/', string $ua = 'Mozilla/5.0 Firefox/128.0'): PowRequest
{
    return PowRequest::fromServer(['REMOTE_ADDR' => $ip, 'REQUEST_URI' => $uri, 'HTTP_USER_AGENT' => $ua, 'REQUEST_METHOD' => 'GET'], []);
}

T::test('F3: failures are counted per IP only on bad PoW; success never raises risk', function () {
    $r = t_req();
    T::eq(0, PowRisk::score($r)['score']);
    for ($i = 0; $i < 3; $i++) {
        PowRisk::noteFailure($r->ip);
    }
    T::ok(PowRisk::score($r)['score'] >= 25, 'three failures add risk');
    PowRisk::clearFailures($r->ip);
    T::ok(PowRisk::score($r)['score'] < 25, 'a successful solve clears failures');
});

T::test('F3: trust is keyed by cookie id, short-lived, and never by IP/NAT', function () {
    $a = t_req('198.51.100.7');
    $b = t_req('198.51.100.8');                       // same NAT /24, different visitor
    for ($i = 0; $i < 3; $i++) {
        PowRisk::noteFailure($a->ip);
        PowRisk::noteFailure($b->ip);
    }
    $base = PowRisk::score($a)['score'];
    PowRisk::markTrusted('cid-of-alice');
    T::ok(PowRisk::score($a, 'cid-of-alice')['score'] < $base, 'alice (her cid) gets the credit');
    T::eq($base, PowRisk::score($b)['score'], 'bob on the same IP/NAT gets nothing');
    T::eq($base, PowRisk::score($a, 'some-other-cid')['score'], 'another cid gets nothing');
    PowTime::advance(3601);
    for ($i = 0; $i < 3; $i++) {
        PowRisk::noteFailure($a->ip);                 // (the 15 min failure window has long expired too)
    }
    T::eq(PowRisk::score($a)['score'], PowRisk::score($a, 'cid-of-alice')['score'], 'trust expires (short TTL)');
});

T::test('bot-path score uses segments; false positives gone', function () {
    T::eq(0, PowRisk::score(t_req('198.51.100.1', '/administrator-guide'))['score']);
    T::eq(25, PowRisk::score(t_req('198.51.100.2', '/admin/login'))['score']);
    T::eq(0, PowRisk::score(t_req('198.51.100.3', '/?redirect=/admin'))['score']);
});

T::test('tiers and bits: 18/20/22/24 by default, capped at 24, UA discounts only at tier <= 1', function () {
    T::eq(0, PowRisk::tierFromScore(19));
    T::eq(1, PowRisk::tierFromScore(20));
    T::eq(2, PowRisk::tierFromScore(50));
    T::eq(3, PowRisk::tierFromScore(80));
    T::eq([18, 20, 22, 24], array_map([PowRisk::class, 'bitsForTier'], [0, 1, 2, 3]));
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_BITS_T3' => '99']);
    T::eq(24, PowRisk::bitsForTier(3), 'hard cap 24');
});

T::test('F9: spoofing a LibreWolf/mobile UA does not discount tier 2/3 challenges', function () {
    $render = function (string $ua, int $minTier): int {
        $r = t_req('198.51.100.9', '/', $ua);
        ob_start();
        PowChallenge::render($r, PowChallenge::context($r, 't', $minTier));
        $html = ob_get_clean();
        $c = Client::parseChallenge($html);
        T::ok($c !== null, 'challenge rendered');
        return $c['bits'];
    };
    $desktop = 'Mozilla/5.0 Firefox/128.0';
    T::eq(18, $render($desktop, 0));
    T::eq(16, $render('Mozilla/5.0 LibreWolf/128.0', 0), 'honest privacy discount at tier 0');
    T::eq(18, $render('Mozilla/5.0 Android Mobile', 0), 'mobile discount at tier 0 (cap 18)');
    T::eq(24, $render('Mozilla/5.0 LibreWolf/128.0', 3), 'no discount at tier 3 even with a LibreWolf UA');
    T::eq(22, $render('Mozilla/5.0 iPhone Mobile', 2), 'no discount at tier 2');
});

T::test('F11: challenge page cannot be XSS-ed through next/qs and sends a nonce CSP', function () {
    $r = t_req('198.51.100.9', '/p?q=</script><script>alert(1)</script>');
    [$next, $qs] = $r->targetParts();
    ob_start();
    PowChallenge::render($r, PowChallenge::context($r, 't', 0, $next, $qs));
    $html = ob_get_clean();
    T::notContains('</script><script>alert(1)', $html, 'raw script breakout');
    T::ok(preg_match('/const TARGET\s*=\s*"[^"]*\\\\u003C/i', $html) === 1, 'angle brackets are \\u003C-escaped inside the JSON string');
    T::ok(substr_count($html, '<script') === 1, 'exactly one script element');
    T::ok(preg_match('/<script nonce="[A-Za-z0-9+\/=]{20,}" data-cfasync="false">/', $html) === 1, 'script carries a nonce (and data-cfasync="false": Cloudflare Rocket Loader must not rewrite it)');
});

T::test('challenge tokens are bound to IP prefix + UA and carry a 128-bit jti', function () {
    $r = t_req('198.51.100.7');
    ob_start();
    PowChallenge::render($r, PowChallenge::context($r, 't'));
    $c = Client::parseChallenge(ob_get_clean());
    [$ok, $p] = PowToken::parse($c['token'], 'chal');
    T::ok($ok);
    T::ok(strlen(PowUtil::b64d($p['jti']) ?? '') >= 16);
    T::ok(PowBind::ipMatches($p['ipb'], '198.51.100.200'));
    T::ok(!PowBind::ipMatches($p['ipb'], '203.0.113.7'));
    T::eq(PowBind::uah($r), $p['uah']);
    T::eq('sha256', $p['ph']);
    T::ok($p['exp'] - $p['iat'] <= 600);
});
