<?php
declare(strict_types=1);

T::suite('TLS fingerprint binding (integration)');

const TB_CHROME = 't13d1516h2_8daaf6152771_b186095e22b0';
const TB_CURL   = 't13d3112h2_e8f1e7e78f70_6c4e0c0f9e53';

T::test('(d) a cookie replayed with a DIFFERENT TLS fingerprint is re-challenged (headless browser -> curl/sqlmap/nuclei)', function () {
    t_srv(['AB_TLS_BIND' => 'enforce'], function (Server $s) {
        $browser = new Client($s->port, '198.51.100.7', 'Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0');
        $browser->ja4 = TB_CHROME;
        $browser->passGate('/');
        T::ok(t_is_app($browser->get('/x')), 'owner works');
        [$ok, $p] = PowToken::parse($browser->jar['abp'], 'pass');
        T::eq('ja4', $p['fk'] ?? null);
        T::notContains('8daaf6152771', json_encode($p), 'no raw fingerprint in the cookie');

        // the agent steals the cookie, copies the UA, comes from the SAME network prefix - but speaks TLS like curl
        $tool = new Client($s->port, '198.51.100.7', 'Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0');
        $tool->ja4 = TB_CURL;
        $tool->jar['abp'] = $browser->jar['abp'];
        $r = $tool->get('/x');
        T::ok(t_is_challenge($r), 'curl-shaped TLS handshake + browser cookie => challenge');
        T::eq(9, Client::parseChallenge($r['body'])['bits'], 'one tier higher (tier 1 = 9 bits in the fast profile)');
        $tool->accept = '*/*';
        T::eq(403, $tool->get('/x')['status'], 'non-navigation clients get 403 pow-required');
        T::ok(count($s->logWhy('tls-mismatch')) >= 1, 'reason code tls-mismatch logged');

        // stable-segment comparison: h3/QUIC flip, extension-count churn and SNI flag changes do NOT re-challenge
        foreach (['q13d1516h3_8daaf6152771_a1b2c3d4e5f6', 't13d1517h2_8daaf6152771_b186095e22b0', 't13i1516h2_8daaf6152771_b186095e22b0'] as $ja4) {
            $b2 = new Client($s->port, '198.51.100.7', 'Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0');
            $b2->ja4 = $ja4;
            $b2->jar['abp'] = $browser->jar['abp'];
            T::ok(t_is_app($b2->get('/x')), "$ja4 is the same browser");
        }
        // same transport, different extension hash => different client
        $b3 = new Client($s->port, '198.51.100.7', 'Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0');
        $b3->ja4 = 't13d1516h2_8daaf6152771_000000000000';
        $b3->jar['abp'] = $browser->jar['abp'];
        T::ok(t_is_challenge($b3->get('/x')));
        // not a ban: the tool can solve like anybody else, and the original browser keeps working
        $v = $tool->solve($r['body'], '/x');
        T::contains('"ok":true', $v['body']);
        T::ok(t_is_app($browser->get('/x')));
    });
});

T::test('modes: monitor logs a mismatch but serves; off ignores fingerprints entirely', function () {
    t_srv(['AB_TLS_BIND' => 'monitor'], function (Server $s) {
        $a = new Client($s->port);
        $a->ja4 = TB_CHROME;
        $a->passGate('/');
        $t = new Client($s->port);
        $t->ja4 = TB_CURL;
        $t->jar['abp'] = $a->jar['abp'];
        T::ok(t_is_app($t->get('/x')), 'monitor mode never changes the response');
        T::ok(count($s->logWhy('tls-mismatch')) >= 1, 'but the would-be decision is logged');
    });
    t_srv(['AB_TLS_BIND' => 'off'], function (Server $s) {
        $a = new Client($s->port);
        $a->ja4 = TB_CHROME;
        $a->passGate('/');
        [$ok, $p] = PowToken::parse($a->jar['abp'], 'pass');
        T::ok(!isset($p['fk']), 'nothing bound when off');
        $t = new Client($s->port);
        $t->ja4 = TB_CURL;
        $t->jar['abp'] = $a->jar['abp'];
        T::ok(t_is_app($t->get('/x')));
    });
});

T::test('no fingerprint available: IP-prefix binding + STRICTER per-cookie limit, never a hard failure', function () {
    t_srv(['AB_TLS_BIND' => 'enforce', 'AB_CID_RATE' => '10', 'AB_STRICT_RATE_PCT' => '50'], function (Server $s) {
        // cookie WITH a fingerprint, replayed on a request that carries none (e.g. a path that bypasses the fingerprinting proxy)
        $a = new Client($s->port);
        $a->ja4 = TB_CHROME;
        $a->passGate('/');
        $codes = [];
        $n = new Client($s->port);
        $n->jar['abp'] = $a->jar['abp'];                      // no CF-JA4 header at all
        for ($i = 0; $i < 7; $i++) {
            $codes[] = $n->get('/p' . $i)['status'];
        }
        T::eq([200, 200, 200, 200, 200, 429, 429], $codes, 'limit halved from 10 to 5 per minute, but never a challenge/ban');
        // and the same cookie WITH its fingerprint gets the normal limit
        $a2 = new Client($s->port, '198.51.100.9');
        $a2->ja4 = TB_CHROME;
        $a2->passGate('/');
        $ok = 0;
        for ($i = 0; $i < 9; $i++) {
            $ok += t_is_app($a2->get('/q' . $i)) ? 1 : 0;
        }
        T::eq(9, $ok, 'fingerprint present and matching: normal limit (10/min)');
    });
});

T::test('untrusted fingerprint sources are ignored: header from a non-proxy peer, AB_FP_TRUST=never', function () {
    foreach (['untrusted peer' => ['AB_TRUSTED_PROXIES' => '192.0.2.1'], 'trust never' => ['AB_FP_TRUST' => 'never']] as $label => $env) {
        t_srv(array_merge(['AB_TLS_BIND' => 'enforce'], $env), function (Server $s) use ($label) {
            $a = new Client($s->port);
            $a->ja4 = TB_CHROME;
            $a->passGate('/');
            [$ok, $p] = PowToken::parse($a->jar['abp'], 'pass');
            T::ok(!isset($p['fk']), "[$label] a forged / untrusted header is never turned into a binding");
            $t = new Client($s->port);
            $t->ja4 = TB_CURL;
            $t->jar['abp'] = $a->jar['abp'];
            T::ok(t_is_app($t->get('/x')), "[$label] nothing to compare");
        });
    }
});

T::test('JA3 fallback: soft by default (logged + strict limits), hard with AB_TLS_JA3_ENFORCE=1', function () {
    $ja3a = '579ccef312d18482fc42e2b822467aa7';
    $ja3b = 'e7d705a3286e19ea42f587b344ee6865';
    t_srv(['AB_TLS_BIND' => 'enforce'], function (Server $s) use ($ja3a, $ja3b) {
        $a = new Client($s->port);
        $a->ja3 = $ja3a;
        $a->passGate('/');
        [$ok, $p] = PowToken::parse($a->jar['abp'], 'pass');
        T::eq('ja3', $p['fk'] ?? null);
        $t = new Client($s->port);
        $t->ja3 = $ja3b;
        $t->jar['abp'] = $a->jar['abp'];
        T::ok(t_is_app($t->get('/x')), 'JA3 is unstable (extension order randomisation): soft mismatch never re-challenges');
        T::ok(count($s->logWhy('tls-ja3-soft')) >= 1);
    });
    t_srv(['AB_TLS_BIND' => 'enforce', 'AB_TLS_JA3_ENFORCE' => '1'], function (Server $s) use ($ja3a, $ja3b) {
        $a = new Client($s->port);
        $a->ja3 = $ja3a;
        $a->passGate('/');
        $t = new Client($s->port);
        $t->ja3 = $ja3b;
        $t->jar['abp'] = $a->jar['abp'];
        T::ok(t_is_challenge($t->get('/x')));
    });
});

T::test('rebinding keeps the cookie id, escalates the tier, and a flood revokes it (shared cookie-jar detection)', function () {
    t_srv(['AB_TLS_BIND' => 'enforce', 'AB_MAX_REBINDS' => '2'], function (Server $s) {
        $owner = new Client($s->port, '198.51.100.7');
        $owner->ja4 = TB_CHROME;
        $owner->passGate('/');
        [$ok, $p0] = PowToken::parse($owner->jar['abp'], 'pass');
        $cid = $p0['cid'];

        // worker 1 (other network): re-challenged at tier+1, solves, inherits the SAME cid
        $w1 = new Client($s->port, '203.0.113.10');
        $w1->ja4 = TB_CHROME;
        $w1->jar['abp'] = $owner->jar['abp'];
        $r = $w1->get('/x');
        T::ok(t_is_challenge($r));
        T::eq(9, Client::parseChallenge($r['body'])['bits'], 'tier 1 for the first rebind');
        $w1->solve($r['body'], '/x');
        [$ok, $p1] = PowToken::parse($w1->jar['abp'], 'pass');
        T::eq($cid, $p1['cid'], 'the new pass inherits the cookie id (so limits/revocation follow the identity)');
        T::ok(t_is_app($w1->get('/x')));

        // worker 2: second rebind => tier 2
        $w2 = new Client($s->port, '203.0.114.10');
        $w2->ja4 = TB_CHROME;
        $w2->jar['abp'] = $owner->jar['abp'];
        $r = $w2->get('/x');
        T::eq(10, Client::parseChallenge($r['body'])['bits'], 'tier 2 for the second rebind');
        $w2->solve($r['body'], '/x');

        // worker 3: AB_MAX_REBINDS reached => the id is revoked and everything holding it is forced to tier 3
        $w3 = new Client($s->port, '203.0.115.10');
        $w3->ja4 = TB_CHROME;
        $w3->jar['abp'] = $owner->jar['abp'];
        $r = $w3->get('/x');
        T::ok(t_is_challenge($r));
        T::eq(12, Client::parseChallenge($r['body'])['bits'], 'tier 3 (12 bits in the fast profile)');
        T::ok(count($s->logWhy('rebind-flood')) >= 1, 'revocation reason rebind-flood');
        T::ok(t_is_challenge($owner->get('/x')), 'the shared identity is revoked everywhere, including the owner (costs one solve)');
        // the revoked id is never inherited: solving gives a NEW cid
        $w3->solve($r['body'], '/x');
        [$ok, $p3] = PowToken::parse($w3->jar['abp'], 'pass');
        T::ok($p3['cid'] !== $cid);
    });
});
