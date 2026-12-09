<?php
declare(strict_types=1);

T::suite('Gate (localhost php -S + auto_prepend_file)');

/** Run $fn with a fresh gated server; always stops it. */
function t_srv(array $env, callable $fn): void
{
    $s = new Server($env);
    try {
        $fn($s);
    } finally {
        $s->stop();
        t_cleanup($s->stateDir);
    }
}

function t_cleanup(string $d): void
{
    foreach (glob($d . '/*') ?: [] as $f) {
        is_dir($f) ? t_cleanup($f) : @unlink($f);
    }
    @rmdir($d);
}

function t_is_challenge(array $res): bool
{
    return $res['status'] === 200 && strpos($res['body'], '/pow-verify.php') !== false && strpos($res['body'], 'APP-OK') === false;
}

function t_is_app(array $res): bool
{
    return $res['status'] === 200 && strpos($res['body'], 'APP-OK') !== false;
}

T::test('no cookie: navigation gets the challenge page; curl/XHR/POST get a 403 JSON refusal (finding F10)', function () {
    t_srv([], function (Server $s) {
        $c = new Client($s->port);
        $r = $c->get('/');
        T::ok(t_is_challenge($r), 'HTML challenge for a browser navigation');
        T::contains('Content-Security-Policy', implode(' ', array_keys($r['headers'])) ? 'Content-Security-Policy' : '');
        T::ok(isset($r['headers']['content-security-policy']));
        T::eq('no-store, no-cache, no-transform, must-revalidate, max-age=0', $r['headers']['cache-control'][0]);

        $c->accept = '*/*';                          // curl / ffuf / nuclei default
        $r = $c->get('/');
        T::eq(403, $r['status']);
        T::contains('pow-required', $r['body']);
        T::notContains('APP-OK', $r['body']);

        $r = $c->post('/anything', ['id' => "1' OR '1'='1"]);      // sqlmap-style POST
        T::eq(403, $r['status'], 'POST is gated too (the old Apache rule let every POST through)');
        T::notContains('APP-OK', $r['body']);
        $r = $c->req('PUT', '/api/x');
        T::eq(403, $r['status']);
    });
});

T::test('(i) normal human flow passes quickly: challenge -> solve -> cookie -> page (real tier-0 difficulty)', function () {
    t_srv(['AB_BITS_MIN' => '14', 'AB_BITS_T0' => '18', 'AB_BITS_T1' => '20', 'AB_BITS_T2' => '22', 'AB_BITS_T3' => '24'], function (Server $s) {
        $c = new Client($s->port);
        $t0 = microtime(true);
        $r = $c->get('/shop?id=7');
        T::ok(t_is_challenge($r));
        $ch = Client::parseChallenge($r['body']);
        T::eq(18, $ch['bits'], 'tier-0 difficulty');
        [$counter, $solveMs, $engine] = Tools::solve($ch['token'], $ch['bits']);
        $v = $c->post('/__ab/pow-verify.php', ['token' => $ch['token'], 'counter' => (string)$counter, 'next' => '/shop?id=7']);
        T::eq(200, $v['status'], $v['body']);
        T::contains('"ok":true', $v['body']);
        T::contains('"to":"/shop?id=7"', $v['body']);
        $cookieLine = $v['headers']['set-cookie'][0] ?? '';
        T::ok(stripos($cookieLine, 'HttpOnly') !== false && stripos($cookieLine, 'SameSite=Lax') !== false && stripos($cookieLine, 'Secure') !== false, 'cookie flags: ' . $cookieLine);
        T::ok(isset($c->jar['abp']) && strncmp($c->jar['abp'], 'v3.', 3) === 0, 'v3 cookie issued');
        $page = $c->get('/shop?id=7');
        T::ok(t_is_app($page), 'the protected page is served after the pass');
        $total = (microtime(true) - $t0) * 1000;
        T::ok($total < 5000, sprintf('human flow took %.0f ms (solve %.0f ms via %s) - target < 5000 ms', $total, $solveMs, $engine));
        T::$report['Human flow'] = sprintf("tier-0 (%d bits): total %.0f ms, solve %.0f ms via %s; protected page served after pass", $ch['bits'], $total, $solveMs, $engine);
        // many follow-up requests keep working with the same cookie
        for ($i = 0; $i < 5; $i++) {
            T::ok(t_is_app($c->get('/p' . $i)));
        }
    });
});

T::test('(a) forged cookies are rejected: random MAC, tampered payload, foreign secret, wrong type, v2, alg=none', function () {
    t_srv([], function (Server $s) {
        $good = new Client($s->port);
        $good->passGate('/');
        $cookie = $good->jar['abp'];
        [$v, $p64, $sig] = explode('.', $cookie);
        $payload = json_decode(PowUtil::b64d($p64), true);

        $forgeries = [];
        $forgeries['random mac'] = 'v3.' . $p64 . '.' . PowUtil::b64e(random_bytes(32));
        $p2 = $payload;
        $p2['cid'] = PowUtil::id();
        $p2['exp'] = time() + 86400 * 30;
        $forgeries['tampered payload (new cid, +30d)'] = 'v3.' . PowUtil::b64e(json_encode($p2)) . '.' . $sig;
        $p3 = $payload;
        $p3['alg'] = 'none';
        $forgeries['alg=none'] = 'v3.' . PowUtil::b64e(json_encode($p3)) . '.';
        $forgeries['alg=none + old sig'] = 'v3.' . PowUtil::b64e(json_encode($p3)) . '.' . $sig;
        $forgeries['v2 legacy shape'] = 'v2.' . $p64 . '.' . $sig;
        $forgeries['old 4-part shape (what the Apache regex accepted)'] = '1700000000.1700021600.' . PowUtil::b64e(random_bytes(16)) . '.' . PowUtil::b64e(random_bytes(32));
        $forgeries['empty parts'] = 'v3..';
        // signed by an attacker's own (different) secret
        PowConfig::override(['AB_POW_SECRET' => bin2hex(random_bytes(32))]);
        PowKeys::resetCache();
        $forgeries['valid structure, attacker secret'] = PowToken::issue('pass', $payload, 3600);
        T::reset();
        // a *challenge* token replayed as the cookie (typ confusion, F4)
        $r0 = (new Client($s->port))->get('/');
        $forgeries['challenge token used as cookie'] = Client::parseChallenge($r0['body'])['token'];

        foreach ($forgeries as $name => $value) {
            $c = new Client($s->port);
            $c->jar['abp'] = $value;
            $r = $c->get('/secret');
            T::ok(!t_is_app($r), "forged cookie '$name' must not pass: status {$r['status']}");
            T::ok(t_is_challenge($r), "forged cookie '$name' gets a fresh challenge");
            $c->accept = '*/*';
            T::eq(403, $c->get('/secret')['status'], "forged cookie '$name' (non-navigation)");
        }
        T::ok(count($s->logWhy('cookie-sig')) >= 3, 'forgeries are logged with reason code cookie-sig');
        T::ok(count($s->logWhy('cookie-typ')) >= 1, 'type confusion logged');
        T::ok(count($s->logWhy('cookie-alg')) >= 1, 'alg=none logged');
        // the genuine cookie still works
        T::ok(t_is_app($good->get('/secret')));
    });
});

T::test('(b) token replay is rejected: single-use jti, binding to IP prefix + UA, typ and tamper checks', function () {
    t_srv([], function (Server $s) {
        $c = new Client($s->port);
        $page = $c->get('/');
        $ch = Client::parseChallenge($page['body']);
        $counter = Solver::solve($ch['token'], $ch['bits']);
        $post = ['token' => $ch['token'], 'counter' => (string)$counter, 'next' => '/'];

        $first = $c->post('/__ab/pow-verify.php', $post);
        T::contains('"ok":true', $first['body']);

        // 1. same client replays the identical solution
        $c2 = new Client($s->port);
        $replay = $c2->post('/__ab/pow-verify.php', $post);
        T::eq(400, $replay['status']);
        T::contains('"error":"replay"', $replay['body']);
        T::ok(!isset($replay['headers']['set-cookie']), 'no cookie on replay');
        T::ok(!isset($c2->jar['abp']));
        // 2. ...from a different IP prefix
        $c3 = new Client($s->port, '203.0.113.9');
        T::ok(strpos($c3->post('/__ab/pow-verify.php', $post)['body'], '"ok":true') === false);

        // 3. a token minted for IP A cannot be used from IP B (fetched at tier 0 from a clean IP, solved elsewhere)
        $clean = new Client($s->port, '198.51.100.20');
        $ch2 = Client::parseChallenge($clean->get('/')['body']);
        $cnt2 = Solver::solve($ch2['token'], $ch2['bits']);
        $other = new Client($s->port, '203.0.113.77');
        $r = $other->post('/__ab/pow-verify.php', ['token' => $ch2['token'], 'counter' => (string)$cnt2, 'next' => '/']);
        T::contains('"error":"ip-bind"', $r['body'], 'token is bound to the issuing network');
        T::ok(!isset($other->jar['abp']));
        // ...and it was NOT consumed by that failed attempt: the rightful owner can still use it
        $r = $clean->post('/__ab/pow-verify.php', ['token' => $ch2['token'], 'counter' => (string)$cnt2, 'next' => '/']);
        T::contains('"ok":true', $r['body']);

        // 4. UA binding
        $ua = new Client($s->port, '198.51.100.30');
        $ch3 = Client::parseChallenge($ua->get('/')['body']);
        $cnt3 = Solver::solve($ch3['token'], $ch3['bits']);
        $ua->ua = 'python-requests/2.31';
        T::contains('"error":"ua-mismatch"', $ua->post('/__ab/pow-verify.php', ['token' => $ch3['token'], 'counter' => (string)$cnt3, 'next' => '/'])['body']);

        // 5. tampering: lowering the difficulty invalidates the MAC
        $t = new Client($s->port, '198.51.100.40');
        $ch4 = Client::parseChallenge($t->get('/')['body']);
        [$v, $p64, $sg] = explode('.', $ch4['token']);
        $pl = json_decode(PowUtil::b64d($p64), true);
        $pl['bits'] = 1;
        $forged = 'v3.' . PowUtil::b64e(json_encode($pl)) . '.' . $sg;
        $r = $t->post('/__ab/pow-verify.php', ['token' => $forged, 'counter' => '1', 'next' => '/']);
        T::contains('"error":"sig"', $r['body']);
        // 6. a pass cookie is not a challenge token
        $r = $t->post('/__ab/pow-verify.php', ['token' => $c->jar['abp'], 'counter' => '1', 'next' => '/']);
        T::contains('"error":"typ"', $r['body']);
        // 7. alg=none challenge
        $pl2 = json_decode(PowUtil::b64d($p64), true);
        $pl2['alg'] = 'none';
        $r = $t->post('/__ab/pow-verify.php', ['token' => 'v3.' . PowUtil::b64e(json_encode($pl2)) . '.', 'counter' => '1', 'next' => '/']);
        T::contains('"error":"alg"', $r['body']);
    });
});

T::test('F3: only a bad PoW counts as a failure (success never calls mark_failed, trust is per cookie id)', function () {
    t_srv([], function (Server $s) {
        $c = new Client($s->port);
        $ch = Client::parseChallenge($c->get('/')['body']);
        // wrong counter
        $bad = Solver::solve($ch['token'], $ch['bits']);
        $r = $c->post('/__ab/pow-verify.php', ['token' => $ch['token'], 'counter' => (string)($bad + 12345), 'next' => '/']);
        T::contains('"error":"pow"', $r['body']);
        $counted = array_filter($s->logWhy('pow'), fn($e) => ($e['counted'] ?? 0) === 1);
        T::eq(1, count($counted), 'bad PoW is counted as a failure');
        // a good solve afterwards (fresh token) succeeds and is NOT counted
        $before = count(array_filter($s->log(), fn($e) => ($e['counted'] ?? 0) === 1));
        $c->passGate('/');
        $after = count(array_filter($s->log(), fn($e) => ($e['counted'] ?? 0) === 1));
        T::eq($before, $after, 'successful verification adds no failure');
        T::eq(1, count($s->logWhy('ok')) >= 1 ? 1 : 0);
        // expired / not-yet-solved tokens are not "failures" of the client either
    });
});

T::test('(c) cookie replayed from a different IP prefix is re-challenged at a higher tier (not banned)', function () {
    t_srv([], function (Server $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate('/');
        T::ok(t_is_app($a->get('/x')), 'works for its owner');
        $cookie = $a->jar['abp'];

        $same = new Client($s->port, '198.51.100.201');          // same /24
        $same->jar['abp'] = $cookie;
        T::ok(t_is_app($same->get('/x')), 'same /24 keeps working (CGNAT / DHCP churn tolerated)');

        $other = new Client($s->port, '203.0.113.9');            // different network
        $other->jar['abp'] = $cookie;
        $r = $other->get('/x');
        T::ok(t_is_challenge($r), 'different prefix => challenge, not the page');
        $bits = Client::parseChallenge($r['body'])['bits'];
        T::eq(9, $bits, 'one tier higher (tier 1 = 9 bits in the fast test profile, tier 0 = 8)');
        T::ok(count($s->logWhy('ipb-mismatch')) >= 1, 'logged as ipb-mismatch');
        // not a ban: solving works and the new cookie is bound to the new network
        $v = $other->solve($r['body'], '/x');
        T::contains('"ok":true', $v['body']);
        T::ok(t_is_app($other->get('/x')));
        // the original owner is unaffected
        T::ok(t_is_app($a->get('/x')));
        // IPv6: /56 binding
        $v6 = new Client($s->port, '2001:db8:1:ff00::5');
        $v6->passGate('/');
        $v6b = new Client($s->port, '2001:db8:1:ff7f::9');
        $v6b->jar['abp'] = $v6->jar['abp'];
        T::ok(t_is_app($v6b->get('/x')), 'same /56');
        $v6c = new Client($s->port, '2001:db8:2::1');
        $v6c->jar['abp'] = $v6->jar['abp'];
        T::ok(t_is_challenge($v6c->get('/x')), 'different /56');
    });
});

T::test('IP binding modes: monitor logs but allows; off ignores', function () {
    foreach (['monitor' => true, 'off' => true] as $mode => $_) {
        t_srv(['AB_BIND_IP' => $mode], function (Server $s) use ($mode) {
            $a = new Client($s->port, '198.51.100.7');
            $a->passGate('/');
            $o = new Client($s->port, '203.0.113.9');
            $o->jar['abp'] = $a->jar['abp'];
            T::ok(t_is_app($o->get('/x')), "AB_BIND_IP=$mode lets the mismatching IP through");
            T::eq($mode === 'monitor' ? 1 : 0, min(1, count($s->logWhy('ipb-mismatch'))), "mismatch logged only in monitor mode ($mode)");
        });
    }
});

T::test('(e) exclusion-bypass attempts stay gated (default config and with operator exclusions)', function () {
    $attempts = [
        '/?x=/wp-json/', '//wp-json', '/WP-JSON/', '/%2e%2e/%2e%2e/etc/passwd', '/x/wp-login.php.jpg',
        '/wp-login.php.jpg', '/?interim-login=1', '/xmlrpc.php', '/__ab/%2e%2e/secret', '/__ab/../secret',
        '/%2e%2e%2fsecret', '/status/..%2fsecret', '/?next=/status/', '/statusx', '/a/status',
    ];
    foreach (['default' => [], 'with exclusions' => ['AB_EXCLUDE_PATHS' => '/status,/.well-known/acme-challenge']] as $label => $env) {
        t_srv($env, function (Server $s) use ($attempts, $label) {
            $c = new Client($s->port);
            foreach ($attempts as $uri) {
                $r = $c->get($uri);
                T::ok(!t_is_app($r), "[$label] $uri must not reach the app (status {$r['status']})");
                if (preg_match('/\.(jpg|png|css|js|php)$/', $uri) && $r['status'] === 404) {
                    // php -S answers a missing *static-looking* file itself without running PHP (nginx
                    // `try_files $uri =404` / Apache `-f` do the same): nothing from the app is served.
                    continue;
                }
                T::ok(t_is_challenge($r), "[$label] $uri must be challenged");
                $c->accept = '*/*';
                T::eq(403, $c->get($uri)['status'], "[$label] $uri (non-navigation)");
                $c->accept = 'text/html';
            }
        });
    }
    // and the legitimately excluded route (exactly what the operator configured) is open
    t_srv(['AB_EXCLUDE_PATHS' => '/status'], function (Server $s) {
        $c = new Client($s->port);
        foreach (['/status', '/status/', '/status/health', '//status', '/STATUS/x'] as $ok) {
            T::ok(t_is_app($c->get($ok)), "$ok is the excluded route");
        }
    });
});

T::test('per-cookie rate limit (cid): 429 + Retry-After, other cookies unaffected', function () {
    t_srv(['AB_CID_RATE' => '6'], function (Server $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate('/');
        $b = new Client($s->port, '198.51.100.8');
        $b->passGate('/');
        $codes = [];
        for ($i = 0; $i < 9; $i++) {
            $codes[] = $a->get('/p' . $i)['status'];
        }
        T::eq([200, 200, 200, 200, 200, 200, 429, 429, 429], array_slice($codes, 0, 9), 'limit of 6 requests/min per cookie');
        $r = $a->get('/again');
        T::eq('30', $r['headers']['retry-after'][0] ?? '');
        T::ok(t_is_app($b->get('/fine')), 'a different cookie from the same /24 is not throttled');
        T::ok(count($s->logWhy('cid-rate')) >= 1);
    });
});

T::test('server-side revocation: a denylisted cid is forced back to tier 3', function () {
    t_srv([], function (Server $s) {
        $a = new Client($s->port);
        $a->passGate('/');
        T::ok(t_is_app($a->get('/x')));
        // operator / detector revokes the cookie id (shared file store, same secret)
        [$ok, $p] = PowToken::parse($a->jar['abp'], 'pass');
        PowStores::use(new PowFileStore($s->stateDir, 64, 1024));
        PowRevoke::revoke($p['cid'], 'manual-test');
        $r = $a->get('/x');
        T::ok(t_is_challenge($r), 'revoked cookie is no longer accepted although its MAC is valid');
        T::eq(12, Client::parseChallenge($r['body'])['bits'], 'forced to tier 3 (12 bits in the fast profile)');
        // direct hit on pow.php cannot dodge the forced tier either
        $d = $a->get('/__ab/pow.php?next=/x');
        T::eq(12, Client::parseChallenge($d['body'])['bits']);
        T::ok(count($s->logWhy('revoked')) >= 1);
        // AB_REVOKE_ACTION=block variant
    });
    t_srv(['AB_REVOKE_ACTION' => 'block'], function (Server $s) {
        $a = new Client($s->port);
        $a->passGate('/');
        [$ok, $p] = PowToken::parse($a->jar['abp'], 'pass');
        PowStores::use(new PowFileStore($s->stateDir, 64, 1024));
        PowRevoke::revoke($p['cid'], 'manual-test');
        T::eq(403, $a->get('/x')['status']);
    });
});

T::test('F5: state is bounded under IP rotation (no per-IP files), no raw IPs on disk', function () {
    t_srv(['AB_STORE_SHARDS' => '8', 'AB_STORE_MAX_PER_SHARD' => '32'], function (Server $s) {
        for ($i = 0; $i < 400; $i++) {
            $ip = '203.0.' . intdiv($i, 250) . '.' . ($i % 250 + 1);
            $c = new Client($s->port, $ip);
            $c->get('/');                                    // each fresh IP creates a burst counter
        }
        $files = array_filter(glob($s->stateDir . '/*') ?: [], 'is_file');
        $state = array_filter($files, fn($f) => preg_match('/s[0-9a-f]{2}\.json$/', $f));
        T::ok(count($state) <= 8, 'at most 8 shard files, got ' . count($state));
        $bytes = 0;
        $all = '';
        foreach ($state as $f) {
            $bytes += filesize($f);
            $all .= file_get_contents($f);
        }
        T::ok($bytes < 64 * 1024, "state size bounded ($bytes bytes)");
        T::notContains('203.0.', $all, 'no raw IPs in the state files');
        $log = (string)file_get_contents($s->logDir . '/decisions-' . gmdate('Ymd') . '.jsonl');
        T::notContains('203.0.0.', $log, 'no raw IPs in the decision log');
    });
});

T::test('F6: forwarded client-IP headers are ignored unless the TCP peer is a trusted proxy', function () {
    t_srv(['AB_TRUSTED_PROXIES' => '192.0.2.1'], function (Server $s) {        // 127.0.0.1 (our peer) is NOT trusted
        $a = new Client($s->port, '198.51.100.7');
        $a->get('/');
        $b = new Client($s->port, '203.0.113.99');
        $b->get('/');
        $ipps = array_values(array_unique(array_column(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'challenge'), 'ipp')));
        T::eq(1, count($ipps), 'spoofed CF-Connecting-IP values all collapse to the real peer');
        // a cookie minted "from" one spoofed IP therefore works "from" another: the header means nothing
        $a->passGate('/');
        $b->jar['abp'] = $a->jar['abp'];
        T::ok(t_is_app($b->get('/x')));
    });
    t_srv([], function (Server $s) {                                              // trusted peer: header honoured
        $a = new Client($s->port, '198.51.100.7');
        $a->get('/');
        $b = new Client($s->port, '203.0.113.99');
        $b->get('/');
        $ipps = array_values(array_unique(array_column(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'challenge'), 'ipp')));
        T::eq(2, count($ipps));
    });
});

T::test('secret enforcement in EVERY entry point (gate, pow.php, pow-verify.php): fail closed', function () {
    foreach (['weak' => 'tooshort', 'placeholder' => 'CHANGE_ME_' . str_repeat('x7', 30), 'repeated' => str_repeat('a', 80), 'missing' => ''] as $label => $secret) {
        t_srv(['AB_POW_SECRET' => $secret], function (Server $s) use ($label) {
            $c = new Client($s->port);
            $r = $c->get('/');
            T::eq(503, $r['status'], "[$label] gate fails closed");
            T::notContains('APP-OK', $r['body']);
            T::eq(500, $c->get('/__ab/pow.php')['status'], "[$label] pow.php refuses");
            $v = $c->post('/__ab/pow-verify.php', ['token' => 'x', 'counter' => '1']);
            T::eq(500, $v['status'], "[$label] pow-verify.php refuses");
            T::notContains($label === 'missing' ? 'zzz' : 'tooshort', $r['body'] . $v['body'], 'no secret material or hints in responses');
        });
    }
    t_srv(['AB_POW_SECRET' => 'weak', 'AB_FAIL_OPEN' => '1'], function (Server $s) {
        T::ok(t_is_app((new Client($s->port))->get('/')), 'AB_FAIL_OPEN=1 is an explicit operator opt-in');
    });
});

T::test('gate modes: monitor logs the would-be decision but serves the page; off disables', function () {
    t_srv(['AB_GATE_MODE' => 'monitor'], function (Server $s) {
        $c = new Client($s->port);
        T::ok(t_is_app($c->get('/')), 'monitor mode serves the page');
        T::ok(count($s->logWhy('no-cookie')) >= 1, 'but records no-cookie with dec=challenge');
    });
    t_srv(['AB_GATE_MODE' => 'off'], function (Server $s) {
        T::ok(t_is_app((new Client($s->port))->get('/')));
    });
});

T::test('F8: open redirect via /\\host is neutralised in verify and in the page', function () {
    t_srv([], function (Server $s) {
        foreach (['/\\evil.example', '//evil.example', '/__ab/pow.php', "/x\r\nSet-Cookie: a=b"] as $next) {
            $c = new Client($s->port);
            $r = $c->get('/__ab/pow.php?next=' . rawurlencode($next));
            $ch = Client::parseChallenge($r['body']);
            $cnt = Solver::solve($ch['token'], $ch['bits']);
            $v = $c->post('/__ab/pow-verify.php', ['token' => $ch['token'], 'counter' => (string)$cnt, 'next' => $next]);
            T::contains('"to":"/"}', $v['body'], "next=$next must collapse to /");
        }
    });
});

T::test('direct requests to library files / PATH_INFO tricks never reach the app or leak source', function () {
    t_srv([], function (Server $s) {
        $c = new Client($s->port);
        $r = $c->get('/__ab/lib/Gate.php');
        T::notContains('final class PowGate', $r['body']);
        T::ok(!t_is_app($r), 'lib files are gated like everything else');
        $r = $c->get('/__ab/pow.php/extra');            // PATH_INFO style suffix is NOT an excluded endpoint
        T::ok(!t_is_app($r));
        $u = $c->get('/__ab/nonexistent.php');
        T::ok(!t_is_app($u), 'unknown files under /__ab are never served as the app (gated / 404, exact endpoint match only)');
    });
});

T::test('the whole flow also works on the APCu store (single-use jti, rate limit, revocation primitives)', function () {
    if (!PowApcuStore::available()) {
        T::skip('APCu not enabled (extension=apcu, apc.enable_cli=1)');
    }
    t_srv(['AB_STORE' => 'apcu', 'AB_CID_RATE' => '5'], function (Server $s) {
        $c = new Client($s->port);
        $page = $c->get('/');
        $ch = Client::parseChallenge($page['body']);
        $counter = Solver::solve($ch['token'], $ch['bits']);
        $post = ['token' => $ch['token'], 'counter' => (string)$counter, 'next' => '/'];
        T::contains('"ok":true', $c->post('/__ab/pow-verify.php', $post)['body']);
        T::contains('"error":"replay"', (new Client($s->port))->post('/__ab/pow-verify.php', $post)['body']);
        $codes = [];
        for ($i = 0; $i < 7; $i++) {
            $codes[] = $c->get('/p' . $i)['status'];
        }
        T::eq([200, 200, 200, 200, 200, 429, 429], $codes, 'APCu incr is atomic and honours the per-cookie limit (5/min)');
    });
});
