<?php
declare(strict_types=1);

T::suite('Detection + revocation (integration)');

/** URL of the beacon image from the Link header of a response, or null. */
function td_beacon_url(array $res): ?string
{
    foreach ($res['headers']['link'] ?? [] as $l) {
        if (preg_match('/<([^>]+beacon\.php\?t=[^>]+)>;\s*rel=preload;\s*as=image/', $l, $m)) {
            return $m[1];
        }
    }
    return null;
}

/** 'app' | 'challenge' | 'blocked' | 'other' */
function td_kind(array $res): string
{
    if (t_is_app($res)) {
        return 'app';
    }
    if (t_is_challenge($res)) {
        return 'challenge';
    }
    return $res['status'] === 403 && strpos($res['body'], 'Forbidden') !== false ? 'blocked' : 'other';
}

T::test('(g) honeypot hit REVOKES the pass cookie (enforce), blocks the address, answers a plain 404, and logs', function () {
    t_srv(['AB_HONEYPOT_MODE' => 'enforce', 'AB_HONEYPOT_BLOCK_IP' => '0'], function (Server $s) {
        $c = new Client($s->port, '198.51.100.7');
        $c->passGate('/');
        T::eq('app', td_kind($c->get('/x')), 'the cookie works before the hit');
        [$ok, $p] = PowToken::parse($c->jar['abp'], 'pass');

        $r = $c->get('/.git/config');                                   // the agent probes a decoy
        T::eq(404, $r['status']);
        T::eq('Not Found.', $r['body'], 'nothing tells the client it was a trap');
        T::eq('challenge', td_kind($c->get('/x')), 'the SAME valid cookie is now revoked: back to a challenge');
        T::eq(12, Client::parseChallenge($c->get('/x')['body'])['bits'], 'forced to the hardest tier (tier 3 = 12 bits in the fast profile)');
        $hp = $s->logWhy('hit');
        T::ok(count($hp) >= 1 && $hp[0]['ev'] === 'honeypot' && $hp[0]['mode'] === 'enforce', 'honeypot hit logged');
        $rev = array_values(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'revoke' && ($e['why'] ?? '') === 'honeypot'));
        T::eq(1, count($rev), 'revocation logged with reason code honeypot');
        // the revoked id is never inherited: solving gives a NEW cookie id
        $c->solve($c->get('/x')['body'], '/x');
        [$ok2, $p2] = PowToken::parse($c->jar['abp'], 'pass');
        T::ok($p2['cid'] !== $p['cid']);
        // a fresh visitor from the offender's network starts higher (prefix penalty folds into the score/tier)
        $n = new Client($s->port, '198.51.100.99');
        T::eq(9, Client::parseChallenge($n->get('/')['body'])['bits'], 'penalty on the prefix => tier 1 instead of tier 0');
        $other = new Client($s->port, '203.0.113.9');
        T::eq(8, Client::parseChallenge($other->get('/')['body'])['bits'], 'other networks are unaffected');
    });
});

T::test('(g) honeypot: default blocks the address for a TTL (403), also for cookie-less scanners; decoys are segment-aware', function () {
    t_srv(['AB_HONEYPOT_MODE' => 'enforce'], function (Server $s) {
        $scanner = new Client($s->port, '198.51.100.50', 'Mozilla/5.0 (compatible; scanner)');
        T::eq(404, $scanner->get('/backup.sql')['status']);
        T::eq('blocked', td_kind($scanner->get('/')), 'blocked for the TTL');
        $scanner->accept = '*/*';
        T::eq(403, $scanner->get('/anything')['status']);
        $good = new Client($s->port, '198.51.100.51');
        T::eq('challenge', td_kind($good->get('/')), 'other addresses are unaffected');
        // paths that merely LOOK similar are not decoys: requesting them neither revokes the cookie nor blocks the address
        // (php -S answers some of them itself because they look like static files; a real front controller would serve the app)
        foreach (['/environment', '/.envx', '/a/.env', '/backup.sql.txt', '/.gitignore', '/.github/x'] as $i => $legit) {
            $c = new Client($s->port, '198.51.101.' . (60 + $i));
            $c->passGate('/');
            $c->get($legit);
            T::eq('app', td_kind($c->get('/after')), "$legit is not a decoy: the cookie is still valid and the address not blocked");
        }
        T::eq(404, (new Client($s->port, '198.51.100.61'))->get('/.env.local')['status'], '.env.local is a decoy');
        T::eq(404, (new Client($s->port, '198.51.100.62'))->get('/.git/logs/HEAD')['status'], 'everything below /.git is a decoy');
        T::eq(404, (new Client($s->port, '198.51.100.53'))->get('/internal-backup/x/y')['status'], 'sub-paths of a decoy are decoys');
        $direct = (new Client($s->port, '198.51.100.54'))->get('/__ab/honeypot.php');
        T::eq(404, $direct['status'], 'the landing endpoint also answers 404 (and registers the hit)');
        T::ok(count(array_filter($s->logWhy('hit'), fn($e) => ($e['how'] ?? '') === 'endpoint')) >= 1);
    });
});

T::test('honeypot monitor (default): the hit is logged, nothing else changes; mode off ignores it', function () {
    t_srv([], function (Server $s) {
        $c = new Client($s->port, '198.51.100.7');
        $c->passGate('/');
        $r = $c->get('/.env');
        T::eq(404, $r['status'], 'the decoy URL itself always answers a plain 404 (it is routed to honeypot.php)');
        T::eq('app', td_kind($c->get('/x')), 'monitor mode: the cookie is still valid and the address is not blocked');
        $hp = $s->logWhy('hit');
        T::ok(count($hp) >= 1 && $hp[0]['mode'] === 'monitor');
        T::eq([], $s->logWhy('honeypot'), 'no revocation in monitor mode');
        T::eq(0, count(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'revoke')));
    });
    t_srv(['AB_HONEYPOT_MODE' => 'off'], function (Server $s) {
        $c = new Client($s->port, '198.51.100.7');
        $c->passGate('/');
        $c->get('/.env');
        T::eq('app', td_kind($c->get('/x')));
        T::eq(0, count($s->logWhy('hit')), 'mode off: not even logged');
    });
});

T::test('hidden honeypot link is injected into HTML pages (opt-in) and is unreachable by humans, keyboards and screen readers', function () {
    t_srv(['AB_HONEYPOT_INJECT' => '1'], function (Server $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        $r = $c->get('/page');
        T::ok(preg_match('#<a href="/internal-backup/" aria-hidden="true" tabindex="-1" rel="nofollow noindex"[^>]*left:-10000px#', $r['body']) === 1, 'link present');
        T::ok(strpos($r['body'], 'internal-backup') < strpos($r['body'], '</body>'), 'before </body>');
        $c->accept = '*/*';
        T::notContains('internal-backup', $c->get('/page')['body'], 'not injected into non-navigation responses');
    });
    t_srv([], function (Server $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        T::notContains('internal-backup', $c->get('/page')['body'], 'off by default');
    });
});

T::test('(h) a ZERO-BEACON client is flagged and revoked; a client that loads the beacon is not (asset-ratio)', function () {
    t_srv(['AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_REVOKE_SCORE' => '30'], function (Server $s) {
        // curl-like: perfectly valid cookie, never fetches the beacon
        $tool = new Client($s->port, '198.51.100.7');
        $tool->passGate('/');
        $kinds = [];
        for ($i = 1; $i <= 5; $i++) {
            $kinds[] = td_kind($tool->get('/page' . $i));
        }
        T::eq(['app', 'app', 'challenge', 'challenge', 'challenge'], $kinds, 'flagged on the 3rd HTML load without a single beacon, then forced to a harder challenge');
        $sig = array_values(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'signal' && ($e['why'] ?? '') === 'beacon-missing'));
        T::eq(1, count($sig), 'one signal line (not one per request)');
        T::eq(30, $sig[0]['pts']);
        T::ok(count(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'revoke' && ($e['why'] ?? '') === 'score:beacon-missing')) === 1, 'revocation reason score:beacon-missing');
        T::eq(12, Client::parseChallenge($tool->get('/x')['body'])['bits'], 'tier 3');

        // browser-like: fetches the beacon the Link header points at, after every load
        $browser = new Client($s->port, '198.51.100.8');
        $browser->passGate('/');
        for ($i = 1; $i <= 12; $i++) {
            $page = $browser->get('/page' . $i);
            T::eq('app', td_kind($page), "browser load $i");
            $url = td_beacon_url($page);
            T::ok($url !== null, 'Link: rel=preload; as=image on HTML navigations');
            $img = $browser->get($url, ['Accept' => 'image/avif,image/webp,*/*']);
            T::eq(200, $img['status']);
        }
        T::eq(1, count(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'revoke')), 'only the tool was revoked');
    });
});

T::test('beacon endpoint: 43-byte GIF, never cached, token identical for every visitor, header only on navigations', function () {
    t_srv(['AB_BEACON_MODE' => 'enforce'], function (Server $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate('/');
        $b = new Client($s->port, '198.51.100.8');
        $b->passGate('/');
        $pa = $a->get('/p');
        $pb = $b->get('/p');
        T::eq(td_beacon_url($pa), td_beacon_url($pb), 'byte-identical Link header for different visitors (cache-safe)');
        $img = $a->get(td_beacon_url($pa), ['Accept' => 'image/*']);
        T::eq('image/gif', $img['headers']['content-type'][0]);
        T::eq(43, strlen($img['body']));
        T::eq("GIF89a", substr($img['body'], 0, 6));
        T::contains('no-store', $img['headers']['cache-control'][0]);
        T::ok(!isset($img['headers']['set-cookie']), 'the beacon never sets cookies');
        // garbage / missing token still answers the same bytes (no oracle) but credits nobody
        $bad = $a->get('/__ab/beacon.php?t=garbage', ['Accept' => 'image/*']);
        T::eq(43, strlen($bad['body']));
        // not on non-navigations (XHR, curl) and not on HEAD
        $a->accept = '*/*';
        T::ok(td_beacon_url($a->get('/p')) === null, 'no Link header for non-navigation requests');
        $a->accept = 'text/html';
        T::ok(td_beacon_url($a->req('HEAD', '/p')) === null, 'no Link header on HEAD');
        // off => no header
    });
    t_srv(['AB_BEACON_MODE' => 'off'], function (Server $s) {
        $a = new Client($s->port);
        $a->passGate('/');
        T::ok(td_beacon_url($a->get('/p')) === null);
    });
});

T::test('beacon in monitor (default): signals and "would revoke" are logged, nothing is revoked', function () {
    t_srv(['AB_BEACON_MIN_LOADS' => '3', 'AB_REVOKE_SCORE' => '30'], function (Server $s) {
        $tool = new Client($s->port);
        $tool->passGate('/');
        for ($i = 1; $i <= 6; $i++) {
            T::eq('app', td_kind($tool->get('/page' . $i)), 'monitor never changes the response');
        }
        $m = array_values(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'monitor' && ($e['why'] ?? '') === 'beacon-missing'));
        T::eq(1, count($m));
        T::eq('monitor', $m[0]['mode']);
        T::eq(1, count($s->logWhy('would-revoke')), 'the combined score WOULD have revoked');
        T::eq(0, count(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'revoke')));
    });
});

T::test('velocity: a burst far above human speed is flagged and revoked (enforce)', function () {
    t_srv(['AB_VELOCITY_MODE' => 'enforce', 'AB_VELOCITY_MAX' => '5', 'AB_VELOCITY_WINDOW' => '60', 'AB_REVOKE_SCORE' => '25'], function (Server $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        $kinds = [];
        for ($i = 1; $i <= 8; $i++) {
            $kinds[] = td_kind($c->get('/p' . $i));
        }
        T::eq(['app', 'app', 'app', 'app', 'app', 'challenge', 'challenge', 'challenge'], $kinds);
        T::ok(count(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'signal' && ($e['why'] ?? '') === 'velocity')) === 1);
        $slow = new Client($s->port, '198.51.100.9');
        $slow->passGate('/');
        for ($i = 1; $i <= 4; $i++) {
            T::eq('app', td_kind($slow->get('/s' . $i)), 'a human pace is never flagged');
        }
    });
});

T::test('404 ratio: a client that mostly asks for things that do not exist is flagged (recorded by the shutdown hook)', function () {
    t_srv(['AB_RATIO404_MODE' => 'enforce', 'AB_RATIO404_MIN' => '8', 'AB_RATIO404_PCT' => '50', 'AB_REVOKE_SCORE' => '35'], function (Server $s) {
        $fuzz = new Client($s->port, '198.51.100.7');
        $fuzz->passGate('/');
        $kinds = [];
        for ($i = 1; $i <= 10; $i++) {
            $kinds[] = $fuzz->get('/missing-page')['status'] === 404 ? '404' : 'challenge';
        }
        T::ok(in_array('challenge', $kinds, true), 'revoked once >= 50% of >= 8 gated responses were 404: ' . implode(',', $kinds));
        T::eq('404', $kinds[0]);
        T::ok(count(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'signal' && ($e['why'] ?? '') === 'ratio404')) === 1);
        // ordinary browsing with the odd 404 is fine (3 of 12)
        $user = new Client($s->port, '198.51.100.8');
        $user->passGate('/');
        for ($i = 1; $i <= 12; $i++) {
            $res = $user->get($i % 4 === 0 ? '/missing-page' : '/ok' . $i);
            T::ok(in_array(td_kind($res), ['app', 'other'], true) && $res['status'] !== 403 || $res['status'] === 404, "normal browsing $i");
        }
        T::eq('app', td_kind($user->get('/fine')), 'not flagged');
    });
});

T::test('default-tool User-Agents are SCORED (tier up), never blocked; only an EMPTY UA is refused - and only in enforce mode', function () {
    t_srv(['AB_UA_MODE' => 'enforce'], function (Server $s) {
        $browser = new Client($s->port, '198.51.100.7');
        $tool = new Client($s->port, '198.51.100.8', 'python-requests/2.31.0');
        $sqlmap = new Client($s->port, '198.51.100.9', 'sqlmap/1.7.11#stable (https://sqlmap.org)');
        T::eq(8, Client::parseChallenge($browser->get('/')['body'])['bits'], 'browser: tier 0');
        $r = $tool->get('/');
        T::ok(t_is_challenge($r), 'a tool UA still gets a normal challenge page (not blocked)');
        T::eq(9, Client::parseChallenge($r['body'])['bits'], 'but one tier up (score 30)');
        T::eq(9, Client::parseChallenge($sqlmap->get('/')['body'])['bits']);
        $empty = new Client($s->port, '198.51.100.10', '');
        $r = $empty->get('/');
        T::eq(403, $r['status'], 'empty UA: the one hard block');
        T::eq('Forbidden.', $r['body']);
        T::ok(count($s->logWhy('empty-ua')) >= 1);
    });
    t_srv([], function (Server $s) {                                    // monitor (default): nothing changes
        $tool = new Client($s->port, '198.51.100.8', 'python-requests/2.31.0');
        T::eq(8, Client::parseChallenge($tool->get('/')['body'])['bits'], 'monitor: no score change');
        $empty = new Client($s->port, '198.51.100.10', '');
        T::ok(t_is_challenge($empty->get('/')), 'monitor: an empty UA is logged, not blocked');
        T::ok(count(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'monitor' && ($e['why'] ?? '') === 'empty-ua')) >= 1);
    });
});

T::test('signals FOLD into one score: tool UA + zero beacons + burst cross the default threshold (80) although each alone does not', function () {
    t_srv(['AB_UA_MODE' => 'enforce', 'AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_VELOCITY_MODE' => 'enforce', 'AB_VELOCITY_MAX' => '5', 'AB_VELOCITY_WINDOW' => '60'], function (Server $s) {
        $scanner = new Client($s->port, '198.51.100.7', 'python-requests/2.31.0');
        $scanner->passGate('/');
        $kinds = [];
        for ($i = 1; $i <= 8; $i++) {
            $kinds[] = td_kind($scanner->get('/p' . $i));
        }
        T::eq(['app', 'app', 'app', 'app', 'app', 'challenge', 'challenge', 'challenge'], $kinds, 'ua-tool 30 -> +beacon 30 (60) -> +velocity 25 (85 >= 80): revoked on the 6th request');
        $rev = array_values(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'revoke'));
        T::eq(1, count($rev));
        foreach (['ua-tool', 'beacon-missing', 'velocity'] as $sig) {
            T::contains($sig, $rev[0]['why']);
        }
        $sigs = array_map(fn($e) => $e['why'], array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'signal'));
        sort($sigs);
        T::eq(['beacon-missing', 'ua-tool', 'velocity'], array_values($sigs));
    });
    t_srv(['AB_UA_MODE' => 'enforce', 'AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_REVOKE_ACTION' => 'block'], function (Server $s) {
        $scanner = new Client($s->port, '198.51.100.7', 'python-requests/2.31.0');
        $scanner->passGate('/');
        for ($i = 1; $i <= 4; $i++) {
            T::eq('app', td_kind($scanner->get('/p' . $i)), 'ua-tool 30 + beacon 30 = 60 < 80: still allowed');
        }
    });
    t_srv(['AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '3', 'AB_REVOKE_SCORE' => '30', 'AB_REVOKE_ACTION' => 'block'], function (Server $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        $codes = [];
        for ($i = 1; $i <= 4; $i++) {
            $codes[] = $c->get('/p' . $i)['status'];
        }
        T::eq([200, 200, 403, 403], $codes, 'AB_REVOKE_ACTION=block answers 403 instead of a tier-3 challenge');
    });
});

T::test('privacy: detection logs carry reason codes and hashed ids only', function () {
    t_srv(['AB_HONEYPOT_MODE' => 'enforce', 'AB_BEACON_MODE' => 'enforce', 'AB_BEACON_MIN_LOADS' => '2', 'AB_REVOKE_SCORE' => '30', 'AB_UA_MODE' => 'enforce'], function (Server $s) {
        $c = new Client($s->port, '198.51.100.77', 'python-requests/2.31.0');
        $c->passGate('/');
        $cid = PowToken::parse($c->jar['abp'], 'pass')[1]['cid'];
        for ($i = 1; $i <= 3; $i++) {
            $c->get('/p' . $i);
        }
        $c->get('/.env');
        $raw = (string)file_get_contents($s->logDir . '/decisions-' . gmdate('Ymd') . '.jsonl');
        foreach (['198.51.100.77', 'python-requests', $cid, 'abp=', 'v3.'] as $leak) {
            T::notContains($leak, $raw, "log leaks $leak");
        }
        foreach (['signal', 'revoke', 'honeypot', 'challenge'] as $ev) {
            T::ok(strpos($raw, '"ev":"' . $ev . '"') !== false, "event $ev is logged");
        }
        foreach ($s->log() as $rec) {
            T::ok(!isset($rec['ip']) && !isset($rec['ua']) && !isset($rec['cid']), 'only hashed ipp/cidh fields');
        }
    });
});
