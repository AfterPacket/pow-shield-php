<?php
declare(strict_types=1);

T::suite('Action PoW (integration, examples/login.php)');

const TA_ENV = ['AB_ACTION_MODE_LOGIN' => 'enforce', 'AB_ACTION_BITS_BASE' => '8', 'AB_EXAMPLE_DEBUG' => '1', 'AB_ACTION_CHALLENGE_RATE' => '1000'];

/** @return array{status:int,json:?array,res:array} */
function ta_fetch(Client $c, string $action, ?string $acct = null, array $headers = []): array
{
    $post = ['action' => $action];
    if ($acct !== null) {
        $post['acct'] = $acct;
    }
    $res = $c->post('/__ab/action.php', $post, array_merge(['Accept' => 'application/json'], $headers));
    return ['status' => $res['status'], 'json' => json_decode($res['body'], true), 'res' => $res];
}

/** Full login attempt: fresh challenge -> solve -> POST. $ch / $counter override for replay and misuse tests. */
function ta_login(Client $c, string $user, string $pass, ?array $ch = null, ?int $counter = null, string $action = 'login'): array
{
    $ch = $ch ?? ta_fetch($c, 'login', $user)['json'];
    if ($counter === null) {
        $counter = Solver::solve($ch['token'], $ch['bits']);
    }
    return $c->post('/login', ['username' => $user, 'password' => $pass, 'pow_token' => $ch['token'], 'pow_counter' => (string)$counter, 'pow_action' => $action]);
}

function ta_reason(array $res): string
{
    return preg_match('/\[reason=([a-z-]+)/', $res['body'], $m) ? $m[1] : '';
}

const TA_GOOD = 'correct horse battery staple';

T::test('(f) login needs a FRESH per-request PoW: none, replayed, wrong-action and foreign tokens are all rejected', function () {
    t_srv(TA_ENV, function (Server $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        $page = $c->get('/login');
        T::ok(strpos($page['body'], 'data-pow-action="login"') !== false && strpos($page['body'], 'name="pow_token"') !== false, 'form carries the PoW hooks');
        T::contains('/__ab/action.js', $page['body']);

        // 1. correct credentials, no work => rejected before the password is even looked at
        $r = $c->post('/login', ['username' => 'alice', 'password' => TA_GOOD]);
        T::eq(403, $r['status']);
        T::eq('missing', ta_reason($r));
        T::notContains('LOGIN-OK', $r['body']);

        // 2. fresh work + correct credentials => in
        $ch = ta_fetch($c, 'login', 'alice')['json'];
        T::ok($ch['ok']);
        T::eq(8, $ch['bits'], 'base difficulty of the fast test profile');
        $counter = Solver::solve($ch['token'], $ch['bits']);
        $r = ta_login($c, 'alice', TA_GOOD, $ch, $counter);
        T::contains('LOGIN-OK', $r['body']);

        // 3. the same solved token again (replay) => rejected, even with the right password
        $r = ta_login($c, 'alice', TA_GOOD, $ch, $counter);
        T::eq(403, $r['status']);
        T::eq('replay', ta_reason($r));

        // 4. a token minted for ANOTHER action (search) does not open the login
        $other = ta_fetch($c, 'search', 'alice')['json'];
        $r = ta_login($c, 'alice', TA_GOOD, $other);
        T::eq('action-mismatch', ta_reason($r));

        // 5. a wrong counter
        $fresh = ta_fetch($c, 'login', 'alice')['json'];
        $bad = Solver::solve($fresh['token'], $fresh['bits']) + 1;
        while (PowWork::meets(PowHashes::get('sha256'), $fresh['token'], (string)$bad, $fresh['bits'])) {
            $bad++;
        }
        T::eq('pow', ta_reason(ta_login($c, 'alice', TA_GOOD, $fresh, $bad)));
        // every PoW rejection shows the SAME generic text
        $msgs = array_unique(array_map(fn($b) => preg_replace('/ \[reason=.*?\]/', '', $b), [
            preg_replace('/.*LOGIN-FAILED: /s', '', $c->post('/login', ['username' => 'alice', 'password' => 'x'])['body']),
            preg_replace('/.*LOGIN-FAILED: /s', '', ta_login($c, 'alice', TA_GOOD, $other)['body']),
        ]));
        T::eq(1, count($msgs), 'identical user-facing text for different rejection reasons');
        T::ok(count($s->logWhy('replay')) >= 1 && count($s->logWhy('action-mismatch')) >= 1 && count($s->logWhy('pow')) >= 1, 'reason codes in the decision log');
    });
});

T::test('(f) difficulty RISES with failures (and stays capped); unknown and existing accounts look identical', function () {
    t_srv(TA_ENV, function (Server $s) {
        $series = ['alice' => [], 'ghost' => []];
        $bodies = [];
        foreach (['alice' => '198.51.100.7', 'ghost' => '203.0.113.7'] as $user => $ip) {
            $c = new Client($s->port, $ip);
            $c->passGate('/');
            for ($i = 0; $i < 8; $i++) {
                $ch = ta_fetch($c, 'login', $user)['json'];
                $series[$user][] = $ch['bits'];
                $r = ta_login($c, $user, 'wrong-password-' . $i, $ch);
                T::eq(401, $r['status'], "wrong password for $user");
                $bodies[$user] = $r['body'];
            }
        }
        T::eq($series['alice'], $series['ghost'], 'the difficulty progression does not reveal whether the account exists');
        T::eq($bodies['alice'], $bodies['ghost'], 'identical error page for an existing and a non-existing user');
        $a = $series['alice'];
        for ($i = 1; $i < count($a); $i++) {
            T::ok($a[$i] >= $a[$i - 1], 'never decreases: ' . implode(',', $a));
        }
        T::ok(end($a) >= $a[0] + 5, 'rises with failures: ' . implode(',', $a));
        T::ok(max($a) <= 24);
        T::$report['Action PoW difficulty (fast profile, base 8 bits)'] = 'bits per attempt after k failures: ' . implode(' -> ', $a) . '   (production base is 18 -> cap 24)';
        // a legitimate success returns the account's difficulty to normal for that account
        $c = new Client($s->port, '192.0.2.44');
        $c->passGate('/');
        T::ok(ta_fetch($c, 'login', 'alice')['json']['bits'] > 8, 'alice is "hot" for everybody (credential stuffing from many IPs)');
        T::contains('LOGIN-OK', ta_login($c, 'alice', TA_GOOD)['body']);
        T::eq(8, ta_fetch($c, 'login', 'alice')['json']['bits'], 'success resets the per-account counter');
    });
});

T::test('verify-time difficulty: a cheap challenge fetched before a burst of failures is rejected as insufficient', function () {
    t_srv(TA_ENV, function (Server $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate('/');
        $cheap = ta_fetch($a, 'login', 'alice')['json'];
        $b = new Client($s->port, '203.0.113.7');
        $b->passGate('/');
        for ($i = 0; $i < 4; $i++) {
            ta_login($b, 'alice', 'nope' . $i);
        }
        $r = ta_login($a, 'alice', TA_GOOD, $cheap);
        T::eq(403, $r['status']);
        T::eq('insufficient', ta_reason($r));
        T::ok((int)preg_replace('/.*retry_bits=(\d+).*/s', '$1', $r['body']) > 8, 'app learns the new difficulty');
    });
});

T::test('bindings over HTTP: other cookie id, other network, other UA all reject the token', function () {
    t_srv(TA_ENV, function (Server $s) {
        $a = new Client($s->port, '198.51.100.7');
        $a->passGate('/');
        $ch = ta_fetch($a, 'login', 'alice')['json'];
        $counter = Solver::solve($ch['token'], $ch['bits']);

        $b = new Client($s->port, '198.51.100.7');                  // same network, different visitor (own cookie id)
        $b->passGate('/');
        T::eq('cid-mismatch', ta_reason(ta_login($b, 'alice', TA_GOOD, $ch, $counter)));

        $c = new Client($s->port, '203.0.113.9');                   // other network (a worker on another IP)
        $c->jar['abp'] = $a->jar['abp'];
        $r = $c->post('/login', ['username' => 'alice', 'password' => TA_GOOD, 'pow_token' => $ch['token'], 'pow_counter' => (string)$counter]);
        T::ok(strpos($r['body'], 'LOGIN-OK') === false, 'not accepted from another network (gate re-challenges the cookie first)');

        $d = new Client($s->port, '198.51.100.7', 'sqlmap/1.7');    // scanner UA copying the cookie
        $d->jar['abp'] = $a->jar['abp'];
        T::ok(strpos($d->post('/login', ['username' => 'alice', 'password' => TA_GOOD, 'pow_token' => $ch['token'], 'pow_counter' => (string)$counter])['body'], 'LOGIN-OK') === false);

        // and the rightful owner can still use it (none of the attempts above consumed it)
        T::contains('LOGIN-OK', ta_login($a, 'alice', TA_GOOD, $ch, $counter)['body']);
    });
});

T::test('/__ab/action.php: exp <= 120 s, POST only, same-site only, unknown actions refused, rate limited', function () {
    t_srv(array_merge(TA_ENV, ['AB_ACTION_CHALLENGE_RATE' => '5']), function (Server $s) {
        $c = new Client($s->port);
        $j = ta_fetch($c, 'login', 'alice');
        T::eq(200, $j['status']);
        T::ok($j['json']['exp'] - time() <= 121, 'expires within 120 s');
        [$ok, $p] = PowToken::parse($j['json']['token'], 'act');
        T::ok($p['exp'] - $p['iat'] <= 120);
        T::eq(405, $c->get('/__ab/action.php')['status']);
        T::eq(403, ta_fetch($c, 'login', 'alice', ['Sec-Fetch-Site' => 'cross-site'])['status']);
        T::eq(400, ta_fetch($c, 'delete-everything')['status']);
        T::ok(is_array(ta_fetch($c, 'search')['json']), 'search is a configured action');
        $codes = [];
        for ($i = 0; $i < 4; $i++) {
            $codes[] = ta_fetch($c, 'login')['status'];
        }
        T::ok(in_array(429, $codes, true), 'rate limited: ' . implode(',', $codes));
    });
});

T::test('rollout: monitor (default) logs what would be rejected but lets the login through; off skips the work', function () {
    t_srv(['AB_ACTION_BITS_BASE' => '8', 'AB_EXAMPLE_DEBUG' => '1'], function (Server $s) {           // no AB_ACTION_MODE_* => monitor
        $c = new Client($s->port);
        $c->passGate('/');
        $r = $c->post('/login', ['username' => 'alice', 'password' => TA_GOOD]);
        T::contains('LOGIN-OK', $r['body']);
        $rec = array_values(array_filter($s->log(), fn($e) => ($e['ev'] ?? '') === 'action' && ($e['why'] ?? '') === 'missing'));
        T::eq(1, count($rec), 'would-be rejection is logged');
        T::eq('monitor', $rec[0]['mode']);
        T::ok(isset($rec[0]['ipp']) && !isset($rec[0]['username']), 'no username in the log');
        T::eq(200, ta_fetch($c, 'login', 'alice')['status'], 'challenges are still issued so the client can start solving');
    });
    t_srv(['AB_ACTION_MODE' => 'off', 'AB_EXAMPLE_DEBUG' => '1'], function (Server $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        T::eq(true, ta_fetch($c, 'login', 'alice')['json']['skip'] ?? false, 'form script is told to submit straight away');
        T::contains('LOGIN-OK', $c->post('/login', ['username' => 'alice', 'password' => TA_GOOD])['body']);
    });
});

T::test('soft lock-out is OPT-IN: by default a patient user always gets in; with AB_ACTION_LOCKOUT=1 the account pauses temporarily', function () {
    t_srv(TA_ENV, function (Server $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        for ($i = 0; $i < 12; $i++) {
            T::eq(401, ta_login($c, 'alice', 'nope' . $i)['status']);
        }
        T::contains('LOGIN-OK', ta_login($c, 'alice', TA_GOOD)['body']);             // escalation only, no lock
    });
    t_srv(array_merge(TA_ENV, ['AB_ACTION_LOCKOUT' => '1', 'AB_LOCKOUT_FAILS' => '3', 'AB_LOCKOUT_SECONDS' => '30']), function (Server $s) {
        $c = new Client($s->port);
        $c->passGate('/');
        for ($i = 0; $i < 3; $i++) {
            ta_login($c, 'alice', 'nope' . $i);
        }
        $r = ta_login($c, 'alice', TA_GOOD);
        T::eq(403, $r['status']);
        T::eq('locked', ta_reason($r));
        T::notContains('LOGIN-OK', $r['body']);
        // the lock is per account (a victim cannot be logged in from elsewhere either), other accounts are unaffected
        $other = new Client($s->port, '203.0.113.50');
        $other->passGate('/');
        T::eq('locked', ta_reason(ta_login($other, 'alice', TA_GOOD)), 'locked for everybody, with the generic message');
        T::eq(401, ta_login($other, 'bob', 'whatever')['status'], 'another account still gets the normal path (PoW accepted, credentials wrong)');
    });
});
