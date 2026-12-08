<?php
declare(strict_types=1);

T::suite('Action PoW');

function ta_cfg(array $extra = []): void
{
    PowConfig::override(array_merge([
        'AB_POW_SECRET' => T::$secret, 'AB_LOG_LEVEL' => 'off', 'AB_ACTION_MODE' => 'enforce',
        'AB_BITS_MIN' => '6', 'AB_ACTION_BITS_BASE' => '8',
    ], $extra));
    PowKeys::resetCache();
}

function ta_req(string $ip = '198.51.100.7', string $ua = 'Mozilla/5.0 Firefox/128.0', string $cookie = ''): PowRequest
{
    return PowRequest::fromServer(['REMOTE_ADDR' => $ip, 'REQUEST_URI' => '/login', 'HTTP_USER_AGENT' => $ua, 'REQUEST_METHOD' => 'POST'], $cookie !== '' ? ['abp' => $cookie] : []);
}

function ta_pass(PowRequest $r, string $cid): string
{
    return PowPass::mint($r, $cid, 0);
}

/** challenge -> solve -> verify, returns the verify result */
function ta_run(PowRequest $r, string $action = 'login', ?string $account = 'alice'): array
{
    $ch = PowAction::challenge($action, $r, $account);
    T::ok($ch['ok'], 'challenge issued');
    $counter = (string)Solver::solve($ch['token'], $ch['bits']);
    return PowAction::verify($action, $r, $ch['token'], $counter, $account);
}

T::test('challenge: typ=act, bound to action/IP prefix/cid/account-hash, jti >= 128 bit, exp <= 120 s even if configured higher', function () {
    ta_cfg(['AB_ACTION_TTL' => '9999']);
    $r0 = ta_req();
    $cid = PowUtil::id();
    $r = ta_req('198.51.100.7', 'Mozilla/5.0 Firefox/128.0', ta_pass($r0, $cid));
    $ch = PowAction::challenge('login', $r, 'Alice@Example.com');
    T::ok($ch['ok']);
    [$ok, $p, $e] = PowToken::parse($ch['token'], 'act');
    T::ok($ok, (string)$e);
    T::eq('login', $p['act']);
    T::eq($cid, $p['cid']);
    T::ok($p['exp'] - $p['iat'] <= 120, 'ttl ' . ($p['exp'] - $p['iat']));
    T::eq($p['exp'], $ch['exp']);
    T::ok(strlen(PowUtil::b64d($p['jti']) ?? '') >= 16);
    T::ok(PowBind::ipMatches($p['ipb'], '198.51.100.99'));
    T::ok(!PowBind::ipMatches($p['ipb'], '203.0.113.5'));
    T::eq(PowAction::accountHash('alice@example.com'), $p['ah'], 'case/space-insensitive account hash');
    T::notContains('alice', json_encode($p), 'plaintext account never in the token');
    T::eq(['ok' => false, 'error' => 'unknown-action'], PowAction::challenge('transfer-all-funds', $r));
    // anonymous (no pass cookie): still bound to the network prefix, cid is empty
    [, $pa] = PowToken::parse(PowAction::challenge('login', ta_req())['token'], 'act');
    T::eq('', $pa['cid']);
});

T::test('(f) difficulty rises with failures per IP, per hashed account and globally - capped at 24 bits', function () {
    ta_cfg(['AB_ACTION_BITS_BASE' => '18', 'AB_BITS_MIN' => '14']);
    $bitsFor = fn(PowRequest $r, string $acct) => PowAction::bitsFor('login', $r, PowAction::accountHash($acct))['bits'];
    $r = ta_req('198.51.100.7');

    // per IP: different account every time, same address
    $series = [$bitsFor($r, 'x0')];
    for ($i = 1; $i <= 14; $i++) {
        PowAction::recordFailure('login', $r, 'x' . $i);
        $series[] = $bitsFor($r, 'fresh-account-' . $i);
    }
    T::eq($series, array_values(array_filter($series, fn($v) => true)));
    for ($i = 1; $i < count($series); $i++) {
        T::ok($series[$i] >= $series[$i - 1], "per-IP difficulty never decreases: " . implode(',', $series));
    }
    T::eq(18, $series[0], 'base difficulty without failures');
    T::ok(end($series) > $series[0], 'per-IP failures raise the difficulty');

    // per account: one account, a different IP every time
    ta_cfg(['AB_ACTION_BITS_BASE' => '18', 'AB_BITS_MIN' => '14']);
    PowStores::use(new PowMemoryStore());
    $acct = [PowAction::bitsFor('login', ta_req('203.0.113.1'), PowAction::accountHash('victim'))['bits']];
    for ($i = 1; $i <= 10; $i++) {
        PowAction::recordFailure('login', ta_req('203.0.113.' . ($i + 1)), 'victim');
        $acct[] = PowAction::bitsFor('login', ta_req('192.0.2.200'), PowAction::accountHash('victim'))['bits'];
    }
    for ($i = 1; $i < count($acct); $i++) {
        T::ok($acct[$i] >= $acct[$i - 1], 'per-account difficulty never decreases: ' . implode(',', $acct));
    }
    T::ok(end($acct) > $acct[0], 'per-account failures raise it even from a clean IP (credential stuffing from many IPs)');
    T::eq(18, PowAction::bitsFor('login', ta_req('192.0.2.200'), PowAction::accountHash('other-account'))['bits'], 'other accounts are unaffected');

    // global failure rate per action
    PowStores::use(new PowMemoryStore());
    $g0 = PowAction::bitsFor('login', ta_req('192.0.2.1'), '')['bits'];
    for ($i = 0; $i < 120; $i++) {
        PowAction::recordFailure('login', ta_req('10.1.' . intdiv($i, 250) . '.' . ($i % 250 + 1)), 'u' . $i);
    }
    T::ok(PowAction::bitsFor('login', ta_req('192.0.2.1'), '')['bits'] > $g0, 'global failure rate raises everybody');
    T::eq(18, PowAction::bitsFor('register', ta_req('192.0.2.1'), '')['bits'], 'other actions are unaffected');

    // cap: everything at once never exceeds 24 (and never the configured maximum)
    PowStores::use(new PowMemoryStore());
    $r2 = ta_req('198.51.100.50');
    for ($i = 0; $i < 700; $i++) {
        PowAction::recordFailure('login', $r2, 'cap');
    }
    T::eq(24, PowAction::bitsFor('login', $r2, PowAction::accountHash('cap'))['bits'], 'hard cap 24');
    ta_cfg(['AB_ACTION_BITS_BASE' => '18', 'AB_BITS_MIN' => '14', 'AB_ACTION_BITS_MAX' => '21']);
    T::eq(21, PowAction::bitsFor('login', $r2, PowAction::accountHash('cap'))['bits'], 'configurable lower cap');
    ta_cfg(['AB_ACTION_BITS_BASE' => '18', 'AB_BITS_MIN' => '14', 'AB_ACTION_BITS_MAX' => '99']);
    T::eq(24, PowAction::bitsFor('login', $r2, PowAction::accountHash('cap'))['bits'], 'a configured 99 still cannot exceed 24');
});

T::test('escalate, do not lock: failures never lock an account by default (difficulty only)', function () {
    ta_cfg();
    $r = ta_req('198.51.100.7');
    for ($i = 0; $i < 30; $i++) {
        PowAction::recordFailure('login', $r, 'alice');
    }
    $res = ta_run($r);                                        // a patient legitimate user with enough work still gets in
    T::ok($res['ok'], $res['reason']);
});

T::test('verify: happy path, single use (replay), generic message for every failure', function () {
    ta_cfg();
    $r = ta_req();
    $ch = PowAction::challenge('login', $r, 'alice');
    $counter = (string)Solver::solve($ch['token'], $ch['bits']);
    $ok = PowAction::verify('login', $r, $ch['token'], $counter, 'alice');
    T::ok($ok['ok'], $ok['reason']);
    $replay = PowAction::verify('login', $r, $ch['token'], $counter, 'alice');
    T::ok(!$replay['ok']);
    T::eq('replay', $replay['reason']);
    $messages = [$replay['message']];
    foreach (['', 'garbage', 'v3.x.y'] as $bad) {
        $res = PowAction::verify('login', $r, $bad, '1', 'alice');
        T::ok(!$res['ok']);
        $messages[] = $res['message'];
    }
    $res = PowAction::verify('login', $r, $ch['token'], 'abc', 'alice');
    $messages[] = $res['message'];
    T::eq([PowAction::MESSAGE], array_values(array_unique($messages)), 'identical text for every reason (no enumeration)');
    T::ok(PowState::count('fails', $r->ip) >= 1, 'replays count as failures of the sender');
});

T::test('verify: bound to action, IP prefix, UA, pass-cookie id, account; typ confusion; forged; expired; missing work', function () {
    ta_cfg();
    $r0 = ta_req();
    $cid = PowUtil::id();
    $cookie = ta_pass($r0, $cid);
    $r = ta_req('198.51.100.7', 'Mozilla/5.0 Firefox/128.0', $cookie);
    $mk = function (string $action = 'login', ?string $acct = 'alice') use ($r) {
        $ch = PowAction::challenge($action, $r, $acct);
        return [$ch['token'], (string)Solver::solve($ch['token'], $ch['bits'])];
    };
    $reason = fn(array $res) => $res['ok'] ? 'ok' : $res['reason'];

    [$t, $c] = $mk('login');
    T::eq('action-mismatch', $reason(PowAction::verify('register', $r, $t, $c, 'alice')), 'token for another action');
    [$t, $c] = $mk('login');
    T::eq('ip-bind', $reason(PowAction::verify('login', ta_req('203.0.113.9', 'Mozilla/5.0 Firefox/128.0', $cookie), $t, $c, 'alice')), 'other network');
    T::eq('ok', $reason(PowAction::verify('login', ta_req('198.51.100.201', 'Mozilla/5.0 Firefox/128.0', $cookie), $t, $c, 'alice')), 'same /24 is fine (and the failed attempts above did not burn the token)');
    [$t, $c] = $mk('login');
    T::eq('ua-mismatch', $reason(PowAction::verify('login', ta_req('198.51.100.7', 'python-requests/2.31', $cookie), $t, $c, 'alice')));
    [$t, $c] = $mk('login');
    $other = ta_pass($r0, PowUtil::id());
    T::eq('cid-mismatch', $reason(PowAction::verify('login', ta_req('198.51.100.7', 'Mozilla/5.0 Firefox/128.0', $other), $t, $c, 'alice')), 'another visitor\'s cookie');
    T::eq('cid-mismatch', $reason(PowAction::verify('login', ta_req(), $t, $c, 'alice')), 'cookie-less replay of a cookie-bound challenge');
    [$t, $c] = $mk('login', 'alice');
    T::eq('account-mismatch', $reason(PowAction::verify('login', $r, $t, $c, 'bob')), 'cheap-account challenge cannot serve another account');
    // a challenge fetched without an account can be used for any account (bits are re-checked at verify time)
    [$t, $c] = $mk('login', null);
    T::eq('ok', $reason(PowAction::verify('login', $r, $t, $c, 'bob')));
    // typ confusion
    $chalTok = PowToken::issue('chal', ['jti' => PowUtil::id()], 60);
    T::eq('typ', $reason(PowAction::verify('login', $r, $chalTok, '1', 'alice')), 'challenge token is not an action token');
    $passTok = PowToken::issue('pass', ['cid' => $cid], 60);
    T::eq('typ', $reason(PowAction::verify('login', $r, $passTok, '1', 'alice')), 'pass cookie is not an action token');
    // forged / tampered
    [$t, $c] = $mk('login');
    [$v, $p64, $s64] = explode('.', $t);
    $pl = json_decode(PowUtil::b64d($p64), true);
    $pl['bits'] = 4;
    T::eq('sig', $reason(PowAction::verify('login', $r, 'v3.' . PowUtil::b64e(json_encode($pl)) . '.' . $s64, '1', 'alice')));
    // expired (120 s)
    [$t, $c] = $mk('login');
    PowTime::advance(121);
    T::eq('expired', $reason(PowAction::verify('login', $r, $t, $c, 'alice')));
    PowTime::set(null);
    // missing / malformed work
    [$t, $c] = $mk('login');
    T::eq('missing', $reason(PowAction::verify('login', $r, $t, '', 'alice')));
    T::eq('missing', $reason(PowAction::verify('login', $r, $t, '12x', 'alice')));
    $bad = (int)$c + 1;
    while (PowWork::meets(PowHashes::get('sha256'), $t, (string)$bad, PowToken::parse($t, 'act')[1]['bits'])) {
        $bad++;                                              // make sure this counter really is NOT a solution
    }
    T::eq('pow', $reason(PowAction::verify('login', $r, $t, (string)$bad, 'alice')), 'wrong counter');
    T::ok(PowState::count('fails', $r->ip) >= 1, 'bad work counts against the sender');
});

T::test('difficulty is re-evaluated at verify time: a challenge fetched before a burst of failures is no longer enough', function () {
    ta_cfg(['AB_ACTION_BITS_BASE' => '8', 'AB_BITS_MIN' => '6']);
    $r = ta_req();
    $ch = PowAction::challenge('login', $r, 'alice');                  // cheap challenge fetched while nothing is going on
    for ($i = 0; $i < 6; $i++) {
        PowAction::recordFailure('login', $r, 'alice');                 // ...then a burst of failures
    }
    $counter = (string)Solver::solve($ch['token'], $ch['bits']);
    $res = PowAction::verify('login', $r, $ch['token'], $counter, 'alice');
    T::ok(!$res['ok']);
    T::eq('insufficient', $res['reason']);
    T::ok($res['retry_bits'] > $ch['bits'], 'the app is told the difficulty to ask for next: ' . $res['retry_bits']);
    // the token was burned: a second try with the same (cheap) token is a replay
    T::eq('replay', PowAction::verify('login', $r, $ch['token'], $counter, 'alice')['reason']);
    // a fresh challenge at the new difficulty works
    T::ok(ta_run($r)['ok']);
});

T::test('modes: off skips, monitor evaluates + logs but never rejects, enforce rejects', function () {
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abact_' . bin2hex(random_bytes(4));
    ta_cfg(['AB_ACTION_MODE' => 'off']);
    T::ok(PowAction::verify('login', ta_req(), '', '', 'alice')['ok'], 'off');
    ta_cfg(['AB_ACTION_MODE' => 'monitor', 'AB_LOG_LEVEL' => 'decisions', 'AB_LOG_DIR' => $dir]);
    $r = ta_req();
    $res = PowAction::verify('login', $r, '', '', 'alice');
    T::ok($res['ok'], 'monitor never rejects');
    T::eq('missing', $res['reason'], 'but reports what would have failed');
    $logged = array_filter(PowLog::readDay($dir), fn($e) => ($e['ev'] ?? '') === 'action' && ($e['why'] ?? '') === 'missing');
    T::eq(1, count($logged), 'monitor logs the would-be rejection');
    T::notContains('alice', (string)file_get_contents($dir . '/decisions-' . gmdate('Ymd') . '.jsonl'), 'usernames are never logged');
    foreach (glob($dir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($dir);
    ta_cfg(['AB_ACTION_MODE' => 'monitor', 'AB_ACTION_MODE_LOGIN' => 'enforce']);
    T::ok(!PowAction::verify('login', ta_req(), '', '', 'alice')['ok'], 'per-action override: login enforced');
    T::ok(PowAction::verify('register', ta_req(), '', '', 'alice')['ok'], 'register still monitor');
    // a bad secret fails closed even in monitor mode
    PowConfig::override(['AB_POW_SECRET' => 'weak', 'AB_ACTION_MODE' => 'monitor']);
    T::ok(!PowAction::verify('login', ta_req(), 'x', '1', 'alice')['ok']);
});

T::test('soft lock-out is opt-in (AB_ACTION_LOCKOUT=1): temporary, generic, cleared by a success', function () {
    ta_cfg(['AB_ACTION_LOCKOUT' => '1', 'AB_LOCKOUT_FAILS' => '3', 'AB_LOCKOUT_SECONDS' => '60']);
    $r = ta_req();
    PowTime::set(1_700_000_000);
    for ($i = 0; $i < 3; $i++) {
        PowAction::recordFailure('login', $r, 'victim');
    }
    $ch = PowAction::challenge('login', $r, 'victim');
    $res = PowAction::verify('login', $r, $ch['token'], (string)Solver::solve($ch['token'], $ch['bits']), 'victim');
    T::ok(!$res['ok']);
    T::eq('locked', $res['reason']);
    T::eq(PowAction::MESSAGE, $res['message'], 'same generic message');
    T::ok(ta_run(ta_req('203.0.113.77'), 'login', 'someone-else')['ok'], 'other accounts are not affected');
    PowTime::advance(61);
    T::ok(ta_run($r, 'login', 'victim')['ok'], 'lock-out expires by itself');
    // and a success clears it
    PowTime::set(1_700_000_000);
    PowStores::use(new PowMemoryStore());
    for ($i = 0; $i < 3; $i++) {
        PowAction::recordFailure('login', $r, 'victim');
    }
    PowAction::recordSuccess('login', $r, 'victim');
    T::ok(ta_run($r, 'login', 'victim')['ok']);
});

T::test('no user enumeration: existing and unknown accounts get identical difficulty and identical messages', function () {
    ta_cfg(['AB_ACTION_BITS_BASE' => '12', 'AB_BITS_MIN' => '6']);
    $series = ['alice' => [], 'nobody' => []];
    foreach (['alice' => '198.51.100.7', 'nobody' => '203.0.113.7'] as $acct => $ip) {
        $r = ta_req($ip);
        for ($i = 0; $i < 8; $i++) {
            $series[$acct][] = PowAction::challenge('login', $r, $acct)['bits'];
            PowAction::recordFailure('login', $r, $acct);                  // the app records the failure for BOTH
        }
    }
    T::eq($series['alice'], $series['nobody']);
    T::ok(end($series['alice']) > $series['alice'][0]);
});

T::test('accounts never appear in clear in the state store (HMAC keys only)', function () {
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abact_' . bin2hex(random_bytes(4));
    ta_cfg();
    PowStores::use(new PowFileStore($dir, 8, 64));
    $r = ta_req();
    foreach (['Admin', 'admin@example.org'] as $name) {
        PowAction::recordFailure('login', $r, $name);
        ta_run($r, 'login', $name);
    }
    $disk = '';
    foreach (glob($dir . '/*') ?: [] as $f) {
        $disk .= file_get_contents($f);
        @unlink($f);
    }
    @rmdir($dir);
    T::ok($disk !== '');
    foreach (['admin', 'example.org', '198.51.100'] as $leak) {
        T::notContains($leak, strtolower($disk), "state leaks '$leak'");
    }
});

T::test('tokens signed with the previous secret still verify after a rotation', function () {
    $old = bin2hex(random_bytes(32));
    ta_cfg(['AB_POW_SECRET' => $old]);
    $r = ta_req();
    $ch = PowAction::challenge('login', $r, 'alice');
    $counter = (string)Solver::solve($ch['token'], $ch['bits']);
    ta_cfg(['AB_POW_SECRET' => bin2hex(random_bytes(32)), 'AB_POW_SECRET_PREV' => $old]);
    T::ok(PowAction::verify('login', $r, $ch['token'], $counter, 'alice')['ok']);
});

T::test('procedural helpers for non-WordPress apps behave like the class API', function () {
    ta_cfg();
    $save = $_SERVER;
    $_SERVER = ['REMOTE_ADDR' => '198.51.100.7', 'REQUEST_URI' => '/login', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Firefox/128.0', 'REQUEST_METHOD' => 'POST'];
    $ch = pow_action_challenge('login', 'alice');
    T::ok($ch['ok']);
    $res = pow_action_verify('login', $ch['token'], (string)Solver::solve($ch['token'], $ch['bits']), 'alice');
    T::ok($res['ok'], $res['reason']);
    pow_action_record_failure('login', 'alice');
    pow_action_record_success('login', 'alice');
    T::contains('data-pow-action="login"', pow_action_form_attrs('login', 'username'));
    $fields = pow_action_form_fields('login');
    T::contains('name="pow_token"', $fields);
    T::contains('/__ab/action.js', $fields);
    T::contains('role="status"', $fields);
    $_SERVER = $save;
});
