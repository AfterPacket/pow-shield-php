<?php
declare(strict_types=1);

T::suite('Action JS (node, DOM stub)');

T::test('action.js: fetches a fresh challenge with the account, solves it (Web Worker AND main-thread fallback), fills the form; PHP accepts the result', function () {
    if (Tools::node() === null) {
        T::skip('node not found');
    }
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_LOG_LEVEL' => 'off', 'AB_ACTION_MODE' => 'enforce', 'AB_BITS_MIN' => '6', 'AB_ACTION_BITS_BASE' => '12']);
    PowKeys::resetCache();
    foreach (['worker', 'fallback'] as $mode) {
        $r = PowRequest::fromServer(['REMOTE_ADDR' => '198.51.100.7', 'REQUEST_URI' => '/login', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Firefox/128.0', 'REQUEST_METHOD' => 'POST'], []);
        $ch = PowAction::challenge('login', $r, 'alice');
        $f = tempnam(sys_get_temp_dir(), 'abch');
        file_put_contents($f, json_encode($ch));
        $out = [];
        $rc = 0;
        exec('"' . Tools::node() . '" ' . escapeshellarg(__DIR__ . '/../js/action-check.js') . ' ' . escapeshellarg($f) . ' ' . $mode . ' 2>&1', $out, $rc);
        @unlink($f);
        $j = json_decode(implode("\n", $out), true);
        T::ok(is_array($j), "[$mode] node output: " . implode("\n", $out));
        T::ok($j['prevented'], "[$mode] the original submit is held back while the work runs");
        T::eq(1, $j['submits'], "[$mode] the form is re-submitted exactly once");
        T::eq(false, $j['prevented2'], "[$mode] the re-submit event passes through untouched");
        T::eq(['name' => 'wp-submit'], $j['lastSubmitter'], "[$mode] the clicked submit button is preserved (requestSubmit)");
        T::eq($mode === 'worker' ? 1 : 0, $j['workerUsed'], "[$mode] worker usage");
        T::eq('login', $j['action']);
        T::eq('/__ab/action.php', $j['fetched']['url']);
        T::eq('POST', $j['fetched']['method']);
        T::eq('same-origin', $j['fetched']['credentials']);
        T::contains('action=login', $j['fetched']['body']);
        T::contains('acct=Alice', $j['fetched']['body']);
        T::eq($ch['token'], $j['token']);
        $res = PowAction::verify('login', $r, $j['token'], $j['counter'], 'alice');
        T::ok($res['ok'], "[$mode] PHP accepts the browser-side solution: " . $res['reason']);
        T::eq('Done.', $j['status']);
    }
});

T::test('action.js: embedders override the endpoint / solver URLs and list forms that cannot carry data-* attributes', function () {
    if (Tools::node() === null) {
        T::skip('node not found');
    }
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_LOG_LEVEL' => 'off', 'AB_ACTION_MODE' => 'enforce', 'AB_BITS_MIN' => '6', 'AB_ACTION_BITS_BASE' => '10']);
    PowKeys::resetCache();
    $r = PowRequest::fromServer(['REMOTE_ADDR' => '198.51.100.7', 'REQUEST_URI' => '/wp-login.php', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Firefox/128.0', 'REQUEST_METHOD' => 'POST'], []);
    $ch = PowAction::challenge('login', $r, 'alice');
    $f = tempnam(sys_get_temp_dir(), 'abch');
    file_put_contents($f, json_encode($ch));
    $attrs = json_encode(['data-endpoint' => '/wp-admin/admin-ajax.php?action=pow_shield_action', 'data-solver' => '/wp-content/plugins/pow-shield/assets/solver.js']);
    $forms = json_encode([['selector' => '#loginform', 'action' => 'login', 'account' => 'username']]);
    $out = [];
    putenv('AB_STUB_ATTRS=' . $attrs);
    putenv('AB_STUB_FORMS=' . $forms);
    exec('"' . Tools::node() . '" ' . escapeshellarg(__DIR__ . '/../js/action-check.js') . ' ' . escapeshellarg($f) . ' worker 2>&1', $out);
    putenv('AB_STUB_ATTRS');
    putenv('AB_STUB_FORMS');
    @unlink($f);
    $j = json_decode(implode("\n", $out), true);
    T::ok(is_array($j), 'node output: ' . implode("\n", $out));
    T::eq('/wp-admin/admin-ajax.php?action=pow_shield_action', $j['fetched']['url'], 'data-endpoint');
    T::eq(['/wp-content/plugins/pow-shield/assets/solver.js'], $j['workerUrls'], 'data-solver');
    T::eq('login', $j['formAttrs']['data-pow-action'] ?? null, 'a form listed in window.PowActionForms is attached without data-* attributes');
    T::eq('username', $j['formAttrs']['data-pow-account'] ?? null);
    T::ok(PowAction::verify('login', $r, $j['token'], $j['counter'], 'alice')['ok'], 'PHP accepts the result');
});

T::test('action.js: data-forms (no inline script), data-action-param, an explicitly empty account binds none, autosubmit for interstitial pages', function () {
    if (Tools::node() === null) {
        T::skip('node not found');
    }
    PowConfig::override(['AB_POW_SECRET' => T::$secret, 'AB_LOG_LEVEL' => 'off', 'AB_ACTION_MODE' => 'enforce', 'AB_BITS_MIN' => '6', 'AB_ACTION_BITS_BASE' => '10']);
    PowKeys::resetCache();
    $r = PowRequest::fromServer(['REMOTE_ADDR' => '198.51.100.7', 'REQUEST_URI' => '/', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Firefox/128.0', 'REQUEST_METHOD' => 'POST'], []);
    $ch = PowAction::challenge('comment', $r, null);
    $f = tempnam(sys_get_temp_dir(), 'abch');
    file_put_contents($f, json_encode($ch));
    $run = static function (array $attrs, array $fields, bool $auto) use ($f): array {
        putenv('AB_STUB_ATTRS=' . json_encode($attrs));
        putenv('AB_STUB_FIELDS=' . json_encode($fields));
        putenv($auto ? 'AB_STUB_AUTOSUBMIT=1' : 'AB_STUB_AUTOSUBMIT');
        $out = [];
        exec('"' . Tools::node() . '" ' . escapeshellarg(__DIR__ . '/../js/action-check.js') . ' ' . escapeshellarg($f) . ' worker 2>&1', $out);
        putenv('AB_STUB_ATTRS');
        putenv('AB_STUB_FIELDS');
        putenv('AB_STUB_AUTOSUBMIT');
        $j = json_decode(implode("\n", $out), true);
        T::ok(is_array($j), 'node output: ' . implode("\n", $out));
        return $j;
    };
    // (1) a comment form has an e-mail field; account "" must NOT pick it up; the action goes out as "pow_act"
    $j = $run([
        'data-endpoint' => '/wp-admin/admin-ajax.php?action=pow_shield_action', 'data-solver' => '/s.js', 'data-action-param' => 'pow_act',
        'data-forms' => json_encode([['selector' => '#commentform', 'action' => 'comment', 'account' => '']]),
    ], ['email' => 'visitor@example.org', 'author' => 'Visitor'], false);
    T::contains('pow_act=comment', $j['fetched']['body'], 'the action travels in the configured field');
    T::notContains('action=comment', str_replace('pow_act=comment', '', $j['fetched']['body']), 'and not in "action"');
    T::notContains('acct=', $j['fetched']['body'], 'account "" = nothing bound, the e-mail field is not read');
    T::eq('comment', $j['formAttrs']['data-pow-action'] ?? null, 'data-forms attaches the form without window.PowActionForms');
    T::eq('', $j['formAttrs']['data-pow-account'] ?? 'missing', 'explicit empty account attribute');
    T::ok(PowAction::verify('comment', $r, $j['token'], $j['counter'], null)['ok'], 'PHP accepts it with no account');

    // (2) without that, the account auto-detection WOULD have used the e-mail field (this is why the empty account exists)
    $j2 = $run(['data-base' => '/__ab', 'data-forms' => json_encode([['selector' => '#commentform', 'action' => 'comment']])], ['email' => 'visitor@example.org'], false);
    T::contains('acct=Alice', $j2['fetched']['body'], 'auto-detection reads the first account-looking field (the stub form has a "username") when no account is configured');

    // (3) autosubmit: nobody clicks; the script runs the check by itself and the (browser-like) re-submit navigates exactly once
    $ch2 = PowAction::challenge('comment', $r, null);
    file_put_contents($f, json_encode($ch2));
    $j3 = $run(['data-forms' => json_encode([['selector' => '#commentform', 'action' => 'comment', 'account' => '', 'autosubmit' => true]])], [], true);
    T::eq(1, $j3['navigations'], 'one navigation after the work is done');
    T::eq(2, $j3['submits'], 'requestSubmit twice: the automatic one and the one after solving');
    T::eq($ch2['token'], $j3['token']);
    T::ok(PowAction::verify('comment', $r, $j3['token'], $j3['counter'], null)['ok']);
    @unlink($f);
});
