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
