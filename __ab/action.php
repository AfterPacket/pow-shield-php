<?php
declare(strict_types=1);

/**
 * /__ab/action.php  -  issues a per-request proof-of-work challenge for a sensitive action.
 *
 * @version 3.0.0-main
 *
 *   POST action=login [acct=<username>]   (same-origin fetch from action.js)
 *   -> {"ok":true,"token":"v3...","bits":18,"ph":"sha256","exp":1700000120,"action":"login"}
 *
 * The challenge is bound to the action, the client's network prefix, the pass-cookie id and (when `acct` is given) the
 * HMAC of the account name - never the plaintext.  `exp` is at most 120 s away.  The username is only used to look up the
 * failure counters that raise the difficulty; the answer does not reveal whether an account exists.
 */
require_once __DIR__ . '/lib/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

function pow_action_endpoint_fail(int $status, string $err): void
{
    http_response_code($status);
    echo PowUtil::json(['ok' => false, 'error' => $err]);
    exit;
}

if (PowKeys::readiness() !== null) {
    error_log('pow-shield: ' . (string)PowKeys::readiness());
    pow_action_endpoint_fail(500, 'misconfigured');
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    pow_action_endpoint_fail(405, 'method');
}
if (strtolower((string)($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '')) === 'cross-site') {
    pow_action_endpoint_fail(403, 'cross-site');
}

$r = PowRequest::fromGlobals();
if (PowState::bump('arate', $r->ip, 60) > PowConfig::int('AB_ACTION_CHALLENGE_RATE', 60, 5, 100000)) {
    header('Retry-After: 30');
    pow_action_endpoint_fail(429, 'rate');
}

$action = isset($_POST['action']) && is_string($_POST['action']) ? $_POST['action'] : '';
$acct = isset($_POST['acct']) && is_string($_POST['acct']) ? substr($_POST['acct'], 0, 254) : null;
if (!PowAction::known($action)) {
    pow_action_endpoint_fail(400, 'unknown-action');
}
if (PowAction::mode($action) === 'off') {
    echo PowUtil::json(['ok' => true, 'skip' => true, 'action' => $action]);   // nothing to solve: the form submits straight away
    exit;
}

$res = PowAction::challenge($action, $r, $acct);
if (!$res['ok']) {
    pow_action_endpoint_fail(400, (string)($res['error'] ?? 'error'));
}
echo PowUtil::json($res);
