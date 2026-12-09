<?php
declare(strict_types=1);

/**
 * /__ab/pow-verify.php  -  verifies a PoW solution and issues the pass cookie.
 *
 * @version 3.0.0-main
 *
 *   challenge token : v3 / typ=chal  (HMAC-SHA-256, HKDF sub-key "chal")
 *   pass cookie     : v3 / typ=pass  (HMAC-SHA-256, HKDF sub-key "pass")
 *
 * Thin transport wrapper around PowVerify::handle() (lib/Verify.php), which does the work in this order:
 * secret strength -> per-IP verify rate -> token signature, type, expiry -> UA + network-prefix binding ->
 * single-use jti (atomic) -> PoW.  Only bad PoW / forged / replayed tokens count as failures (the old code ran
 * pow_mark_failed() on EVERY request because of an undefined $valid_solution).
 */
require_once __DIR__ . '/lib/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    echo PowUtil::json(['ok' => false, 'error' => 'method']);
    exit;
}

$r = PowRequest::fromGlobals();
$res = PowVerify::handle($r, $_POST);
if ($res['retry_after'] > 0) {
    header('Retry-After: ' . $res['retry_after']);
}
if ($res['cookie'] !== null) {
    PowPass::send($res['cookie'], $r);
}
http_response_code($res['status']);
echo PowUtil::json($res['body']);
