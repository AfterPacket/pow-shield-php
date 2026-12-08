<?php
declare(strict_types=1);

/**
 * /__ab/pow-verify.php  -  verifies a PoW solution and issues the pass cookie.
 *
 * @version 3.0.0-dev
 *
 *   challenge token : v3 / typ=chal  (HMAC-SHA-256, HKDF sub-key "chal")
 *   pass cookie     : v3 / typ=pass  (HMAC-SHA-256, HKDF sub-key "pass")
 *
 * Checks, in order: secret strength -> method -> per-IP verify rate -> token signature,
 * type, expiry -> UA + network-prefix binding -> single-use jti (atomic) -> PoW.
 * Only bad PoW / forged / replayed tokens count as failures (the old code ran
 * pow_mark_failed() on EVERY request because of an undefined $valid_solution).
 */
require_once __DIR__ . '/lib/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

function pow_verify_fail(int $status, string $err, ?PowRequest $r = null, bool $count = false): void
{
    if ($r !== null) {
        if ($count) {
            PowRisk::noteFailure($r->ip);
        }
        PowLog::event('verify', $err, ['counted' => $count ? 1 : 0], $r);
    }
    http_response_code($status);
    echo PowUtil::json(['ok' => false, 'error' => $err]);
    exit;
}

$err = PowKeys::readiness();
if ($err !== null) {
    error_log('pow-shield: ' . $err);
    PowLog::event('config', 'bad-secret');
    http_response_code(500);
    echo PowUtil::json(['ok' => false, 'error' => 'misconfigured']);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    pow_verify_fail(405, 'method');
}

$r = PowRequest::fromGlobals();

if (PowState::bump('vrate', $r->ip, 60) > PowConfig::int('AB_VERIFY_RATE', 20, 3, 100000)) {
    header('Retry-After: 30');
    pow_verify_fail(429, 'rate', $r);
}

$token = isset($_POST['token']) && is_string($_POST['token']) ? $_POST['token'] : '';
$counter = isset($_POST['counter']) && is_string($_POST['counter']) ? $_POST['counter'] : '';
$next = PowChallenge::safeRel(isset($_POST['next']) && is_string($_POST['next']) ? $_POST['next'] : '/');

if ($token === '' || $counter === '' || strlen($counter) > 15 || !ctype_digit($counter)) {
    pow_verify_fail(400, 'bad-input', $r);
}

[$okTok, $tok, $terr] = PowToken::parse($token, 'chal');
if (!$okTok || $tok === null) {
    pow_verify_fail(400, (string)$terr, $r, in_array($terr, ['sig', 'typ', 'alg'], true));
}

if (!hash_equals((string)($tok['uah'] ?? ''), PowBind::uah($r))) {
    pow_verify_fail(400, 'ua-mismatch', $r);
}
// F2: the token is bound to the network it was issued to - a token fetched from a clean IP
// cannot be solved/used from another prefix.
if (!PowBind::ipMatches((string)($tok['ipb'] ?? ''), $r->ip)) {
    pow_verify_fail(400, 'ip-bind', $r);
}

$bits = $tok['bits'] ?? null;
if (!is_int($bits) || $bits < PowConfig::int('AB_BITS_MIN', 14, 4, 24) || $bits > 24) {
    pow_verify_fail(400, 'bits-range', $r);
}
$hash = PowHashes::get((string)($tok['ph'] ?? ''));
if ($hash === null) {
    pow_verify_fail(400, 'ph', $r);
}
$jti = (string)($tok['jti'] ?? '');
if (strlen($jti) < 22) {
    pow_verify_fail(400, 'format', $r);
}

// Single use: consumed atomically on FIRST presentation (valid PoW or not).
try {
    $ttl = max(60, (int)$tok['exp'] - PowTime::now() + 60);
    if (!PowState::once('jti', $jti, $ttl)) {
        pow_verify_fail(400, 'replay', $r, true);
    }
} catch (PowStoreException $e) {
    pow_verify_fail(503, 'store', $r);
}

if (!PowWork::meets($hash, $token, $counter, $bits)) {
    pow_verify_fail(400, 'pow', $r, true);
}

// ---- success: mint the pass cookie ------------------------------------------------------
// A re-challenge caused by a binding mismatch (other network / other TLS stack) carries the old cookie id
// (`pcid`, inside the signed token).  The new pass inherits it - so per-cookie limits, trust and revocation
// follow the identity - and every such rebind is counted (see AB_MAX_REBINDS in the gate).
$cid = null;
$pcid = $tok['pcid'] ?? null;
if (is_string($pcid) && strlen($pcid) >= 22 && PowRevoke::isRevoked($pcid) === null) {
    $cid = $pcid;
    PowState::bump('rebind', $cid, PowPass::ttl());
    PowLog::event('verify', 'rebind', ['cid' => $cid], $r);
}
if ($cid === null) {
    $cid = PowUtil::id(16);                   // 128-bit CSPRNG cookie id
}
$tier = max(0, min(3, (int)($tok['tier'] ?? 0)));
$cookie = PowPass::mint($r, $cid, $tier);
PowPass::send($cookie, $r);

PowRisk::markTrusted($cid);                   // trust is keyed by cookie id, never by raw IP
PowRisk::clearFailures($r->ip);
PowLog::event('verify', 'ok', ['cid' => $cid, 'tier' => $tier, 'bits' => $bits], $r);

echo PowUtil::json(['ok' => true, 'to' => $next]);
