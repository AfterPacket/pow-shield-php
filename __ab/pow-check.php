<?php
declare(strict_types=1);

/**
 * /__ab/pow-check.php  -  nginx `auth_request` endpoint (internal).
 *
 * @version 3.0.0-main
 *
 * For sites that gate with nginx's `auth_request` instead of (or in front of) the PHP `auto_prepend_file` gate:
 * nginx asks this script about EVERY request under `location /` - static files, HTML and PHP alike - before it serves or proxies it.
 * The answer is the status code only (no body):
 *
 *   204  allow       a valid v3 pass: HMAC, type, expiry, User-Agent + network binding, revocation, per-cookie rate limit
 *   401  challenge   no / invalid / expired / legacy pass.  nginx turns it into the challenge page:   error_page 401 = @pow_challenge;
 *   403  refuse      honeypot decoy hit, address blocked by an earlier hit, revoked pass with AB_REVOKE_ACTION=block, rate limit,
 *                    empty User-Agent (AB_UA_MODE=enforce).  nginx returns its 403 page.
 *   500  misconfigured   weak / missing secret or an exception: FAILS CLOSED (nginx answers 500) - unless AB_FAIL_OPEN=1, then 204.
 *
 * It runs the same decision code as the PHP gate (PowGate::decide), so identity binding, revocation, the honeypot, velocity and tool-UA
 * signals behave the same.  What a body-less subrequest cannot do is skipped: the beacon `Link` header, the 404-ratio recorder and the hidden
 * honeypot link need the response, so those signals are switched off here.
 *
 * nginx must pass the ORIGINAL request to it: `include fastcgi_params;` provides REQUEST_URI ($request_uri), REQUEST_METHOD ($request_method;
 * both belong to the main request, not to the subrequest), REMOTE_ADDR ($remote_addr) and every request header, the Cookie included.
 * See docs/nginx.md ("auth_request mode") and nginx/sites-available/example.com-auth-request.conf.example.
 */
require_once __DIR__ . '/lib/bootstrap.php';

// Signals that need the RESPONSE (a Link header, the final status code, an HTML rewrite) cannot work in a body-less subrequest.
PowConfig::override(['AB_BEACON_MODE' => 'off', 'AB_RATIO404_MODE' => 'off', 'AB_HONEYPOT_INJECT' => '0']);

header('Cache-Control: private, no-store, max-age=0');
header('X-Content-Type-Options: nosniff');

/** Misconfiguration or an exception: fail closed (500) unless the operator opted in to fail open. */
$powFail = static function (string $why): void {
    error_log('pow-shield pow-check: ' . $why);
    http_response_code(PowConfig::bool('AB_FAIL_OPEN', false) ? 204 : 500);
    exit;
};

$powErr = PowKeys::readiness();
if ($powErr !== null) {
    PowLog::event('config', 'bad-secret');
    $powFail($powErr);
}

try {
    $powRequest = PowRequest::fromGlobals();
    $powVerdict = PowGate::decide($powRequest);
} catch (Throwable $e) {
    $powFail(get_class($e) . ': ' . $e->getMessage());
    exit;
}

switch ($powVerdict->decision) {
    case 'allow':
        http_response_code(204);
        break;
    case 'challenge':
        http_response_code(401);
        break;
    case 'error':
        $powFail('gate error: ' . $powVerdict->reason);
        break;
    default:                                   // block | decoy | throttle: nginx's auth_request only knows 2xx / 401 / 403
        http_response_code(403);
        break;
}
