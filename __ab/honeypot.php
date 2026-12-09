<?php
declare(strict_types=1);

/**
 * /__ab/honeypot.php  -  landing point for decoy paths (/.env, /.git/config, /backup.sql, ...).
 *
 * @version 3.0.0-main
 *
 * The web server routes requests for paths that do NOT exist on this site here (Apache `RewriteRule ... [PT]`, nginx `rewrite ... last`).
 * No legitimate visitor ever asks for them, so a hit says "automated reconnaissance".  Behaviour (AB_HONEYPOT_MODE):
 *   monitor (default)  log the hit, answer 404
 *   enforce            revoke the pass cookie (if any), penalise the network prefix, block the address for AB_HONEYPOT_BLOCK_TTL, log, answer 404
 * The response is always a plain 404: nothing tells the client it was a trap.
 * (With the gate loaded the gate itself handles the decoy before this script runs; this file covers deployments that route straight here.)
 */
require_once __DIR__ . '/lib/bootstrap.php';

if (PowKeys::readiness() === null) {
    PowHoneypot::hit(PowRequest::fromGlobals(), 'endpoint');
}
http_response_code(PowConfig::int('AB_HONEYPOT_STATUS', 404, 200, 599));
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
echo 'Not Found.';
