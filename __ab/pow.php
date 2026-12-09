<?php
declare(strict_types=1);

/**
 * /__ab/pow.php  -  JS proof-of-work challenge page.
 *
 * @version 3.0.0-main
 *
 * Normally the gate (__ab/gate.php) renders the challenge in-process, so the URL
 * stays clean.  This endpoint exists for the web-server pre-filter
 * (Apache `RewriteRule ... /__ab/pow.php [PT]`, nginx `rewrite ... /__ab/pow.php last`)
 * and for direct hits.  `next` / `qs` are sanitised to same-origin relative URLs and
 * are emitted with JSON_HEX_* escaping under a nonce-based CSP.
 *
 * Token v3 (typ=chal) carries: jti (128-bit, single use), bits, ph, uah, ipb, tier.
 * Secret requirement: AB_POW_SECRET >= 256 bits (enforced here, in the gate, and in pow-verify.php).
 */
require_once __DIR__ . '/lib/bootstrap.php';
pow_boot_or_die();

$r = PowRequest::fromGlobals();
$next = isset($_GET['next']) && is_string($_GET['next']) ? $_GET['next'] : '/';
$qs = isset($_GET['qs']) && is_string($_GET['qs']) ? $_GET['qs'] : '';

PowChallenge::render($r, PowChallenge::context($r, 'direct', 0, $next, $qs));
