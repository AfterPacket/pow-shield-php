<?php
declare(strict_types=1);

/**
 * /__ab/beacon.php  -  asset-ratio beacon (a 1x1 transparent GIF).
 *
 * @version 3.0.0-main
 *
 * After a pass the gate adds   Link: </__ab/beacon.php?t=<signed token>>; rel=preload; as=image   to HTML navigations.  A real browser fetches
 * the image on its own; scrapers and scanners that only read HTML never do.  Many HTML loads with (almost) no beacon loads for one pass
 * cookie raise its risk score (AB_BEACON_MODE, default monitor).
 *
 * Properties: same-origin, no third party, no fingerprinting (the token carries no visitor data and is identical for every visitor within an
 * hour, so CDN caching / Cloudflare Early Hints cannot cross-contaminate); the pass cookie sent with the request is what gets credited;
 * the response is never cached and always the same 43 bytes.
 */
require_once __DIR__ . '/lib/bootstrap.php';

header('Content-Type: image/gif');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');
header('Content-Length: ' . strlen(PowBeacon::GIF));

if (PowKeys::readiness() === null && PowBeacon::mode() !== 'off') {
    $r = PowRequest::fromGlobals();
    if (PowState::bump('brate', $r->ip, 60) <= PowConfig::int('AB_BEACON_RATE', 600, 30, 100000)) {
        PowBeacon::record($r, isset($_GET['t']) && is_string($_GET['t']) ? $_GET['t'] : '');
    }
}
echo PowBeacon::GIF;
