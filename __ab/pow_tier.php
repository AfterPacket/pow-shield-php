<?php
declare(strict_types=1);

/**
 * Backwards compatible procedural wrappers around the v3 library (lib/Risk.php).
 *
 * @version 3.0.0-main
 *
 * Differences from v1/v2 worth knowing:
 *  - state lives in a bounded, atomic PowStore (APCu or sharded flock files), not one
 *    file per key in /tmp
 *  - pow_hits_bot_paths() matches whole path segments (no more '/admin' substring hits)
 *  - trust is keyed by the pass-cookie id (pow_mark_trusted($cid)), never by raw IP
 */
require_once __DIR__ . '/lib/bootstrap.php';

if (!function_exists('pow_client_ip')) {
    function pow_client_ip(): string
    {
        return PowRequest::fromGlobals()->ip;
    }

    function pow_hits_bot_paths(?string $uri = null): bool
    {
        $uri = $uri ?? (string)($_SERVER['REQUEST_URI'] ?? '/');
        return PowPath::hitsBotPath(PowPath::normalize($uri));
    }

    function pow_risk_score(?string $ip = null, ?string $cid = null): int
    {
        $r = PowRequest::fromGlobals();
        if ($ip !== null) {
            $r->ip = $ip;
        }
        return PowRisk::score($r, $cid)['score'];
    }

    function pow_tier_from_score(int $score): int
    {
        return PowRisk::tierFromScore($score);
    }

    function pow_bits_for_tier(int $tier): int
    {
        return PowRisk::bitsForTier($tier);
    }

    function pow_message_for_tier(int $tier): array
    {
        return PowRisk::messageForTier($tier);
    }

    /** Call after a successful PoW verify.  Keyed by pass-cookie id. */
    function pow_mark_trusted(string $cid): void
    {
        PowRisk::markTrusted($cid);
    }

    /** Call ONLY on a bad / forged / replayed PoW. */
    function pow_mark_failed(string $ip): void
    {
        PowRisk::noteFailure($ip);
    }
}
