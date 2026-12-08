<?php
declare(strict_types=1);

/**
 * Identity binding of tokens and pass cookies.
 *
 * ua   SHA-256(User-Agent) truncated to 128 bits (not secret; a consistency check)
 * ipb  HMAC-SHA-256 tag (HKDF sub-key "ipb") over the client's network PREFIX
 *      (/24 IPv4, /56 IPv6 by default, AB_BIND_V4_BITS / AB_BIND_V6_BITS).
 *      The cookie never contains an address, only a keyed tag.
 */
final class PowBind
{
    public static function uah(PowRequest $r): string
    {
        return PowUtil::b64e(substr(hash('sha256', $r->ua, true), 0, 16));
    }

    public static function ipb(string $ip): string
    {
        return PowKeys::mac('ipb', PowNet::prefix($ip), 12);
    }

    /** True when `$claim` equals the tag of `$ip`'s prefix under ANY configured secret (rotation-safe). */
    public static function ipMatches(string $claim, string $ip): bool
    {
        if ($claim === '') {
            return false;
        }
        $ok = false;
        foreach (PowKeys::macs('ipb', PowNet::prefix($ip), 12) as $tag) {
            if (hash_equals($tag, $claim)) {
                $ok = true;
            }
        }
        return $ok;
    }

    /** Stable identifier of the client's network prefix for penalty/state keys. */
    public static function prefixId(string $ip): string
    {
        return bin2hex(PowNet::prefix($ip));
    }
}
