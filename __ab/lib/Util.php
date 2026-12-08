<?php
declare(strict_types=1);

/**
 * Small, dependency-free helpers shared by every pow-shield entry point.
 * Everything in __ab/lib uses the `Pow*` class prefix (or `pow_`) so that the
 * gate can be auto-prepended into arbitrary PHP applications without clashing
 * with their own helpers (the previous pow.php defined a global h()).
 */
final class PowUtil
{
    /** base64url without padding */
    public static function b64e(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    /** strict base64url decode; null on any irregularity */
    public static function b64d(string $s): ?string
    {
        if ($s === '' || strlen($s) > 8192 || !preg_match('/^[A-Za-z0-9_-]+$/D', $s)) {
            return null;
        }
        $s = strtr($s, '-_', '+/');
        $pad = strlen($s) % 4;
        if ($pad === 1) {
            return null;
        }
        if ($pad) {
            $s .= str_repeat('=', 4 - $pad);
        }
        $out = base64_decode($s, true);
        return is_string($out) ? $out : null;
    }

    /** CSPRNG identifier, never fewer than 128 bits (16 random bytes). */
    public static function id(int $bytes = 16): string
    {
        if ($bytes < 16) {
            $bytes = 16;
        }
        return self::b64e(random_bytes($bytes));
    }

    public static function json(array $a): string
    {
        $s = json_encode($a, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return is_string($s) ? $s : '{}';
    }

    public static function jsonArray(string $s): ?array
    {
        $v = json_decode($s, true, 8);
        return is_array($v) ? $v : null;
    }

    /** Constant-time compare that tolerates differing lengths. */
    public static function eq(string $a, string $b): bool
    {
        return hash_equals($a, $b);
    }
}

/** Injectable clock so unit tests can step through TTLs deterministically. */
final class PowTime
{
    private static ?int $fixed = null;

    public static function now(): int
    {
        return self::$fixed ?? time();
    }

    public static function set(?int $t): void
    {
        self::$fixed = $t;
    }

    public static function advance(int $s): void
    {
        self::$fixed = self::now() + $s;
    }
}
