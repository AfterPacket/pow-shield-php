<?php
declare(strict_types=1);

/**
 * Product version (single source of truth for PHP code; the repository-level `VERSION` file and every place
 * that prints a version are kept in sync with `php scripts/set-version.php`, and a unit test fails when they drift).
 *
 * Do not confuse with the *token format* version (`v3` in `v3.<payload>.<mac>`), which only changes when the wire
 * format changes.  Semantic versioning: MAJOR.MINOR.PATCH, `-dev` marks an unreleased development build.
 */
final class PowVersion
{
    public const VERSION = '3.0.0-dev';
    public const NAME = 'pow-shield-php';
    public const TOKEN_FORMAT = 3;

    /** "PoW Shield v3.0.0-dev" */
    public static function label(): string
    {
        return 'PoW Shield v' . self::VERSION;
    }

    /** Whether the version may be shown to visitors on the challenge page (AB_SHOW_VERSION, default on). */
    public static function visible(): bool
    {
        return PowConfig::bool('AB_SHOW_VERSION', true);
    }
}

if (!defined('POW_SHIELD_VERSION')) {
    define('POW_SHIELD_VERSION', PowVersion::VERSION);
}
