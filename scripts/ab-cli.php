#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * pow-shield operator CLI (never exposed over HTTP - it lives outside __ab/).
 *
 * @version 3.0.0-main
 *
 *   php scripts/ab-cli.php [--env-file FILE] check
 *   php scripts/ab-cli.php [--env-file FILE] revoke <cid|cookie-value>
 *   php scripts/ab-cli.php [--env-file FILE] gc
 *   php scripts/ab-cli.php [--env-file FILE] config
 *   php scripts/ab-cli.php honeypot        (robots.txt lines, hidden link, Apache + nginx routing for the configured decoys)
 *   php scripts/ab-cli.php version
 *
 * --env-file reads the same file the web server includes:
 *   Apache  /etc/apache2/pow.env            (SetEnv NAME "value")
 *   nginx   /etc/nginx/ab_pow_secret.conf   (fastcgi_param NAME "value";)
 * Run it as the web-server user so it sees the same state store, e.g.
 *   sudo -u www-data php scripts/ab-cli.php --env-file /etc/apache2/pow.env check
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
define('AB_GATE_NO_RUN', 1);
require dirname(__DIR__) . '/__ab/lib/bootstrap.php';

$args = array_slice($argv, 1);
$cfg = [];
if (($i = array_search('--env-file', $args, true)) !== false) {
    $file = $args[$i + 1] ?? '';
    array_splice($args, $i, 2);
    foreach (@file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        if (preg_match('/^\s*(?:SetEnv|fastcgi_param)\s+(AB_[A-Z0-9_]+)\s+"?([^";]*)"?\s*;?\s*$/', $line, $m)) {
            $cfg[$m[1]] = $m[2];
        }
    }
    if (!$cfg) {
        fwrite(STDERR, "no AB_* settings found in $file\n");
        exit(2);
    }
    foreach ($cfg as $k => $v) {
        if ($v === '') {
            unset($cfg[$k]);
        }
    }
    PowConfig::override($cfg);
}
$cmd = $args[0] ?? 'help';

if (in_array($cmd, ['revoke', 'gc'], true) && PowStores::get() instanceof PowApcuStore) {
    fwrite(STDERR, "The state store is APCu, which is private to each PHP process: a CLI process cannot see or change\n"
        . "the web server's cache.  Use AB_STORE=file (shared on disk) if you want CLI revocation, or let the\n"
        . "detectors / honeypot revoke automatically.\n");
    exit(3);
}

function mask(string $k, string $v): string
{
    return strpos($k, 'SECRET') !== false ? substr($v, 0, 4) . '…(' . strlen($v) . ' chars)' : $v;
}

switch ($cmd) {
    case 'version':
        echo PowVersion::label(), ' (token format v', PowVersion::TOKEN_FORMAT, ', PHP ', PHP_VERSION, ")\n";
        exit(0);

    case 'honeypot':
        $alts = [];
        foreach (PowHoneypot::rawPaths() as $p) {
            $alts[] = str_replace('\\-', '-', preg_quote(ltrim($p, '/'), '#'));
        }
        $re = '^/(' . implode('|', $alts) . ')(/|$)';
        echo "# robots.txt - compliant crawlers stay away, scrapers that mine Disallow lines for juicy paths do not\n";
        echo implode("\n", PowHoneypot::robotsLines()), "\n\n";
        echo "# hidden link (aria-hidden, tabindex=-1, off-screen): put before </body> in your layout, or set AB_HONEYPOT_INJECT=1\n";
        echo PowHoneypot::linkHtml(), "\n\n";
        echo "# Apache (vhost, before the pre-filter rules)\n";
        echo 'RewriteRule ', $re, ' /__ab/honeypot.php [PT,L,NC]', "\n\n";
        echo "# nginx (server block, regex location before the generic rules)\n";
        echo 'location ~* ', $re, " {\n    rewrite ^ /__ab/honeypot.php last;\n}\n\n";
        echo '# mode: ', PowHoneypot::mode(), "  (AB_HONEYPOT_MODE off|monitor|enforce); decoys must NOT exist on your site\n";
        exit(0);

    case 'check':
        echo PowVersion::label(), "\n";
        $ok = true;
        $err = PowKeys::readiness();
        printf("secret (AB_POW_SECRET)   : %s\n", $err === null ? 'OK (>= 256 bits)' : 'FAIL - ' . $err);
        $ok = $ok && $err === null;
        $prev = PowConfig::get('AB_POW_SECRET_PREV');
        printf("previous secret          : %s\n", $prev === '' ? 'not set' : (PowKeys::secretError($prev) === null ? 'OK (accepted for overlap)' : 'IGNORED - too weak'));
        printf("algorithms               : %s\n", implode(',', PowSigners::allowed()));
        $store = PowStores::get();
        printf("state store              : %s\n", get_class($store));
        try {
            $k = 'selftest:' . bin2hex(random_bytes(4));
            $w = $store->add($k, 1, 5) && !$store->add($k, 1, 5) && $store->incr($k . 'c', 5) === 1;
            $store->delete($k);
            printf("store atomic add/incr    : %s\n", $w ? 'OK' : 'FAIL');
            $ok = $ok && $w;
        } catch (Throwable $e) {
            printf("store atomic add/incr    : FAIL - %s\n", $e->getMessage());
            $ok = false;
        }
        printf("log directory            : %s\n", PowLog::dir());
        printf("modes                    : gate=%s bind_ip=%s cid_rate=%s\n", PowConfig::mode('AB_GATE_MODE', 'enforce'), PowConfig::mode('AB_BIND_IP', 'enforce'), PowConfig::mode('AB_CID_RATE_MODE', 'enforce'));
        printf("bits per tier            : %s\n", implode('/', array_map([PowRisk::class, 'bitsForTier'], [0, 1, 2, 3])));
        exit($ok ? 0 : 1);

    case 'revoke':
        $v = $args[1] ?? '';
        if (strncmp($v, 'v3.', 3) === 0) {
            [$okc, $p] = PowToken::parse($v, 'pass', null, true);
            if (!$okc || !isset($p['cid'])) {
                fwrite(STDERR, "cookie did not verify\n");
                exit(1);
            }
            $v = (string)$p['cid'];
        }
        if (strlen($v) < 22) {
            fwrite(STDERR, "usage: revoke <cid|cookie>\n");
            exit(2);
        }
        PowRevoke::revoke($v, 'operator');
        echo "revoked cid " . substr($v, 0, 6) . "… for " . PowRevoke::ttl() . "s\n";
        exit(0);

    case 'gc':
        printf("removed %d expired entries\n", PowStores::get()->gc());
        exit(0);

    case 'config':
        foreach (array_merge($_SERVER, $cfg) as $k => $v) {
            if (is_string($k) && strncmp($k, 'AB_', 3) === 0 && is_string($v)) {
                printf("%s=%s\n", $k, mask($k, $v));
            }
        }
        exit(0);

    default:
        echo "usage: ab-cli.php [--env-file FILE] check|revoke <cid|cookie>|gc|config|honeypot|version\n";
        exit($cmd === 'help' ? 0 : 2);
}
