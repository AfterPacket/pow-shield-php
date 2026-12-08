<?php
declare(strict_types=1);

/** Outcome of evaluating one request. */
final class PowVerdict
{
    public string $decision;           // allow | challenge | block | throttle | error
    public string $reason;
    public int $minTier = 0;
    public ?string $cid = null;
    public ?string $pcid = null;
    public int $pt = 0;
    public int $retryAfter = 0;
    public bool $strict = false;

    public function __construct(string $decision = 'allow', string $reason = '')
    {
        $this->decision = $decision;
        $this->reason = $reason;
    }
}

/**
 * The authoritative gate.
 *
 * Loaded with auto_prepend_file (Apache mod_php / php-fpm, nginx + php-fpm, ...)
 * it fully verifies the HMAC pass cookie on EVERY PHP-served request.  The web
 * server rule (Apache RewriteCond / nginx map) that only looks at the cookie
 * *shape* is just a cheap pre-filter for static files and for sparing PHP work.
 */
final class PowGate
{
    /** Endpoint files that must stay reachable without a pass (exact canonical match). */
    public static function endpoints(): array
    {
        $b = strtolower(PowChallenge::base());
        $out = [];
        foreach (['pow.php', 'pow-verify.php', 'beacon.php', 'action.php', 'honeypot.php', 'solver.js', 'action.js'] as $f) {
            $out[] = $b . '/' . $f;
        }
        return $out;
    }

    public static function decide(PowRequest $r): PowVerdict
    {
        $mode = PowConfig::mode('AB_GATE_MODE', 'enforce');
        if ($mode === 'off') {
            return new PowVerdict('allow', 'gate-off');
        }
        $v = self::evaluate($r);
        if ($v->decision !== 'allow') {
            PowLog::event('gate', $v->reason, ['dec' => $v->decision, 'mode' => $mode, 'cid' => $v->cid ?? ($v->pcid ?? ''), 'tier' => $v->minTier], $r);
            if ($mode === 'monitor' && $v->decision !== 'error') {
                return new PowVerdict('allow', 'monitor:' . $v->reason);
            }
        }
        return $v;
    }

    private static function evaluate(PowRequest $r): PowVerdict
    {
        // 1. exclusions: exact endpoint files, then operator prefixes (path only, canonicalised)
        if ($r->path !== null && in_array($r->path, self::endpoints(), true)) {
            return new PowVerdict('allow', 'endpoint');
        }
        if (PowPath::isExcluded($r->uri, PowConfig::list('AB_EXCLUDE_PATHS'))) {
            return new PowVerdict('allow', 'excluded');
        }
        $methods = PowConfig::list('AB_GATE_METHODS', '*');
        if ($methods !== ['*'] && !in_array($r->method, array_map('strtoupper', $methods), true)) {
            return new PowVerdict('allow', 'method-not-gated');
        }

        // 2. never run with a missing / weak secret (fail closed)
        $err = PowKeys::readiness();
        if ($err !== null) {
            PowLog::event('config', 'bad-secret', ['err' => $err]);
            return new PowVerdict('error', 'bad-secret');
        }

        // 3. the cookie
        $raw = $r->cookie(PowPass::cookieName());
        if ($raw === '') {
            return self::challenge('no-cookie');
        }
        [$ok, $p, $perr] = PowToken::parse($raw, 'pass');
        if (!$ok || $p === null) {
            if (in_array($perr, ['sig', 'typ', 'alg'], true)) {
                PowRisk::noteFailure($r->ip);          // forged / mismatched cookie: counts against the sender
            }
            return self::challenge('cookie-' . (string)$perr);
        }
        $cid = (string)($p['cid'] ?? '');
        if (strlen($cid) < 22) {
            return self::challenge('cookie-nocid');
        }
        $tier = max(0, min(3, (int)($p['tr'] ?? 0)));

        if (!hash_equals((string)($p['uah'] ?? ''), PowBind::uah($r))) {
            $v = self::challenge('ua-mismatch', min(3, $tier + 1));
            $v->cid = $cid;
            return $v;
        }

        // 4. server-side revocation
        if (PowRevoke::isRevoked($cid) !== null) {
            if (PowConfig::get('AB_REVOKE_ACTION', 'tier3') === 'block') {
                $v = new PowVerdict('block', 'revoked');
            } else {
                $v = self::challenge('revoked', 3);
            }
            $v->cid = $cid;
            return $v;
        }

        // 5. identity binding.  A mismatch NEVER bans: it re-challenges at a higher tier, and the new pass
        //    inherits the cookie id (pcid) so cookie-jar sharing / replay from other hosts becomes visible
        //    (rebind counter -> revocation after AB_MAX_REBINDS).
        $why = null;
        $bind = PowConfig::mode('AB_BIND_IP', 'enforce');
        if ($bind !== 'off' && !PowBind::ipMatches((string)($p['ipb'] ?? ''), $r->ip)) {
            if ($bind === 'enforce') {
                $why = 'ipb-mismatch';
            } else {
                PowLog::event('monitor', 'ipb-mismatch', ['cid' => $cid], $r);
            }
        }
        $strict = false;
        $tlsMode = PowConfig::mode('AB_TLS_BIND', 'monitor');
        if ($tlsMode !== 'off') {
            $cmp = PowBind::tlsCompare($p, $r->fp);
            if ($cmp === 'mismatch') {
                if ($tlsMode === 'enforce') {
                    $why = $why ?? 'tls-mismatch';
                } else {
                    PowLog::event('monitor', 'tls-mismatch', ['cid' => $cid], $r);
                }
            } elseif ($cmp === 'soft') {
                PowLog::event('monitor', 'tls-ja3-soft', ['cid' => $cid], $r);
                $strict = $tlsMode === 'enforce';
            } elseif ($cmp === 'none') {
                // no fingerprint on one side: fall back to the IP-prefix binding plus stricter per-cookie
                // limits.  Never a hard failure.
                $strict = $tlsMode === 'enforce';
            }
        }
        if ($why !== null) {
            $rebinds = PowState::count('rebind', $cid);
            if ($rebinds >= PowConfig::int('AB_MAX_REBINDS', 4, 1, 100)) {
                PowRevoke::revoke($cid, 'rebind-flood', $r);
                $v = PowConfig::get('AB_REVOKE_ACTION', 'tier3') === 'block'
                    ? new PowVerdict('block', 'rebind-flood')
                    : self::challenge('rebind-flood', 3);
                $v->cid = $cid;
                return $v;
            }
            $v = self::challenge($why, min(3, $tier + 1 + $rebinds));
            $v->cid = $cid;
            $v->pcid = $cid;
            $v->pt = $tier;
            return $v;
        }

        // 6. per-cookie rate limit (stricter when no fingerprint is available in enforce mode)
        $rlMode = PowConfig::mode('AB_CID_RATE_MODE', 'enforce');
        if ($rlMode !== 'off') {
            $limit = PowConfig::int('AB_CID_RATE', 240, 5, 100000);
            if ($strict) {
                $limit = max(5, intdiv($limit * PowConfig::int('AB_STRICT_RATE_PCT', 50, 10, 100), 100));
            }
            $n = PowState::bump('rl', $cid, 60);
            if ($n > $limit) {
                if ($rlMode === 'enforce') {
                    $v = new PowVerdict('throttle', 'cid-rate');
                    $v->retryAfter = 30;
                    $v->cid = $cid;
                    $v->strict = $strict;
                    return $v;
                }
                PowLog::event('monitor', 'cid-rate', ['cid' => $cid, 'n' => $n], $r);
            }
        }

        $v = new PowVerdict('allow', 'ok');
        $v->cid = $cid;
        $v->strict = $strict;
        return $v;
    }

    private static function challenge(string $reason, int $minTier = 0): PowVerdict
    {
        $v = new PowVerdict('challenge', $reason);
        $v->minTier = $minTier;
        return $v;
    }

    /** Sends the response for non-allow verdicts and exits. */
    public static function respond(PowVerdict $v, PowRequest $r): void
    {
        switch ($v->decision) {
            case 'allow':
                return;
            case 'error':
                if (PowConfig::bool('AB_FAIL_OPEN', false)) {
                    return;             // explicit operator opt-in: never lock the site out on misconfiguration
                }
                http_response_code(503);
                header('Content-Type: text/plain; charset=utf-8');
                header('Cache-Control: no-store');
                header('Retry-After: 60');
                echo 'Service temporarily unavailable.';
                exit;
            case 'throttle':
                http_response_code(429);
                header('Content-Type: text/plain; charset=utf-8');
                header('Cache-Control: no-store');
                header('Retry-After: ' . max(1, $v->retryAfter));
                echo 'Too many requests.';
                exit;
            case 'block':
                http_response_code(403);
                header('Content-Type: text/plain; charset=utf-8');
                header('Cache-Control: no-store');
                echo 'Forbidden.';
                exit;
            default: // challenge
                if ($r->isNavigation()) {
                    [$next, $qs] = $r->targetParts();
                    PowChallenge::render($r, PowChallenge::context($r, $v->reason, $v->minTier, $next, $qs, $v->pcid, $v->pt));
                    exit;
                }
                // fetch()/XHR/curl/scanners: no HTML page, just a machine readable refusal
                http_response_code(403);
                header('Content-Type: application/json; charset=utf-8');
                header('Cache-Control: no-store');
                header('X-AB-Challenge: required');
                echo PowUtil::json(['ok' => false, 'error' => 'pow-required']);
                exit;
        }
    }
}

/** Entry point called by __ab/gate.php. */
function pow_gate_run(): void
{
    try {
        $r = PowRequest::fromGlobals();
        $v = PowGate::decide($r);
        PowGate::respond($v, $r);
    } catch (Throwable $e) {
        error_log('pow-shield gate error: ' . get_class($e) . ': ' . $e->getMessage());
        if (!PowConfig::bool('AB_FAIL_OPEN', false)) {
            if (!headers_sent()) {
                http_response_code(503);
                header('Content-Type: text/plain; charset=utf-8');
            }
            echo 'Service temporarily unavailable.';
            exit;
        }
    }
}
