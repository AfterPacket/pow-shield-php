# Migration and rollback

## What changes for visitors

* Existing `abp` cookies (v1 `ts.exp.ua.sig` and v2 `v2.<payload>.<sig>`) are **rejected** by the gate: each visitor solves one new
  challenge (a few hundred ms at tier 0) and gets a v3 cookie.  Nothing else changes for them.
* POST/PUT/DELETE requests without a valid pass now get `403 {"error":"pow-required"}` instead of being let through.  Webhooks and
  API callbacks must be excluded: `AB_EXCLUDE_PATHS=/webhooks/stripe,/api/callback` (or `AB_GATE_METHODS=GET,HEAD` to keep the old behaviour).
* CORS preflights (`OPTIONS`) are gated as well; exclude the API prefix if browsers call it cross-origin.

## Upgrade steps (recommended order)

1. **Secret.**  `AB_POW_SECRET` must be >= 256 bits.  Existing 48+ character base64 secrets from `install.sh` already qualify;
   check with `php scripts/ab-cli.php --env-file /etc/apache2/pow.env check`.
2. **Deploy the whole `__ab/` directory** (not just three files): `gate.php`, `lib/`, `solver.js`, `pow.php`, `pow-verify.php`, `pow_tier.php`.
3. **Load the gate in `monitor` mode first**: `AB_GATE_MODE=monitor` (+ `AB_BIND_IP=monitor`).  Nothing is blocked; `ev:"gate"` entries
   with `dec:"challenge"` in the decision log show what *would* have been challenged.  Review for false positives (webhooks, APIs).
4. Add the exclusions you need, then switch to `AB_GATE_MODE=enforce` (the default).
5. Update the web-server config from the new examples (`apache/…`, `nginx/…`): cookie pre-filter for v3, `/__ab/lib` denied, static-file
   skip only for existing files, vhost RewriteRule patterns with a leading `/`.
6. Optional: bind to TLS fingerprints (`docs/CONFIG.md`), per-action PoW (`docs/ACTIONS.md`), honeypots / beacon / velocity / 404 ratio / tool UAs (`docs/DETECTION.md`).  Each ships in `monitor`.
   Honeypots need the decoy routing rule from the new vhost examples (`RewriteRule … /__ab/honeypot.php [PT,L,NC]` / nginx `location ~* … { rewrite ^ /__ab/honeypot.php last; }`).

## Upgrading an nginx `auth_request` setup

A pre-3.0 site that gates with `auth_request /__ab/pow-check.php` has its own per-site `pow-check.php` that only understands the old cookie format: replace it (and `pow.php`, `pow-verify.php`) with the new
`__ab/` together, add the settings snippet and the `solver.js` location, and cut over in one step.  Step-by-step and rollback: [`nginx.md`](nginx.md#upgrading-a-pre-30-auth_request-setup).

## Rotation interval

The previous secret stays valid for exactly one rotation.  The old systemd timer rotated **hourly**, which invalidated every visitor's
pass after 1-2 hours.  The shipped timer is now `daily`; keep the interval >= `AB_COOKIE_TTL` (default 6 h).

## Rollback

* **Soft:** `AB_GATE_MODE=monitor` (log only) or `off` (disabled).  No restart needed beyond the usual reload.
* **Remove the gate:** delete the `auto_prepend_file` line (`.user.ini`, pool config, `PHP_VALUE`, `php_value`) and reload.  The old
  pre-filter regex accepts `v2.` cookies and the new pre-filter accepts `v2` and `v3` shapes, so visitors do not loop.
* **Back to the old code:** `git checkout main -- __ab/ apache/ modsecurity/` (the v2 files).  v3 cookies are not understood by v2 code,
  so visitors solve once more.  State (`ab_pow_state_v3`) is a separate directory and can simply be deleted.
* Nothing in the v3 state needs migrating: it is all TTL'd counters and denylists.

## Behaviour you may notice

* `pow.php` embeds the target URL with `JSON_HEX_*` escaping under a nonce-based CSP (fixes a reflected XSS), and refuses `/\host`,
  `//host` and control characters as redirect targets (fixes an open redirect).
* LibreWolf/mobile discounts no longer apply at tier 2/3.
* `pow_hits_bot_paths()` matches whole path segments: `/administrator-guide` no longer scores as `/admin`.
