# Changelog

All notable changes to pow-shield-php.  Format: [Keep a Changelog](https://keepachangelog.com/).  Nothing is tagged by
this file; entries are grouped by work item until a maintainer cuts a release.

## [3.0.0-main] - 2026-12-09 (merged from `dev` into `main`; not tagged)

### Challenge page pictures

- `AB_MEME_SRC` defaults to the repository's own `assets/img/clank.jpg` on GitHub (`raw.githubusercontent.com/AfterPacket/pow-shield-php/main/...`), `AB_FOOTER_GIF` to `https://lassiter.eu/assets/img/5465.gif`: a fresh install needs no local
  picture files.  Both settings accept a same-origin path, an `https://` URL (only its origin is added to the CSP `img-src`) or `none`; `http://`, `//host` and junk fall back to the defaults.  The footer image carries `referrerpolicy="no-referrer"`.
  Privacy: with the defaults the visitor's browser contacts GitHub and the author's server (IP, User-Agent; no Referer).  `AB_MEME_SRC=/assets/img/clank.jpg` + `AB_FOOTER_GIF=none` keep the page first-party.
- Tests: `ChallengeImagesTest`.  `.gitattributes`: pictures are binary.  Note: `clank.jpg` is a WebP image that kept its historical `.jpg` name (browsers decode by content).

### nginx `auth_request` mode

- `__ab/pow-check.php`: an internal `auth_request` endpoint that runs the same decision code as the PHP gate and answers with a status code only (204 allow, 401 challenge, 403 refuse, 500 fail closed / 204 with `AB_FAIL_OPEN=1`);
  beacon, 404-ratio and hidden-link signals (which need the response) are switched off in this mode.  The signature is verified for static files, downloads and PHP alike.
- `nginx/sites-available/example.com-auth-request.conf.example` (public tier with `auth_request` + `proxy_pass`, loopback tier with php-fpm), `nginx/snippets/ab_pow_env.conf.example`, docs (`docs/nginx.md`: the mode, its limits,
  and how to upgrade a pre-3.0 `auth_request` setup whose own `pow-check.php` cannot read v3 cookies).
- Challenge page: `Cache-Control: ... no-transform` and `data-cfasync="false"` on the script so Cloudflare Rocket Loader / auto-minify cannot break the nonce-CSP script.
- Tests: `NginxAuthTest` (8) on a real nginx + php-cgi, against the shipped example AND a sanitised production vhost: challenge for static html / pdf, solve, forged and legacy cookies, exempt paths, original method / URI / address
  seen by the check, realip binding, honeypot, rate limit, fail closed / fail open / `off` / `monitor`.

### Embedder hooks (for the WordPress plugin and other hosts)

- `PowVerify::handle()` (`lib/Verify.php`) is the transport-independent verification core; `pow-verify.php` is now a thin wrapper.
- `PowConfig::resolver()`, `PowVersion::setProduct()`, `AB_VERIFY_URL`, `AB_SOLVER_URL`, `AB_CSP_ORIGINS`, `AB_COOKIE_DOMAIN`, `AB_BEACON_URL`; `action.js` accepts `data-endpoint`, `data-solver` and
  `window.PowActionForms` (forms that cannot carry `data-*` attributes).  The challenge page also sends `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Surrogate-Control` and `Vary: Cookie`.

- `action.js` (embedding in hosts that own the `action` POST field, such as WordPress admin-ajax): `data-action-param` renames the field that carries the action, `data-forms='[...]'` lists forms
  without an inline script (strict CSP), `"account": ""` / `data-pow-account=""` binds no account (comment and search forms must not pick up the e-mail field), `data-pow-autosubmit` runs the check
  by itself on interstitial pages.  Tests: `JsActionTest` (node DOM stub).

### Fixed (found while embedding in WordPress)

- `PowUtil::status()`: when the host application has already sent an explicit status LINE (`header('HTTP/1.1 404 Not Found', true, 404)` - WordPress's `status_header()`
  on 404 pages), a later `http_response_code(200|403|429)` is ignored by PHP and the gate's answer went out as 404.  The gate and the challenge page now override the status line too.

### Item 4 - Behavioural detection and revocation

#### Added
- `PowDetect` / `PowHoneypot` / `PowBeacon` (`__ab/lib/Detect.php`): honeypot decoy paths (+ robots.txt `Disallow` decoy, off-screen `aria-hidden` `tabindex=-1` hidden link, optional injection),
  signed same-origin asset-ratio beacon (`/__ab/beacon.php`, `Link: rel=preload`, hourly-bucketed token with no visitor data), velocity, 404 ratio (shutdown hook), default-tool / headless User-Agents
  (scored; only an **empty** UA is refused, enforce mode).  Signals fold into one score; `AB_REVOKE_SCORE` (80) revokes the cookie id and forces tier 3 (or 403) for a TTL; the offender's prefix is penalised.
- Every signal has `off|monitor|enforce` (default monitor); monitor totals are kept separately and logged ("would-revoke").  Signals are logged once per (cookie, signal) per window; ids in the log are daily-rotating hashes.
- `/__ab/honeypot.php`, Apache `RewriteRule` / nginx `location ~*` routing for decoys (examples + installer), `ab-cli.php honeypot` (robots lines, hidden link, routing rules).
- `PowToken::parse(..., allowExpired)` to identify a client by an expired cookie (honeypot), `PowToken::issue(..., iat)` for cache-safe bucketed tokens.
- Tests (requirements (g), (h)): `DetectTest` unit (10) + integration (13) + nginx honeypot routing test; the test server gets a router that emulates the web-server decoy rule.
- Docs: `docs/DETECTION.md`.

### Apache / nginx parity (docs + installer)

- README rewritten: every server-specific step now has an Apache **and** an nginx variant (requirements table, quick install, manual install, secret, web-server
  config, rate limits, DDoS hardening, Cloudflare, troubleshooting).  New pages `docs/apache.md` (mirror of `docs/nginx.md`), `apache/README.md`, `nginx/README.md`;
  `docs/checklist.md` rewritten for both servers and v3 (the old file was a duplicated paste); `docs/modsecurity-global-notes.md` split out; `INSTALL.md` covers nginx
  (SSL, rate limits, verification, logs, troubleshooting, updating, uninstall).
- `install.sh`: persistent state directory `/var/lib/ab_pow` (0700) wired into Apache (`SetEnv`) and nginx (`fastcgi_param`); `NGINX_ETC` / `APACHE_ETC` overridable;
  `main` only runs when executed (sourceable for tests).  `uninstall.sh --server nginx` and state-dir backup.
- `nginx/cloudflare-peers.conf.example`, optional nginx connection-hardening block.
- Tests: `InstallerTest` renders the nginx site/snippet and the Apache vhost from `install.sh` into a scratch directory and checks the output (F12/F13 regressions included).

### Versioning

- Product version **3.0.0-main** (semantic versioning; the `-main` suffix marks a build of the `main` branch that has not been tagged as a release: `php scripts/set-version.php 3.0.0` drops it) lives in `VERSION` and `PowVersion::VERSION`
  (`__ab/lib/Version.php`, constant `POW_SHIELD_VERSION`).  It is printed on the challenge page (footer + `<meta name="generator">`, hide with
  `AB_SHOW_VERSION=0`), in `install.sh` / `uninstall.sh` banners, `php scripts/ab-cli.php version|check`, the README badge and every entry-point
  header.  `php scripts/set-version.php X.Y.Z` updates all locations, `--check` (also a unit test) fails on drift.  The token format has its own
  version (`v3`); the two are independent.  No git tag or release is created by the project tooling.

### Item 3 - Per-request PoW on sensitive actions

#### Added
- `PowAction` (`__ab/lib/Action.php`): challenge `typ=act` bound to action, IP prefix, pass-cookie id, User-Agent and the HMAC of the account name,
  `jti` consumed atomically, `exp <= 120 s`.  Difficulty (base 18, **cap 24 bits**) rises with failures per address, per hashed account and globally;
  re-evaluated at verify time; escalation instead of lock-out; optional soft lock-out (`AB_ACTION_LOCKOUT`); generic message for every failure;
  existing and unknown accounts are indistinguishable.  Modes `off|monitor|enforce` (default `monitor`), per action.
- `/__ab/action.php` (challenge endpoint: POST only, same-site only, rate limited) and `/__ab/action.js` (Web Worker solver with main-thread
  fallback, `aria-live` status, keeps the clicked submit button).
- Helpers for non-WordPress apps: `pow_action_challenge()`, `pow_action_verify()`, `pow_action_record_failure()/_success()`,
  `pow_action_form_attrs()/_form_fields()`; working example `examples/login.php`; `docs/ACTIONS.md`.
- Tests: `ActionTest` (unit, 12), `JsActionTest` (action.js in a DOM stub under Node, Worker + fallback, result verified by PHP), `ActionTest` (integration).

### Item 2 - Bind the pass to client identity

#### Added
- TLS-fingerprint binding (`AB_TLS_BIND` off|monitor|enforce, default monitor): JA4 with JA3 fallback from a trusted proxy header
  (Cloudflare `cf-ja4` / `cf-ja3-hash`, configurable) or a server-set variable (`AB_TLS_JA4`/`AB_TLS_JA3`, direct-TLS modules).
  Only the **stable JA4 segments** (cipher hash, extension hash) are compared, so h2 -> h3 flips do not break users; JA3 mismatches are soft.
- Headers are trusted only from trusted proxies (`AB_FP_TRUST`); untrusted copies are ignored and removed from `$_SERVER`.
  nginx (`geo $realip_remote_addr`) and Apache (`ab-fp-strip.conf`) examples strip inbound copies.
- Rebind handling: a binding mismatch re-challenges one tier higher (never a ban), the new pass inherits the cookie id, repeated rebinds
  (`AB_MAX_REBINDS`) revoke it.  No fingerprint => IP-prefix binding + stricter per-cookie limit (`AB_STRICT_RATE_PCT`), never a hard failure.
- Tests: `TlsTest`, `TlsBindTest`, nginx fingerprint forwarding test.

### Item 1 - Foundation (findings F1-F15, see `docs/SECURITY-FINDINGS.md`)

#### Added
- **Authoritative gate** `__ab/gate.php` (load with `auto_prepend_file`): verifies the HMAC pass cookie on every PHP request, all HTTP methods.
  Web-server rules are now a documented cookie-shape *pre-filter* only.
- **nginx support**: `nginx/` examples (vhost, http-context pre-filter map + `limit_req` zones, Cloudflare realip, PHP snippet, secret include),
  `install.sh --server nginx`, `docs/nginx.md`.  The gate is server-agnostic PHP.
- **Token/cookie format v3** (`v3.<payload>.<mac>`): `alg` field with allowlist, `typ` tag (`chal|pass|act|bcn`), `kid`, 128-bit `cid` and `jti`.
  HMAC-SHA-256 with **HKDF-SHA-256 sub-keys** per purpose; no asymmetric crypto.  `PowSigner` interface (ML-DSA-65 can be plugged in via `__ab/ext/`,
  not implemented, no dependency) and `PowHash` interface (SHA-256 today).
- Single-use challenge tokens (`jti` consumed atomically), challenge and cookie bound to the client's **IP prefix** (/24, /56, configurable) and UA.
- Per-cookie (`cid`) rate limit, server-side **revocation** denylist (`PowRevoke`), trust keyed by `cid` (1 h) instead of IP.
- `PowStore` interface with atomic `add()`/`incr()`: APCu store and a bounded sharded `flock` file store (GC, hashed keys, owner/permission checks).
- `PowPath` canonicaliser (path only, decode once, collapse slashes, dot segments, case-fold, segment-boundary matching); `AB_EXCLUDE_PATHS`.
- Privacy-preserving JSONL decision log (`AB_LOG_*`): reason codes, IPs hashed with a **daily-rotating** HKDF/HMAC key, 7-day retention.
- Trusted-proxy handling for the client address (`AB_TRUSTED_PROXIES[_FILE]`, `AB_REALIP_HEADER`).
- Web Worker solver `__ab/solver.js` (synchronous SHA-256 with mid-state; falls back to WebCrypto).
- `scripts/ab-cli.php` (`check`, `revoke`, `gc`, `config`), systemd timer example, `docs/` (architecture, config, migration/rollback, findings, PQ-TLS note).
- Localhost-only test harness `tests/` (`php tests/run.php`).

#### Changed
- Secret must be >= 256 bits (`openssl rand -base64 48`); enforced in the gate, `pow.php` and `pow-verify.php` (fail closed).
- `pow.php`: nonce-based CSP (no `unsafe-inline`), `JSON_HEX_*` embedding, no UA-based difficulty discount at tier >= 2, challenge text/a11y
  (`role=status`, `aria-live`).  Global helper functions renamed/prefixed (`h()` etc. collided with host applications).
- `pow_hits_bot_paths()` matches whole path segments.
- ModSecurity rate limits key on `REMOTE_ADDR` (restored by `mod_remoteip`); `CF-Connecting-IP` only from Cloudflare ranges (optional rule).
- Apache examples: v3 cookie pre-filter, leading-slash RewriteRule patterns, static skip only for existing files, `/__ab/lib` denied, `mod_php` gate line.
- `install.sh`: deploys the whole `__ab/` tree, writes `.user.ini`, generates vhosts from one corrected pre-filter block, `--server apache|nginx`.
- `rotate-pow-secret.sh.example` supports Apache and nginx; timer example is **daily** (was hourly).

#### Fixed
- F1 cookie shape-only check / no server-side verification; F2 no replay protection, no IP binding, no cookie id; F3 undefined `$valid_solution`
  (failures counted on every request, trust never set, trust keyed by IP); F4 no domain separation / type tag; F5 unbounded, non-atomic state;
  F6 spoofable `CF-Connecting-IP` in ModSecurity rules; F7-analogue substring path matching.
- New: F8 open redirect via `/\host`; F9 UA-controlled difficulty discount; F10 POST/PUT/DELETE bypassed the gate; F11 reflected XSS in `pow.php`;
  F12 never-matching vhost `RewriteRule ^status/ ^__ab/`; F13 installer vhost redirect loop and `!abp=` substring check; F14 hourly rotation vs 6 h cookies; F15 global name collisions.

#### Migration / rollback
See `docs/MIGRATION.md`.  v1/v2 cookies are rejected (visitors solve once).  Roll back with `AB_GATE_MODE=monitor|off` or by removing `auto_prepend_file`.
