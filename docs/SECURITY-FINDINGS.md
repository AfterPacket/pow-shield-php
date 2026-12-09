# Security findings (audit of pow-shield-php, merged into `main`)

> pow-shield-php v3.0.0-main

Every finding was re-verified against the original code (`main` @ a64b353) before it was fixed.  "Test" names refer to
`php tests/run.php` (see `tests/README.md`).  Line numbers are from the original files.

## Findings table

| ID | Severity | Where (original) | Verified? | Fix | Test | Status |
|----|----------|------------------|-----------|-----|------|--------|
| F1 | High | `apache/sites-available/example.com.conf.example:169` (cookie regex); no verifier anywhere | **Yes.** Only the *shape* `abp=\d+.\d+.x.y` was checked; nothing server-side ever verified the HMAC.  Worse: the regex describes the old 4-part cookie while `pow-verify.php:178` issues `v2.` cookies, which the regex does not match, so a visitor who solved the PoW was challenged again (the v2 regex was only a comment, L180).  `install.sh:738` used `!abp=` (substring: `abp=1` passes). | New authoritative gate `__ab/gate.php` (auto_prepend_file) verifies the HMAC cookie on every gated request; regex is now a documented pre-filter accepting `v2`/`v3` shapes; installer vhost generated from the same corrected block | `Gate :: (a) forged cookies are rejected` (9 forgery classes), `Gate :: no cookie…`, `Crypto :: forged / tampered tokens` | **Fixed** (Item 1) |
| F2 | High | `pow.php:121` (`salt`), `pow-verify.php:176-194` | **Yes.** `salt` is random but never stored/consumed; token has no IP binding; cookie = UA hash + 6 h, no id. | v3 challenge token has `jti` (128-bit) consumed atomically with `PowStore::add()`; token and cookie carry `ipb` (HMAC of the /24 or /56 prefix); cookie carries `cid` (128-bit) used for rate limit, trust, revocation | `Gate :: (b) token replay…`, `Gate :: (c) cookie replayed from a different IP prefix…`, `Store :: atomicity across processes`, `Gate :: per-cookie rate limit`, `Gate :: server-side revocation` | **Fixed** (Item 1: IP-prefix binding; Item 2: TLS-fingerprint binding + rebind detection) |
| F3 | Medium | `pow-verify.php:27-30`; `pow_tier.php:107,142` | **Yes.** `$valid_solution` is undefined (PHP: `Warning: Undefined variable`), so `pow_mark_failed()` ran on *every* request (reproduced: one token-less request left `fails=1`, `trust=0`).  Trust was keyed by IP: `-40` risk for 24 h for the whole NAT. | Failures counted only on bad PoW / forged / replayed tokens; trust keyed by `cid`, TTL 1 h, never by IP | `Risk :: F3 failures…`, `Risk :: F3 trust is keyed by cookie id…`, `Gate :: F3 only a bad PoW counts…` | **Fixed** (Item 1) |
| F4 | Medium | `pow.php:115-134`, `pow-verify.php:96,194` | **Yes.** Token and cookie signed by the same raw secret, no `typ`; only the incidental `bits` field stopped a cookie being a token. | HKDF-SHA256 sub-keys per purpose + `typ` in every payload, checked before the MAC | `Crypto :: typ confusion…`, `Crypto :: domain separation…`, `Gate :: (b)` (cookie as token → `typ`) and `(a)` (token as cookie) | **Fixed** (Item 1) |
| F5 | Medium | `pow_tier.php:14-60` | **Yes.** One `sha256(key).json` file per key in `/tmp/ab_pow_state`; `pow_state_bump()` = get-then-set (lost updates); nothing deletes expired files; APCu path equally non-atomic. | `PowStore` interface: APCu (`apcu_add/inc`) or sharded `flock` files (fixed number of shard files, entry cap, eviction, GC, hashed keys, owner/permission check) | `Store :: file store is bounded…`, `Store :: GC…`, `Store :: atomicity across processes`, `Gate :: F5 state is bounded under IP rotation` | **Fixed** (Item 1) |
| F6 | Medium | `modsecurity/ab_pow_ratelimit.conf:12` | **Yes.** `CF-Connecting-IP` copied into the rate-limit key unconditionally. | ModSecurity keys on `REMOTE_ADDR` only (mod_remoteip restores it from trusted proxies); optional rule trusts the header only from Cloudflare ranges.  PHP side: forwarded header honoured only from `AB_TRUSTED_PROXIES`.  nginx: `realip` + `set_real_ip_from` | `Net :: client IP: forwarded header honoured ONLY from a trusted proxy`, `Gate :: F6 …` (ModSecurity rules themselves could not be executed here: no Apache in the test environment) | **Fixed** (Item 1) |
| F7 | High | *pow-shield-wp* `class-pow-core.php` ~L170, 187, 258-298 | **Not in this repository** (WordPress plugin).  The analogous weakness here is `pow_hits_bot_paths()` substring matching (`pow_tier.php:81`, `'/admin'` matches `/administrator-guide`, `/blog/admin-tips`). | PHP repo: `PowPath` canonicaliser + whole-segment matching for exclusions and bot paths (path only, decode once, collapse slashes, dot segments, case-fold).  WP repo: see that repository's `docs/SECURITY-FINDINGS.md` | `Path :: *` (11 table/boundary/bypass tests), `Gate :: (e) exclusion-bypass attempts…` | **Fixed** in this repo and in the WordPress plugin (pow-shield-wp 2.0.0-dev, branch `dev`: `GateWpTest :: F7 ...`, 3 tests on a real WordPress) |
| F8 | Medium | `pow.php:151`, `pow-verify.php:64` (`safe_rel_url`) | **New, verified.** `/\evil.example` passes the `//` check; browsers treat `\` as `/`, so `location.replace('/\evil.example')` leaves the origin (open redirect after a successful solve). | `PowChallenge::safeRel()` rejects backslashes, control characters, `//`, absolute URLs and the endpoint directory; client side re-checks `/^\/(?![\/\\])/` | `Path :: safeRel blocks open redirects`, `Gate :: F8` | **Fixed** (Item 1) |
| F9 | Medium | `pow.php:189-190` | **New, verified.** `if ($isMobile) $BITS = min($BITS, 18); if ($isPrivacy) … 16` applies at every tier, so an attacker who sends a LibreWolf UA gets 16 bits even when the server wants 24. | UA discounts only at tier 0-1 | `Risk :: F9 …` | **Fixed** (Item 1) |
| F10 | High | `example.com.conf.example:160-162` | **New, verified.** The only enforcement point skipped every non-GET/HEAD request, so sqlmap/nuclei/ffuf POST traffic never met the gate. | The PHP gate covers all methods (`AB_GATE_METHODS`, default `*`); non-navigations get `403 pow-required` | `Gate :: no cookie: …403 JSON refusal` | **Fixed** (Item 1) |
| F11 | High | `pow.php:426-427` | **New, verified (reproduced).** `json_encode($target, JSON_UNESCAPED_SLASHES)` leaves `<`/`>` intact: `?q=</script><script>…` (percent-encoded by the browser, decoded by PHP) closes the script element and runs on the site origin; CSP was `script-src 'unsafe-inline'`. | `JSON_HEX_TAG\|AMP\|APOS\|QUOT`, nonce-based CSP (`script-src 'nonce-…'`, `worker-src 'self'`, no `unsafe-inline`), sanitised target | `Risk :: F11 challenge page cannot be XSS-ed…` | **Fixed** (Item 1) |
| F12 | Low | `example.com.conf.example:154,158` | **New, verified by Apache semantics.** In `<VirtualHost>` context `RewriteRule` patterns match the path *with* its leading `/`; `^status/` and `^__ab/` never match, so the documented skips for `/status/` and the endpoints silently did nothing.  Also `%{REQUEST_FILENAME}` is only the URL in vhost context. | `^/status(/|$)`, `^/__ab/`, `%{DOCUMENT_ROOT}%{REQUEST_URI} -f` for the static skip | config review (Apache not available in the test environment) | **Fixed** (Item 1, untested against a live Apache) |
| F13 | Medium | `install.sh` generated vhosts (L572/631/761) | **New, verified by reading.** The generated 443 vhosts end with an unconditional `RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301]`: once a visitor has a cookie every request redirects to itself.  Domain vhost also contained a second, conflicting `!abp=` redirect block. | Both vhosts now generated from one corrected block (`emit_prefilter_block`) | `bash -n` + rendered output review | **Fixed** (Item 1, untested on a live host) |
| F14 | Low | README timer example (`OnCalendar=hourly`) | **New.** Only one previous secret is kept, so hourly rotation invalidates a visitor's 6 h pass after 1-2 h. | Timer example is `daily`; docs say interval >= cookie TTL | - | **Fixed** (docs/config) |
| F15 | Low | `pow.php:77,151,165` etc. | **New.** Global functions `h()`, `safe_rel_url()`, `client_ip()`, `b64url_*` collide when the gate is prepended into an application (CakePHP defines `h()`). | Everything is `Pow*` classes / `pow_`-prefixed | all suites load the library next to the test framework | **Fixed** (Item 1) |

Items 2-4 (identity binding, per-request PoW for sensitive actions, behavioural detection) are new defences rather than findings; their notes follow.

### Item 2 notes

| Topic | Result |
|-------|--------|
| Cookie solved in a headless browser, replayed from curl/sqlmap/nuclei | re-challenged when the TLS fingerprint differs (`TlsBindTest (d)`); only possible when a trusted fingerprint source exists (Cloudflare headers, or a JA3/JA4 module) |
| Spoofed fingerprint header from the internet | ignored, removed from `$_SERVER`, never turned into a binding (`TlsBindTest :: untrusted…`, `NginxTest :: nginx forwards TLS fingerprints…`) |
| JA3 | unstable under Chrome's extension-order randomisation: soft by default |
| h2 <-> h3 | tolerated (stable segments, QUIC-aware extension hash) |
| Fingerprint unavailable | IP-prefix binding + stricter limit, never a hard failure.  A request that bypasses the proxy therefore carries no fingerprint: **firewall the origin** |

### Item 3 notes

| Topic | Result |
|-------|--------|
| Credential stuffing / brute force | every attempt needs fresh, single-use, per-action work; difficulty rises per address, per hashed account and globally (cap 24 bits) |
| Pre-solved cheap challenges | difficulty is recomputed at verify time; a stale cheap token is `insufficient` and burned |
| Token shared between workers | bound to cookie id, network prefix and UA; challenge for account A is refused for account B |
| User enumeration | failures recorded for unknown accounts too; identical difficulty progression and message (`ActionTest`) |
| Account lock-out DoS | none by default (escalation only); soft lock-out is opt-in and temporary |
| Privacy | the account name is only ever an HMAC (never stored, logged or put in a token) |
| Residual | an attacker with a real browser can still pay the work per attempt; the cost is what limits throughput (see docs/ACTIONS.md table) |

### Item 4 notes

| Topic | Result |
|-------|--------|
| Reconnaissance (`/.env`, `/.git`, `/backup.sql`, ...) | decoy paths routed to PHP; a hit revokes the cookie id, blocks the address for a TTL, penalises the prefix; answer is a plain 404 (`DetectTest (g)`) |
| HTTP-library clients (curl, ffuf, nuclei, sqlmap, requests) | no beacon loads -> `beacon-missing`; tool User-Agents scored (tier up), only an *empty* UA refused; burst and 404-ratio signals; combined score revokes (`DetectTest (h)`, `signals FOLD`) |
| False positives | every signal ships in `monitor`; the consequence of a revoke is one tier-3 solve, never a lock-out; the beacon is cache-safe (hourly token without visitor data) |
| Privacy | hashed ids with a daily-rotating key, reason codes only, 7-day retention; no fingerprinting beyond opt-in keyed tags; no third parties |

## Residual risks - what a determined agent can still do

Be clear-eyed: this project raises the **cost and visibility** of automation; it does not make automation impossible.

1. **A real browser at human speed passes.**  A multi-agent system that drives a real (headless or extension-based) browser, sets a normal User-Agent, fetches the beacon, never touches a decoy and
   paces itself looks like a person to every signal here.  What remains is the PoW per identity and per sensitive action.
2. **PoW is CPU work, and GPUs are fast.**  18-24 bits is 0.26-16.8 M SHA-256 evaluations: ~0.1-9 s for the in-browser solver (measured table in `docs/ACTIONS.md`), but milliseconds on a GPU or FPGA.  The gate
   makes every identity (network prefix, cookie, account, action) *pay a round trip and a solve*, which breaks naive scanners and makes mass abuse linear in identities - it is not an economic barrier against an adversary
   with accelerators.  The `PowHash` interface exists so a memory-hard function can be introduced later (it would need a WASM solver in the browser); none is implemented.
3. **Fresh identities are cheap.**  Dropping the cookie / rotating the IP gives a new challenge at tier 0-1 (raised by the per-prefix penalty and, in enforce mode, tool User-Agents).  Binding stops *sharing* a pass,
   not *buying a new one*.  Large IP pools (residential proxies, cloud ranges) and /24-/56 prefix granularity limit what binding can do; CGNAT shares a prefix between many humans.
4. **TLS-fingerprint binding is only as good as the fingerprint.**  Tools that impersonate browser handshakes (uTLS, curl-impersonate) pass it; it needs a trusted fingerprint source (Cloudflare headers or a JA3/JA4 module)
   and a locked-down origin; JA3 is unstable under Chrome's extension-order randomisation and is therefore soft by default.  A request that bypasses the fingerprinting proxy carries no fingerprint (no binding, stricter limit).
5. **Behavioural signals are heuristics.**  They can be evaded by imitation and can misjudge text browsers, image-blocking clients and API consumers on HTML pages; hence `monitor` first and tier-3-not-ban as the consequence.
6. **PHP-served requests only.**  Static files served by the web server never reach the gate; the cookie-shape pre-filter is not authentication.  Protect private downloads by serving them through PHP.
7. **Shared secret.**  Every web node holds `AB_POW_SECRET`; whoever steals it can forge passes (symmetric design).  Rotate (daily), keep the file root-only, and note rotation keeps only one previous secret.
8. **State store limits.**  APCu is per host/process group; the file store is bounded (oldest-expiring entries are evicted under an extreme flood, which can drop counters and, in the worst case, early denylist entries).
   Multi-node deployments need a shared store (the WordPress plugin uses the object cache / options; a Redis `PowStore` would be a straightforward addition).
9. **Operational.**  JavaScript is required (no CAPTCHA fallback, no server-side alternative for assistive tech that disables scripts); an HTML interstitial costs PHP time under a flood (rate limits exist at the edge and per IP).
10. **Not executed in the test environment:** the Apache vhosts and ModSecurity rules (no Apache here; reviewed against the documentation) and `install.sh` on a real host (its generators are tested by rendering into a scratch directory).
    nginx is exercised for real (nginx + php-cgi).  APCu is tested on Windows PHP 8.2 only.
11. **WordPress plugin (F7)** is a separate repository, [pow-shield-wp](https://github.com/AfterPacket/pow-shield-wp) 2.0.0-dev, which vendors this library (`includes/lib`, `scripts/sync-lib.php`) and has its own findings, tests and residual-risk list (`docs/SECURITY-FINDINGS.md` there).  Fixes to this library reach the plugin only after a resync.

## Recommended staged rollout

1. **Week 0 - observe.**  Deploy the whole `__ab/` tree, load the gate with `AB_GATE_MODE=monitor` and `AB_BIND_IP=monitor`; keep every other feature at its `monitor` default.  Read the JSON Lines decision log
   (`ev:"gate"`, `ev:"monitor"`, `ev:"honeypot"`, `ev:"action"`): what *would* be challenged, bound-mismatched, revoked?
2. **Week 1 - enforce the foundation.**  Add exclusions for webhooks/APIs (`AB_EXCLUDE_PATHS`), switch `AB_GATE_MODE=enforce` (default).  Verify with the three curl probes in the README.  Keep the rollback ready (`AB_GATE_MODE=monitor`).
3. **Week 2 - identity.**  `AB_BIND_IP=enforce` is already the default; if you front with Cloudflare, strip the inbound fingerprint headers, then `AB_TLS_BIND=monitor` -> `enforce`.
4. **Week 3 - sensitive actions.**  Wire the forms (`examples/login.php`), run `AB_ACTION_MODE_LOGIN=monitor`, then `enforce`; add registration, reset, search, comments.
5. **Week 4 - detection.**  Decoy routing + robots.txt + hidden link, `AB_HONEYPOT_MODE=enforce` first (near-zero false positives), then the UA/velocity/404/beacon signals one by one.
6. Throughout: rotate the secret daily, keep Cloudflare/Apache/nginx lists current, firewall the origin, review the log weekly.

## Reproducing the evidence

```bash
php tests/run.php                       # everything: unit + localhost integration (about 4 minutes; ~130 tests)
php tests/run.php --suite=unit          # seconds
php tests/run.php --suite=integration   # php -S + auto_prepend_file (+ real nginx when AB_TEST_NGINX is set)
php tests/run.php --full-tiers          # also solves a real 24-bit challenge and prints the per-tier timing table
AB_TEST_NGINX=/usr/sbin/nginx php tests/run.php --filter=nginx    # shipped nginx examples against a real nginx + php-cgi
php scripts/set-version.php --check     # version consistency
```

The harness only talks to 127.0.0.1 (`Loopback :: test harness hard-refuses every non-loopback target`).  Requirements (a)-(j) are mapped to tests in `tests/README.md`.
