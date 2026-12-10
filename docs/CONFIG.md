# Configuration reference

All settings are environment variables prefixed `AB_`.  Where you set them depends on the server:

| Server | Where |
|--------|-------|
| Apache | `SetEnv AB_X "value"` (e.g. in `/etc/apache2/pow.env`, root 0600) |
| nginx  | `fastcgi_param AB_X "value";` (secret: `/etc/nginx/ab_pow_secret.conf`; the rest: `snippets/ab_pow_php.conf`) |
| php-fpm | `env[AB_X] = value` in the pool |
| tests / CLI | real environment variables |

**Rollout modes.**  Every enforcement feature takes `off | monitor | enforce`.
`monitor` evaluates the rule and writes the decision to the log (`ev:"monitor"` / `dec:"..."`) but never changes the response.
Correctness fixes default to `enforce`; new detections default to `monitor`.

Check a deployment with `php scripts/ab-cli.php --env-file <your env file> check`.

## Core (foundation)

| Variable | Default | Meaning |
|----------|---------|---------|
| `AB_POW_SECRET` | *(required)* | >= 256 bits: `openssl rand -base64 48` / `openssl rand -hex 32`. Weak/placeholder values are refused (503 / 500, fail closed). |
| `AB_POW_SECRET_PREV` | - | previous secret, accepted for overlap during rotation (ignored if weak) |
| `AB_POW_KID` / `AB_POW_KID_PREV` | `A` / `B` | key ids carried in tokens |
| `AB_GATE_MODE` | `enforce` | `off` / `monitor` / `enforce` for the whole gate |
| `AB_GATE_METHODS` | `*` | comma list (`GET,HEAD`) to gate only some methods.  Default gates all, which stops POST-only scanners |
| `AB_EXCLUDE_PATHS` | *(none)* | comma list of path prefixes that bypass the gate (canonical path, segment match, **query string never inspected**). `/` is refused |
| `AB_BASE_PATH` | `/__ab` | URL path where the endpoint directory is served |
| `AB_FAIL_OPEN` | `0` | `1` = on gate exceptions / bad secret, serve the site instead of 503. Explicit opt-in only |
| `AB_COOKIE_NAME` | `abp` | change the web-server pre-filter regex too |
| `AB_COOKIE_TTL` | `21600` | pass lifetime in seconds (keep <= secret rotation interval) |
| `AB_COOKIE_SECURE` | `1` | `0` only for plain-HTTP development |
| `AB_BIND_IP` | `enforce` | bind the PASS COOKIE to the client network prefix (`off|monitor|enforce`); mismatch re-challenges one tier higher.  The single-use challenge TOKEN is always bound to the network it was issued to (a verification from another prefix is refused: `ip-bind`); behind a CDN make sure the real visitor address is restored (see `AB_TRUSTED_PROXIES`, docs/nginx.md) |
| `AB_BIND_V4_BITS` / `AB_BIND_V6_BITS` | `24` / `56` | prefix lengths |
| `AB_CID_RATE` / `AB_CID_RATE_MODE` | `240` / `enforce` | requests per minute per pass cookie |
| `AB_VERIFY_RATE` | `20` | `/__ab/pow-verify.php` attempts per minute per IP |
| `AB_REVOKE_ACTION` | `tier3` | revoked cookie => `tier3` (forced hardest challenge) or `block` (403) |
| `AB_REVOKE_TTL` | `21600` | how long a revocation lasts |
| `AB_PENALTY_TTL` | `3600` | risk penalty on the offender's network prefix after a revocation |
| `AB_TRUST_TTL` | `3600` | credit keyed by cookie id after a solve (never by IP) |

## Embedding (used by the WordPress plugin, available to any application)

| Variable | Default | Meaning |
|----------|---------|---------|
| `AB_VERIFY_URL` / `AB_SOLVER_URL` | `<base>/pow-verify.php` / `<base>/solver.js` | where the challenge page posts its solution / loads the worker from (same-site path or http(s) URL; anything else is ignored) |
| `AB_CSP_ORIGINS` | none | extra `scheme://host[:port]` origins added to `img-src` and `connect-src` of the challenge page (e.g. assets on another host name) |
| `AB_COOKIE_DOMAIN` | host-only | `Domain` of the pass cookie (`.example.com` = valid for www and non-www) |
| `AB_BEACON_URL` | `<base>/beacon.php?t={token}` | beacon URL template with a `{token}` placeholder |

PHP embedders can also call `PowConfig::resolver(fn(string $name): ?string => ...)` (last-resort config source), `PowVersion::setProduct($name, $version)` (the version shown on the challenge
page) and `PowVerify::handle($request, $post)` (the transport-independent verification core behind `pow-verify.php`).

## Difficulty

| Variable | Default | Meaning |
|----------|---------|---------|
| `AB_BITS_T0..T3` | `18 20 22 24` | leading zero bits per tier, **hard cap 24** |
| `AB_BITS_MIN` | `14` | floor (tests lower it) |
| `AB_BITS_MOBILE` / `AB_BITS_PRIVACY` | `18` / `16` | cap for mobile / LibreWolf UAs, **applied at tier 0-1 only** |
| `AB_TIER_T1/T2/T3` | `20 50 80` | score thresholds |
| `AB_CHALLENGE_TTL` | `120` | seconds a challenge token is valid (mobile >= 180, privacy >= 300) |
| `AB_CHALLENGE_STATUS` | `200` | HTTP status of the interstitial page |
| `AB_MEME_SRC` | `https://raw.githubusercontent.com/AfterPacket/pow-shield-php/main/assets/img/clank.jpg` | picture above the status text.  A same-origin path (`/assets/img/clank.jpg`) or an `https://` URL; `none` hides it.  An https URL adds only its origin to the page's CSP `img-src`; anything else (`http://`, `//host`, junk) falls back to the default |
| `AB_FOOTER_GIF` | `https://your-domain.com/assets/img/5465.gif` | picture in the footer credit (shown at 20 px); same rules as `AB_MEME_SRC`.  **Privacy:** with the two hot-linked defaults the visitor's browser requests a picture from GitHub and one from the author's server (IP and User-Agent are visible to them, no Referer is sent).  For a fully first-party page set `AB_MEME_SRC=/assets/img/clank.jpg` (the file ships in `assets/img/`) and `AB_FOOTER_GIF=none` or a path of your own |
| `AB_SHOW_VERSION` | `1` | print `PoW Shield v<version>` in the challenge page footer and `<meta name="generator">`; `0` hides it |
| `AB_BOT_PATHS` | `/.env,/wp-login.php,/xmlrpc.php,/admin,/phpmyadmin,/.git,/server-status` | whole-segment matches that add risk |

## Identity binding (Item 2)

A pass cookie is bound to the visitor's **network prefix** (always) and, optionally, to the **TLS fingerprint** of the client.  A mismatch
never bans: the visitor is re-challenged one tier higher, and the new pass **inherits the cookie id**, so a cookie jar shared between
workers shows up as repeated *rebinds* (`AB_MAX_REBINDS`) and gets revoked.  Intent: a cookie solved in a headless browser must not work
when replayed from curl, sqlmap or nuclei.

| Variable | Default | Meaning |
|----------|---------|---------|
| `AB_TLS_BIND` | `monitor` | `off` / `monitor` / `enforce` |
| `AB_TLS_FP_HEADER_JA4` | `CF-JA4` | header carrying the JA4 fingerprint (Cloudflare managed transform "Add bot protection headers": `cf-ja4`) |
| `AB_TLS_FP_HEADER_JA3` | `CF-JA3-Hash` | JA3 fallback header (`cf-ja3-hash`) |
| `AB_TLS_FP_ENV_JA4` / `AB_TLS_FP_ENV_JA3` | `AB_TLS_JA4` / `AB_TLS_JA3` | names of **server-set variables** (nginx `fastcgi_param`, Apache `SetEnv`/module) - the direct-TLS path, always trusted |
| `AB_FP_TRUST` | `proxy-list` | when a fingerprint *header* is believed: `proxy-list` (TCP peer in `AB_TRUSTED_PROXIES`), `always` (the web server strips inbound copies and the origin is only reachable via the proxy), `never` |
| `AB_TLS_JA3_ENFORCE` | `0` | JA3 is unstable (Chrome randomises the extension order): a JA3 mismatch is "soft" (logged + stricter limits) unless this is `1` |
| `AB_STRICT_RATE_PCT` | `50` | per-cookie limit (percentage of `AB_CID_RATE`) when no fingerprint is available in `enforce` mode |
| `AB_MAX_REBINDS` | `4` | rebinds of one cookie id (per cookie lifetime) before it is revoked (`rebind-flood`) |

How it is compared (JA4 = `<a>_<b>_<c>`): the **stable segments** `b` (cipher-suite hash) and `c` (extension hash) are compared, never the
`a` prefix (transport/version/SNI/ALPN/counts), so an h2 -> h3 switch or extension-count churn does not break users.  Over QUIC the extension
hash changes, so `c` is only compared when the transport letter (`t` vs `q`) is the same.  Raw fingerprints are never stored: the cookie holds
keyed HMAC tags (HKDF sub-key `tlsb`).

If no fingerprint is available (not configured, header absent, or the request did not come through the fingerprinting proxy): the IP-prefix
binding stays, and in `enforce` mode the per-cookie rate limit is tightened (`AB_STRICT_RATE_PCT`).  It is **never** a hard failure.

Trust and stripping:
* Headers are accepted only from trusted proxies.  Untrusted copies are ignored **and removed from `$_SERVER`**.
* nginx: `nginx/conf.d/ab_pow.conf.example` forwards `cf-ja4`/`cf-ja3-hash` as `AB_TLS_JA4`/`AB_TLS_JA3` only when `$realip_remote_addr` is a Cloudflare
  address and blanks the raw headers (`fastcgi_param HTTP_CF_JA4 "";`).
* Apache: `scripts/update-cloudflare-ips.sh.example` writes `ab-fp-strip.conf` (`RequestHeader unset CF-JA4 "expr=!(%{CONN_REMOTE_ADDR} -ipmatch ...)"`;
  `CONN_REMOTE_ADDR` is the real peer even with mod_remoteip); then `SetEnv AB_FP_TRUST always`.
* Without a proxy (direct TLS) use a JA3/JA4 module and pass its value through `AB_TLS_JA4`/`AB_TLS_JA3`.
* Lock the origin to Cloudflare's ranges; a request that bypasses the proxy carries no trusted fingerprint (it is treated as "none", see above).

## Per-request PoW on sensitive actions (Item 3)

Full description in `docs/ACTIONS.md`.  Summary: `AB_ACTIONS` (`login,register,reset,search,comment`), `AB_ACTION_MODE[_<ACTION>]` (`monitor` default),
`AB_ACTION_BITS_BASE` (18), `AB_ACTION_BITS_MAX` (24, hard cap), `AB_ACTION_TTL` (<= 120), `AB_ACTION_FAIL_WINDOW` (900), `AB_ACTION_LOCKOUT` (off),
`AB_LOCKOUT_FAILS`, `AB_LOCKOUT_SECONDS`, `AB_ACTION_CHALLENGE_RATE` (60/min per IP).

## Behavioural detection and revocation (Item 4)

Full description in `docs/DETECTION.md`.  Each signal has its own mode (`off|monitor|enforce`, default **monitor**).

| Variable | Default | Meaning |
|----------|---------|---------|
| `AB_REVOKE_SCORE` | `80` | enforced points at which a pass cookie is revoked (10-100) |
| `AB_REVOKE_ACTION` / `AB_REVOKE_TTL` | `tier3` / `21600` | forced tier 3 (24 bits) or `block` (403); how long the revocation lasts |
| `AB_DETECT_WINDOW` | `1800` | seconds the load / beacon / 404 counters run |
| `AB_HONEYPOT_MODE` | `monitor` | decoy paths: `AB_HONEYPOT_PATHS` (comma list, must not exist on the site), `AB_HONEYPOT_BLOCK_IP` (1), `AB_HONEYPOT_BLOCK_TTL` (3600), `AB_HONEYPOT_STATUS` (404), `AB_HONEYPOT_LINK` (`/internal-backup/`), `AB_HONEYPOT_INJECT` (0: insert the hidden link before `</body>`) |
| `AB_BEACON_MODE` | `monitor` | asset-ratio beacon: `AB_BEACON_MIN_LOADS` (8), `AB_BEACON_POINTS` (30), `AB_BEACON_LOW_POINTS` (15), `AB_BEACON_RATE` (600/min per IP) |
| `AB_VELOCITY_MODE` | `monitor` | `AB_VELOCITY_MAX` (30), `AB_VELOCITY_WINDOW` (10 s), `AB_VELOCITY_POINTS` (25) |
| `AB_RATIO404_MODE` | `monitor` | `AB_RATIO404_MIN` (15), `AB_RATIO404_PCT` (50), `AB_RATIO404_POINTS` (35) |
| `AB_UA_MODE` | `monitor` | `AB_UA_TOOLS`, `AB_UA_HEADLESS` (lists), `AB_UA_TOOL_POINTS` (30), `AB_UA_HEADLESS_POINTS` (20); **empty UA = 403 in enforce** |

## Algorithms

| Variable | Default | Meaning |
|----------|---------|---------|
| `AB_ALLOWED_ALGS` | `HS256` | signature allowlist (`none` can never be allowed) |
| `AB_SIGN_ALG` | `HS256` | algorithm for new tokens |
| `AB_ALLOWED_POW_HASHES` | `sha256` | PoW hash allowlist |

## State, client address, logging

| Variable | Default | Meaning |
|----------|---------|---------|
| `AB_STORE` | `auto` | `auto` (APCu if available) / `apcu` / `file`.  APCu is per process: the CLI cannot see it |
| `AB_STATE_DIR` | `<tmp>/ab_pow_state_v3` | file store + default log dir; owned by the PHP user, not group/world writable |
| `AB_STORE_SHARDS` / `AB_STORE_MAX_PER_SHARD` | `64` / `1024` | hard bound = shards x entries |
| `AB_TRUSTED_PROXIES` | - | comma list of CIDRs allowed to set the forwarded client address |
| `AB_TRUSTED_PROXIES_FILE` | - | file with one CIDR per line (written by `scripts/update-cloudflare-ips.sh.example`) |
| `AB_REALIP_HEADER` | - | e.g. `CF-Connecting-IP` or `X-Forwarded-For`; honoured **only** when the TCP peer is trusted.  Not needed with Apache `mod_remoteip` / nginx `realip` (REMOTE_ADDR is already restored) |
| `AB_LOG_LEVEL` | `decisions` | `off` / `decisions` (everything except plain allow) / `all` |
| `AB_LOG_DIR` | `<AB_STATE_DIR>/log` | JSON Lines, one file per UTC day |
| `AB_LOG_RETENTION_DAYS` | `7` | older files are deleted |

Decision log fields: `ts`, `ev` (`gate`, `challenge`, `verify`, `revoke`, `monitor`, ...), `why` (reason code), `ipp` and `cidh`
(HMAC with a **daily-rotating** key: not reversible, not linkable across days), `path` (canonical, no query).  Raw IPs, raw
User-Agents, cookies, usernames and query strings are never written.

Reason codes (Item 4 additions: `honeypot`, `ip-blocked`, `empty-ua`, `rebind-flood`, `score:<signals>`, `would-revoke`, `beacon-missing`, `beacon-low`, `velocity`, `ratio404`, `ua-tool`, `ua-headless`):
`no-cookie`, `cookie-sig|typ|alg|format|expired|legacy|future`, `ua-mismatch`, `revoked`, `ipb-mismatch`,
`cid-rate`, `bad-secret`; verify: `ok`, `pow`, `replay`, `sig`, `typ`, `alg`, `ip-bind`, `ua-mismatch`, `bits-range`, `ph`, `rate`, `store`.
