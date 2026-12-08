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
| `AB_BIND_IP` | `enforce` | bind pass to the client network prefix; mismatch re-challenges one tier higher |
| `AB_BIND_V4_BITS` / `AB_BIND_V6_BITS` | `24` / `56` | prefix lengths |
| `AB_CID_RATE` / `AB_CID_RATE_MODE` | `240` / `enforce` | requests per minute per pass cookie |
| `AB_VERIFY_RATE` | `20` | `/__ab/pow-verify.php` attempts per minute per IP |
| `AB_REVOKE_ACTION` | `tier3` | revoked cookie => `tier3` (forced hardest challenge) or `block` (403) |
| `AB_REVOKE_TTL` | `21600` | how long a revocation lasts |
| `AB_PENALTY_TTL` | `3600` | risk penalty on the offender's network prefix after a revocation |
| `AB_TRUST_TTL` | `3600` | credit keyed by cookie id after a solve (never by IP) |

## Difficulty

| Variable | Default | Meaning |
|----------|---------|---------|
| `AB_BITS_T0..T3` | `18 20 22 24` | leading zero bits per tier, **hard cap 24** |
| `AB_BITS_MIN` | `14` | floor (tests lower it) |
| `AB_BITS_MOBILE` / `AB_BITS_PRIVACY` | `18` / `16` | cap for mobile / LibreWolf UAs, **applied at tier 0-1 only** |
| `AB_TIER_T1/T2/T3` | `20 50 80` | score thresholds |
| `AB_CHALLENGE_TTL` | `120` | seconds a challenge token is valid (mobile >= 180, privacy >= 300) |
| `AB_CHALLENGE_STATUS` | `200` | HTTP status of the interstitial page |
| `AB_BOT_PATHS` | `/.env,/wp-login.php,/xmlrpc.php,/admin,/phpmyadmin,/.git,/server-status` | whole-segment matches that add risk |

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

Reason codes: `no-cookie`, `cookie-sig|typ|alg|format|expired|legacy|future`, `ua-mismatch`, `revoked`, `ipb-mismatch`,
`cid-rate`, `bad-secret`; verify: `ok`, `pow`, `replay`, `sig`, `typ`, `alg`, `ip-bind`, `ua-mismatch`, `bits-range`, `ph`, `rate`, `store`.
