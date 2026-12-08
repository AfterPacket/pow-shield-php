# pow-shield-php architecture (v3)

pow-shield is a proof-of-work gate: a visitor without a valid pass has to burn a little CPU (SHA-256 leading-zero
bits) before the site answers.  No CAPTCHA, no third-party service, no tracking.  It runs under **Apache or nginx**
(any web server that can run PHP and load `auto_prepend_file`): the security logic lives in PHP, the web server
configs only contain a cheap pre-filter and rate limits.

```
                 Apache  /  nginx            PHP (php-fpm / mod_php)
visitor ──────►  pre-filter (cookie SHAPE) ─► __ab/gate.php  (auto_prepend_file)   ◄── AUTHORITATIVE
                 edge rate limits             │  verify HMAC cookie (typ=pass), revocation, IP-prefix bind,
                 (ModSecurity / limit_req)    │  per-cookie rate limit, path exclusions
                                              ├─ ok  ──► your application
                                              └─ no  ──► challenge page (navigation) / 403 JSON (curl, XHR, POST)
```

## Why the gate is in PHP

The old design checked only the *shape* of the cookie with a web-server regex.  A forged `abp=1.2.a.b` was
enough.  Now `__ab/gate.php` is loaded before every PHP script and fully verifies the cookie on **every method**
(GET, POST, PUT, ...).  The Apache `RewriteCond` / nginx `map` remain as a documented *pre-filter*: they let static
files and PHP be skipped when there is obviously no cookie, nothing more.

Static files served by the web server never reach PHP.  If a file must be protected (private downloads), serve it
through PHP (`readfile()` after the gate) or rely on the pre-filter's shape check plus short-lived URLs.

Loading the gate (pick one):

| Server                | How |
|-----------------------|-----|
| nginx + php-fpm       | `fastcgi_param PHP_VALUE "auto_prepend_file=/path/__ab/gate.php";` (`nginx/snippets/ab_pow_php.conf.example`) |
| Apache + php-fpm      | pool: `php_admin_value[auto_prepend_file] = /path/__ab/gate.php`, or `.user.ini` (installer writes it) |
| Apache + mod_php      | `php_value auto_prepend_file /path/__ab/gate.php` |

The gate is a no-op on the CLI (cron jobs, artisan, wp-cli).

## Request flow

1. **Exclusions** – the exact endpoint files (`/__ab/pow.php`, `pow-verify.php`, `beacon.php`, `action.php`,
   `honeypot.php`, `solver.js`, `action.js`) and operator prefixes (`AB_EXCLUDE_PATHS`) are allowed.  Matching is done on
   the canonical *path only* (see below).
2. **Secret check** – a missing/weak `AB_POW_SECRET` fails closed (503), in the gate, in `pow.php` and in
   `pow-verify.php`.
3. **Cookie** – `abp = v3.<payload>.<mac>`; verified with HMAC-SHA-256 (HKDF sub-key `pass`), `typ=pass`, expiry,
   UA hash.
4. **Revocation** – the cookie id (`cid`) is looked up in the server-side denylist.
5. **Binding** – the network prefix (/24 IPv4, /56 IPv6) must match the one in the cookie (`ipb`), and when a trusted TLS fingerprint
   (JA4, JA3 fallback) is available the stable segments must match (`fk/fb/fc/ft`).  Mismatch => re-challenge one tier higher,
   the new pass inherits the cookie id; repeated rebinds revoke it (never a ban on first mismatch).  No fingerprint => IP-prefix
   binding plus a stricter per-cookie limit, never a hard failure.
6. **Per-cookie rate limit** (`AB_CID_RATE`, default 240/min) => 429.
7. **Behavioural signals** (docs/DETECTION.md): velocity, asset-ratio beacon, 404 ratio, default-tool User-Agents; honeypot decoys and the address block are checked
   *before* the cookie.  Enforced points >= `AB_REVOKE_SCORE` revoke the cookie id and force tier 3 (or 403) for a TTL.  Everything ships in `monitor`.
8. **Challenge** – navigations get the interstitial page (HTTP 200, URL unchanged); everything else gets
   `403 {"ok":false,"error":"pow-required"}`.

## Tokens and cookies (format v3)

```
token = "v3." b64url(payload_json) "." b64url(signature)
signature = Signer(alg).sign(typ, kid, "v3." || b64url(payload_json))
payload  = { v:3, alg:"HS256", typ:"chal|pass|act|bcn", kid, iat, exp, ...claims }
```

| typ  | where | claims |
|------|-------|--------|
| chal | challenge sent to the browser | `jti` (128-bit, **single use**), `bits`, `ph` (PoW hash name), `uah`, `ipb`, `tier` |
| pass | the `abp` cookie | `cid` (128-bit), `uah`, `ipb`, `tr` (tier solved) |
| act  | per-action challenge (login, ...) | see docs/CONFIG.md (Item 3) |
| bcn  | beacon token | see docs/CONFIG.md (Item 4) |

* **Symmetric only.**  HMAC-SHA-256 with HKDF-SHA-256 sub-keys: `HKDF(secret, info="pow-shield/v3/"+purpose)` for
  `chal`, `pass`, `act`, `bcn`, `nonce` (store keys), `ipb`, `tlsb`, `acct`, `logsalt|<date>`.  Different purposes never share a
  key, and `typ` is also inside the payload, so a challenge token can never be replayed as a cookie (tests: *typ confusion*).
* **No custom crypto**: `hash_hmac`, `hash_hkdf`, `hash_equals`, `random_bytes` only.
* **Algorithm agility**: `alg` allowlist (`AB_ALLOWED_ALGS`, default `HS256`), unknown/empty/`none` rejected.  The
  `PowSigner` interface lets an ML-DSA-65 signer be added via `__ab/ext/` later (not implemented, no dependency;
  see `__ab/ext/README.md`).  The PoW hash is behind the `PowHash` interface (`sha256` today; token field `ph`).
* **Quantum note**: quantum computers cannot detect bots.  "Quantum-safe" here means the token scheme does not rely on
  RSA/ECC/DH: Grover reduces HMAC-SHA-256 with a 256-bit key to ~128-bit security, which is acceptable.  Transport
  security (TLS key exchange) is separate: see `docs/post-quantum-tls.md`.
* **Secret**: >= 256 bits (`openssl rand -base64 48`), enforced everywhere; rotation keeps the previous secret
  (`AB_POW_SECRET_PREV`) for overlap.

## Path canonicalisation (`PowPath`)

Only the path is inspected (`?query`/`#fragment` are cut first), percent-decoded exactly once, backslashes become
`/`, slashes are collapsed, `.`/`..` resolved, ASCII lower-cased; matching is by whole segments.  NUL/control bytes =>
hostile => never excluded.  So `/?x=/status/`, `/x/status`, `/statusx`, `/status.php`, `/x/../status/..%2fadmin` are
all gated, while `/status`, `//status`, `/STATUS/` (all the same route to the application) are the excluded route.

## State (`PowStore`)

Atomic primitives: `add()` (set-if-absent, used for single-use `jti`) and `incr()`.

| Store | Atomicity | Bound |
|-------|-----------|-------|
| `PowApcuStore` (recommended) | `apcu_add`, `apcu_inc` | `apc.shm_size` + TTL |
| `PowFileStore` (fallback) | `flock` read-modify-write on N shard files | N shards x M entries, expired entries purged on touch and by `gc()`; keys hashed on disk; directory must be owned by the PHP user and not group/world writable |
| `PowMemoryStore` | tests | - |
| WordPress (pow-shield-wp `Pow_Shield_Store`) | persistent object cache (`wp_cache_add` / `wp_cache_incr`), APCu, or the `{prefix}pow_shield_state` table (`INSERT IGNORE`, `LAST_INSERT_ID` counters) | TTL + GC (daily cron) + hard row cap |

All keys are `ns:HMAC(sub-key "nonce", ns|id)`: raw IPs/ids never reach the store.  Revocations and consumed ids are
read under the current *and* previous secret so a rotation does not resurrect them.

## Difficulty tiers

`score` (0..100) from burst, recent PoW failures per IP, bot paths, a penalty on the offender's network prefix, minus
a short-lived credit keyed by `cid` -> tier 0..3 -> 18 / 20 / 22 / 24 leading zero bits (hard cap 24).  A UA that says
"mobile" or "LibreWolf" gets an easier challenge **only at tier 0-1**: the UA is attacker-controlled, so tier 2/3 are
never discounted.

## Limits (be honest)

A PoW gate raises the *cost* of automation, it cannot prove humanity.  A determined agent with a real browser (or
anything that can run SHA-256) can still pass, one solve per identity.  What this design does is break the cheap
paths: solve once and reuse everywhere (binding, single-use tokens, per-cookie limits), forged/shared cookies
(authoritative verification, revocation), POST-only tooling (all methods gated), and it makes machine behaviour
visible (logs, scoring).  See `docs/SECURITY-FINDINGS.md` for the residual-risk list.
