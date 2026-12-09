# Tests

Plain PHP CLI, no Composer, no PHPUnit.  Everything talks to **127.0.0.1 only**: `tests/lib/Loopback.php` refuses any other host
(`Loopback :: test harness hard-refuses every non-loopback target` proves it), and the HTTP client never follows redirects.

```bash
php tests/run.php                          # unit + integration (about 1 minute)
php tests/run.php --suite=unit             # unit tests only (seconds)
php tests/run.php --suite=integration      # localhost integration tests only
php tests/run.php --filter=replay          # tests whose name contains "replay"
php tests/run.php --full-tiers             # additionally solve a REAL tier-3 (24-bit) challenge
```

Requirements: PHP 8.0+ (tested on 8.0.30 and 8.2.36).  Optional: `nginx` + `php-cgi` (set `AB_TEST_NGINX=/path/to/nginx`; runs the shipped nginx examples for real), `node` (runs the real browser solver `__ab/solver.js` for the
cross-check and the per-tier timing table), APCu with `apc.enable_cli=1` (enables the APCu store test).  Missing optional pieces are *skipped*, never faked.

How the integration suite works: for every scenario it copies `__ab/` into a temp document root, starts
`php -S 127.0.0.1:<free port> -d auto_prepend_file=<docroot>/__ab/gate.php` (exactly how the gate is deployed), and drives it with a raw-socket
client (raw so hostile request targets such as `//wp-json` or `/%2e%2e/x` are sent verbatim).  The "client IP" and TLS fingerprint
of a simulated visitor are sent in `CF-Connecting-IP` / `CF-JA4` headers, which the test server trusts because the peer is `127.0.0.1`
(`AB_TRUSTED_PROXIES=127.0.0.1`).  A fresh random 256-bit secret is generated for every run; nothing secret is committed.

| Requirement | Where |
|-------------|-------|
| (a) forged cookie rejected | `GateTest :: (a) forged cookies are rejected` |
| nginx `auth_request` mode (static files, original method / URI / address, fail closed, monitor / off) | `NginxAuthTest` (8) |
| (b) token replay rejected | `GateTest :: (b) token replay is rejected`, `StoreTest :: atomicity across processes` |
| (c) other IP prefix re-challenged | `GateTest :: (c) cookie replayed from a different IP prefix…` |
| (d) other TLS fingerprint re-challenged | `TlsBindTest`, `TlsTest`, `NginxTest :: nginx forwards TLS fingerprints…` |
| (e) exclusion bypass attempts stay gated | `PathTest`, `GateTest :: (e) exclusion-bypass attempts stay gated` |
| (f) login needs fresh PoW, difficulty rises with failures | `ActionTest` (unit + integration), `JsActionTest` |
| (g) honeypot hit revokes the cookie | `DetectTest (integration)`, `DetectTest (unit)`, `NginxTest :: nginx: honeypot decoys…` |
| (h) zero-beacon client flagged | `DetectTest :: (h) a ZERO-BEACON client…`, `beacon endpoint…` |
| (i) human flow within target time | `GateTest :: (i) normal human flow…` |
| (j) solve time per tier | `TierTimingTest` (table printed at the end of the run) |
| nginx glue (pre-filter, hidden lib, limit_req) | `NginxTest` (needs nginx + php-cgi) |

Installer: `InstallerTest` sources `install.sh` and renders the nginx and Apache configuration into a scratch directory (no root, no package manager).

Unit tests: exclusion parser (`PathTest`), `PowStore` atomicity incl. 8 parallel processes (`StoreTest`), tokens/crypto (`CryptoTest`),
network binding (`NetTest`), risk/tiers/XSS (`RiskTest`), log privacy and the loopback guard (`LogAndGuardTest`), JS solver vs reference SHA-256 (`JsSolverTest`).
