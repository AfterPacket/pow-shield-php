# pow-shield-php

[![Version](https://img.shields.io/badge/version-3.0.0--main-orange.svg)](CHANGELOG.md)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPLv3-green.svg)](https://opensource.org/licenses/GPL-3.0)
[![PHP 8+](https://img.shields.io/badge/php-8+-blue.svg)](https://www.php.net/)
[![Apache 2.4+](https://img.shields.io/badge/apache-2.4+-red.svg)](https://httpd.apache.org/)
[![nginx](https://img.shields.io/badge/nginx-1.18+-009639.svg)](https://nginx.org/)

A lightweight **Proof-of-Work (PoW)** gateway for PHP sites that reduces abusive traffic **without CAPTCHAs, third-party services or tracking** (the one exception is opt-out: the challenge page hot-links two pictures by default, see `AB_MEME_SRC` / `AB_FOOTER_GIF`).  
After a browser completes a **SHA-256** work check it receives a signed cookie (`abp`) and gets normal access; sensitive actions (login, registration, ...) can
additionally require fresh work per request.  Works with **Apache or nginx**: the security logic is PHP (`__ab/gate.php`, loaded with `auto_prepend_file`),
the web-server configuration is only a cheap pre-filter and edge rate limit.

**Version:** 3.0.0-main (see [`VERSION`](VERSION) and [`CHANGELOG.md`](CHANGELOG.md); the cookie/token wire format is `v3`).

> **Honest limits.** A PoW gate raises the *cost* of automation; it cannot prove that a visitor is human.  A determined agent that drives a real browser
> (or anything that can compute SHA-256) can still pass - once per identity, at a price that grows with suspicion.  What v3 does is break the *cheap* paths
> (solve once and reuse everywhere, forged or shared cookies, POST-only scanners), make machine behaviour visible and revoke it fast.  Details and the full
> residual-risk list: [`docs/SECURITY-FINDINGS.md`](docs/SECURITY-FINDINGS.md).

---

## Contents

[What's included](#-whats-included) · [How it works](#-how-it-works-request-flow) · [Requirements](#-requirements) · [Layout](#-repository-layout) ·
[Quick installation](#-quick-installation-apache-or-nginx) · [Manual installation](#%EF%B8%8F-manual-installation-apache-or-nginx) · [Secret management & rotation](#-secret-management-and-rotation) ·
[Rate limits](#%EF%B8%8F-rate-limits-modsecurity-or-limit_req) · [Cloudflare](#%EF%B8%8F-cloudflare) · [Rollout](#-staged-rollout-monitor-then-enforce) ·
[Sensitive actions](#-per-request-pow-for-sensitive-actions) · [Configuration](#%EF%B8%8F-configuration-at-a-glance) · [Troubleshooting](#-troubleshooting) · [Security notes](#-security-notes) · [Tests](#-tests)

---

## ✨ What's Included

- ✅ **Authoritative gate** `__ab/gate.php`: verifies the HMAC pass cookie on **every PHP request, every method**, plus the library `__ab/lib/`
- ✅ Challenge page `__ab/pow.php` (nonce-based CSP, Web Worker solver `__ab/solver.js`, version shown in the footer) and verifier `__ab/pow-verify.php` (single-use tokens, identity binding)
- ✅ **Identity binding**: network prefix (/24, /56) and optional TLS fingerprint (JA4, JA3 fallback); per-cookie rate limit; server-side revocation
- ✅ **Behavioural detection**: honeypots, asset-ratio beacon, velocity / 404 ratio, default-tool UAs -> one score -> revoke + tier 3 (all in `monitor` by default) - see [`docs/DETECTION.md`](docs/DETECTION.md)
- ✅ **Per-request PoW for sensitive actions** (`__ab/action.php`, `action.js`, `pow_action_*` helpers, `examples/login.php`) - see [`docs/ACTIONS.md`](docs/ACTIONS.md)
- ✅ **Apache** examples (`apache/`) **and nginx** examples (`nginx/`): vhost/server block, cookie-shape pre-filter, clean URLs, real-IP restoration
- ✅ Edge rate limits: ModSecurity rules (Apache) / `limit_req` zones (nginx)
- ✅ Cloudflare notes (cache bypass, real client IP from trusted ranges only, TLS-fingerprint headers)
- ✅ Installer and uninstaller for **both servers** (`install.sh --server apache|nginx`), secret rotation script + systemd timer, operator CLI `scripts/ab-cli.php`
- ✅ HMAC-SHA-256 only (HKDF sub-keys, `typ`/`alg` tags, algorithm agility via `PowSigner`/`PowHash`) - no RSA/ECDSA/DH anywhere; docs-only note on hybrid post-quantum TLS
- ✅ Privacy-preserving decision log (JSON Lines, hashed IPs with a daily-rotating key, 7-day retention)
- ✅ Localhost-only test harness `tests/` (`php tests/run.php`) and an audit write-up `docs/SECURITY-FINDINGS.md`

This repository intentionally excludes:

- ❌ TLS certificates / private keys
- ❌ secrets (your `AB_POW_SECRET`)
- ❌ server logs / user data

---

## 🔄 How it works (request flow)

```
visitor ──► web server ──────────────────────────► PHP (php-fpm / mod_php)
            Apache RewriteCond / nginx map          __ab/gate.php  (auto_prepend_file)   <- AUTHORITATIVE
            = cheap cookie-SHAPE pre-filter          verify HMAC cookie, revocation, network/TLS binding, rate limit
            + edge rate limits                       ├─ ok  ─► your application
                                                     └─ no  ─► challenge page (browser) / 403 JSON (curl, XHR, POST)
```

1. A request arrives **without a valid pass cookie** `abp`
2. The pre-filter (shape check only) and, authoritatively, `gate.php` answer with the challenge page; the URL stays the same.  Non-browser clients get `403 {"ok":false,"error":"pow-required"}`
3. `pow.php` runs the work in a Web Worker (fallback: WebCrypto): find `counter` such that `sha256(TOKEN + "." + counter)` has enough leading zero bits
4. The browser submits the solution to `/__ab/pow-verify.php`
5. The server verifies the token HMAC, `typ=chal`, expiry, **single use** (the token id `jti` is consumed atomically), the **network prefix + User-Agent binding** and the difficulty
6. It sets cookie `abp=v3.<payload>.<mac>` (Secure, HttpOnly, SameSite=Lax) carrying a random cookie id, the IP-prefix tag, the tier solved and, when available, the TLS-fingerprint tags
7. On every later PHP request the **gate re-verifies the MAC**, the revocation list, the bindings and a per-cookie rate limit; a binding mismatch re-challenges one tier higher (never an instant ban)

**Goal:** make abusive traffic expensive while normal visitors pass quickly.  Pre-filter regexes are optimisations, never the security boundary.  Static files served by the
web server never reach PHP; protect downloads by serving them through PHP.  More: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## 🔴 Live Production Example

A live deployment of **pow-shield-php** is running in production here:

**https://lassiter.eu**

This site uses:
- Proof-of-Work (PoW) gateway for unauthenticated traffic
- ModSecurity rate limiting on PoW endpoints
- Apache connection-level protections (Slowloris / low-and-slow mitigation)
- Cloudflare as CDN + TLS terminator (no bot challenges, no CAPTCHA)

> ⚠️ **Note**: Configuration values, secrets, and thresholds used on the live site are intentionally not published in this repository.

---

## 📋 Requirements

| | Apache | nginx |
|-|--------|-------|
| Web server | Apache 2.4+ (`mod_rewrite`, `mod_headers`, `mod_ssl`; `mod_remoteip` behind a proxy) | nginx 1.18+ (`ngx_http_realip_module` behind a proxy) |
| PHP | 8.0+ via `mod_php` **or** php-fpm | 8.0+ via **php-fpm** |
| Load the gate | `php_value auto_prepend_file` (mod_php) / pool setting / `.user.ini` | `fastcgi_param PHP_VALUE "auto_prepend_file=…"` / pool setting / `.user.ini` |
| Pass the secret | `SetEnv AB_POW_SECRET` (`/etc/apache2/pow.env`) | `fastcgi_param AB_POW_SECRET` (`/etc/nginx/ab_pow_secret.conf`) |
| Rate limits | ModSecurity v2 (`modsecurity/ab_pow_ratelimit.conf`) | `limit_req_zone` (`nginx/conf.d/ab_pow.conf.example`) |
| Real client IP (Cloudflare) | `mod_remoteip` | `realip` module |

Also: HTTPS (the pass cookie is `Secure`), OpenSSL for generating the secret, optional **APCu** (shared atomic state; otherwise a bounded `flock` file store is used).

**Secret (required):** `AB_POW_SECRET` >= **256 bits** - `openssl rand -base64 48` or `openssl rand -hex 32`.  Short, repetitive or placeholder values are refused (fail closed) in the
gate, in `pow.php` and in `pow-verify.php`.

---

## 📂 Repository layout

```
pow-shield-php/
├─ VERSION                 # product version (3.0.0-main); scripts/set-version.php keeps every printed copy in sync
├─ __ab/
│  ├─ gate.php             # authoritative gate (auto_prepend_file)
│  ├─ pow.php              # challenge page
│  ├─ pow-verify.php       # verifies the PoW, issues the pass cookie
│  ├─ action.php, action.js# per-request PoW for sensitive actions
│  ├─ beacon.php           # asset-ratio beacon (1x1 GIF)
│  ├─ honeypot.php         # landing point for decoy paths
│  ├─ solver.js            # Web Worker PoW solver
│  ├─ pow_tier.php         # procedural wrappers (backwards compatible)
│  ├─ lib/                 # library: tokens, keys, store, path, net, tls, risk, action, ...
│  └─ ext/                 # optional extensions (e.g. an ML-DSA PowSigner)
├─ apache/                 # vhost, mod_remoteip, pow.env examples          (see apache/README.md)
├─ nginx/                  # vhost, http-context pre-filter + limits, realip, snippets, secret include   (see nginx/README.md)
├─ modsecurity/            # Apache rate-limit rules
├─ examples/login.php      # per-request PoW on a login form (plain PHP)
├─ scripts/                # rotate-pow-secret.sh.example, update-cloudflare-ips.sh.example, ab-cli.php, set-version.php
├─ systemd/                # rotation service + timer
├─ tests/                  # localhost-only test harness (php tests/run.php)
├─ assets/img/             # challenge page images
├─ docs/                   # ARCHITECTURE, CONFIG, ACTIONS, MIGRATION, SECURITY-FINDINGS, apache, nginx, checklist, cloudflare, post-quantum TLS
├─ CHANGELOG.md · INSTALL.md · install.sh · uninstall.sh · README.md
```

---

## 🚀 Quick Installation (Apache or nginx)

```bash
git clone https://github.com/AfterPacket/pow-shield-php.git
cd pow-shield-php
chmod +x install.sh uninstall.sh

sudo ./install.sh                  # interactive; asks which server when both are installed
sudo ./install.sh --server nginx   # nginx + php-fpm
sudo ./install.sh --server apache  # Apache (default when nothing else is detected)
```

> 📖 **Full guide:** [INSTALL.md](INSTALL.md) (SSL, ModSecurity, logs, troubleshooting, updating) · side-by-side server pages: [docs/apache.md](docs/apache.md), [docs/nginx.md](docs/nginx.md) ·
> checklist: [docs/checklist.md](docs/checklist.md)

The installer will:
- ✅ Install missing dependencies (Apache + PHP, **or** nginx + php-fpm; OpenSSL)
- ✅ Generate a 512-bit secret (`/etc/apache2/pow.env` **or** `/etc/nginx/ab_pow_secret.conf`, root 0600) and a persistent state directory (`/var/lib/ab_pow`, 0700)
- ✅ Deploy the whole `__ab/` tree + assets and load the gate (`.user.ini`, `php_value` / `fastcgi_param PHP_VALUE`)
- ✅ Configure the vhost **or** the nginx pre-filter map, `limit_req` zones, PHP snippet and server block (`nginx -t` before reload)
- ✅ Apache only: set up ModSecurity rate limiting (optional)
- ✅ Configure Let's Encrypt (optional; Apache plugin or nginx webroot)
- ✅ Set up daily secret rotation

### Installation options

```bash
sudo ./install.sh                                                            # interactive
sudo ./install.sh -d example.com -w /var/www/html -l admin@example.com -e    # Apache + Let's Encrypt
sudo ./install.sh --server nginx -d example.com -w /var/www/example.com/public -l admin@example.com -e -n
sudo ./install.sh -d example.com -w /var/www/html -c /etc/ssl/certs/cert.pem -k /etc/ssl/private/key.pem -e   # existing certificate
sudo ./install.sh -d example.com -w /var/www/html -s                         # skip ModSecurity (Apache)
```

| Flag | Description |
|------|-------------|
| `-d, --domain` | Domain name (e.g., example.com) |
| `-w, --webroot` | Web root directory path |
| `-c, --cert` / `-k, --key` | SSL certificate / key path (optional) |
| `-l, --letsencrypt` | Use Let's Encrypt with email |
| `-e, --enable` | Enable the site after install (`a2ensite` / `sites-enabled` symlink) |
| `--server apache\|nginx` | Web server to configure (auto-detected when omitted) |
| `-s, --skip-modsec` | Skip ModSecurity (Apache only; nginx uses `limit_req`) |
| `--default-vhost` | Install into the default vhost / default server (IP access, no domain) |
| `-n, --non-interactive` | Run without prompts |
| `-h, --help` | Show help message |

### Uninstallation

```bash
sudo ./uninstall.sh                                                  # Apache, interactive
sudo ./uninstall.sh -d example.com -w /var/www/html -f               # Apache, no prompts
sudo ./uninstall.sh --server nginx -d example.com -w /var/www/html   # nginx
sudo ./uninstall.sh -d example.com -w /var/www/html -k               # keep the secret file
sudo ./uninstall.sh -d example.com -w /var/www/html -m               # Apache: also remove the ModSecurity rules
```

Everything removed is backed up first (`*.removed.<timestamp>`, `/tmp/__ab.backup.*`); the web-server configuration is tested before it is reloaded.

---

## 🛠️ Manual installation (Apache or nginx)

### 1) Deploy `/__ab/` and the assets

Copy the **whole** `__ab/` directory into the site's document root (not just `pow.php`).  It must resolve at `https://example.com/__ab/pow.php` and `…/pow-verify.php`.
The challenge page's two pictures are hot-linked by default (the meme from this repository on GitHub, the footer GIF from lassiter.eu), so nothing has to be copied; for a fully first-party page copy `assets/img/clank.jpg` to `/assets/img/clank.jpg` and set `AB_MEME_SRC=/assets/img/clank.jpg` and `AB_FOOTER_GIF=none` (or a path of your own), see `assets/img/README.md`.  Keep `/__ab/` out of caches and out of WAF rules that block POST,
and make sure `/__ab/lib/` and `/__ab/ext/` are **never served** (both server examples deny them).

### 2) Load the gate for every PHP request

| Setup | Line |
|-------|------|
| nginx + php-fpm | `fastcgi_param PHP_VALUE "auto_prepend_file=/var/www/example.com/public/__ab/gate.php";`  (inside the PHP location - see `nginx/snippets/ab_pow_php.conf.example`) |
| Apache + php-fpm | pool file: `php_admin_value[auto_prepend_file] = /var/www/example.com/public/__ab/gate.php` - or - `.user.ini` next to the front controller: `auto_prepend_file = /var/www/example.com/public/__ab/gate.php` |
| Apache + mod_php | `php_value auto_prepend_file /var/www/example.com/public/__ab/gate.php` (vhost) |

The gate is a no-op on the CLI (cron, wp-cli, artisan).  Verify it is loaded: `curl -si -X POST https://example.com/anything -d x=1` must answer **403** `pow-required`.

### 3) Secret

**Apache** - `/etc/apache2/pow.env` (root, 0600), included from the HTTPS vhost with `IncludeOptional /etc/apache2/pow.env`:
```bash
sudo install -m 0755 scripts/rotate-pow-secret.sh.example /usr/local/sbin/rotate-pow-secret.sh
sudo POW_TARGET=apache /usr/local/sbin/rotate-pow-secret.sh     # writes `SetEnv AB_POW_SECRET "<512-bit>"` and reloads Apache
```
**nginx** - `/etc/nginx/ab_pow_secret.conf` (root, 0600), included by `snippets/ab_pow_php.conf` (`fastcgi_param AB_POW_SECRET "…";`):
```bash
sudo install -m 0600 nginx/ab_pow_secret.conf.example /etc/nginx/ab_pow_secret.conf
sudo install -m 0755 scripts/rotate-pow-secret.sh.example /usr/local/sbin/rotate-pow-secret.sh
sudo POW_TARGET=nginx /usr/local/sbin/rotate-pow-secret.sh      # fills the secret, runs `nginx -t`, reloads nginx
```
(or `env[AB_POW_SECRET] = …` in the php-fpm pool).  Check: `sudo -u www-data php scripts/ab-cli.php --env-file /etc/apache2/pow.env check` (nginx: `/etc/nginx/ab_pow_secret.conf`).
Also give PHP a persistent state directory (`SetEnv AB_STATE_DIR "/var/lib/ab_pow"` / `fastcgi_param AB_STATE_DIR "/var/lib/ab_pow";`, `install -d -m 0700 -o www-data /var/lib/ab_pow`).

> ⚠️ **Never commit secrets to git.**

### 4) Web-server configuration

**Apache** - start from `apache/sites-available/example.com.conf.example` (+ `example.com-redirect.conf.example`): cookie-shape pre-filter (`RewriteCond … abp=v[23]\.…`),
`/__ab/` and `/status/` skips, static-file skip only for files that exist, `Require all denied` for `/__ab/lib` and `/__ab/ext`, `php_value auto_prepend_file` for mod_php.
```bash
sudo a2enmod rewrite headers ssl
sudo cp apache/sites-available/example.com.conf.example /etc/apache2/sites-available/example.com.conf   # edit names/paths
sudo apachectl configtest && sudo a2ensite example.com && sudo systemctl reload apache2
```
**nginx** - three files (see `nginx/README.md`):
```bash
sudo cp nginx/conf.d/ab_pow.conf.example               /etc/nginx/conf.d/ab_pow.conf          # http{}: cookie map, limit_req zones, TLS-fingerprint geo/map
sudo cp nginx/snippets/ab_pow_php.conf.example         /etc/nginx/snippets/ab_pow_php.conf    # fastcgi_pass, gate, secret include
sudo cp nginx/sites-available/example.com.conf.example /etc/nginx/sites-available/example.com.conf   # edit names/paths
# TLS-fingerprint geo list (used by conf.d/ab_pow.conf): written by scripts/update-cloudflare-ips.sh.example, or start from the example:
sudo cp nginx/cloudflare-peers.conf.example /etc/nginx/cloudflare-peers.conf
sudo ln -s ../sites-available/example.com.conf /etc/nginx/sites-enabled/ && sudo nginx -t && sudo systemctl reload nginx
```
Two patterns for the pre-filter: **A)** redirect to `/__ab/pow.php?next=…` (visible URL) or **B)** internal rewrite (Apache `[PT]` / nginx `rewrite ^ /__ab/pow.php last;`) which keeps the URL; with the gate loaded
the original `REQUEST_URI` is preserved, so the visitor lands where they wanted.  In both the pre-filter skips `/__ab/*`, `/status/*` and static files that really exist, and only looks at the cookie
**shape** (`abp=v3.<payload>.<mac>`); the PHP gate verifies the MAC and also covers POST/PUT/DELETE (`AB_GATE_METHODS`), which the pre-filter alone never did.

**nginx `auth_request` instead?**  If you already gate with `auth_request /__ab/pow-check.php` (CloudPanel / Varnish-style proxy setups, or you want the signature verified for static files and downloads too), use the
shipped `__ab/pow-check.php` and `nginx/sites-available/example.com-auth-request.conf.example`; an old per-site `pow-check.php` cannot read v3 cookies and must be replaced together with `pow.php` / `pow-verify.php`.
See [`docs/nginx.md`](docs/nginx.md#auth_request-mode-static-files-too-cloudpanel--varnish-style-two-tier-setups) for the mode, its limits and the upgrade steps.

> Apache note: in `<VirtualHost>` context `RewriteRule` patterns start with `/` (`^/status/`, `^/__ab/`); the old examples used `^status/`, which never matched.  nginx note: `location` blocks are matched against the decoded,
> slash-merged, dot-segment-resolved `$uri`, the same canonical form the gate computes.

### 5) Verify (same commands on both servers)

```bash
curl -si https://example.com/ -H 'Accept: text/html' | head -5       # 200 + challenge page, URL unchanged
curl -si https://example.com/ | head -5                                # 403 {"ok":false,"error":"pow-required"}
curl -si -X POST https://example.com/anything -d x=1 | head -5        # 403 - the gate covers POST
```

---

## 🔐 Secret management and rotation

`scripts/rotate-pow-secret.sh.example` handles **Apache and nginx** (`POW_TARGET=auto|apache|nginx|both`): it generates a 512-bit secret, moves the current one to `AB_POW_SECRET_PREV`,
keeps your other lines, runs `apachectl -t` / `nginx -t` and reloads.  The previous secret stays valid for **exactly one rotation**, so keep the interval **>= the cookie lifetime**
(`AB_COOKIE_TTL`, default 6 h): rotate **daily**, not hourly.

```bash
sudo install -m 0755 scripts/rotate-pow-secret.sh.example /usr/local/sbin/rotate-pow-secret.sh
sudo cp systemd/rotate-pow-secret.service.example /etc/systemd/system/rotate-pow-secret.service     # Wants/After apache2 + nginx, ReadWritePaths for both
sudo cp systemd/rotate-pow-secret.timer.example   /etc/systemd/system/rotate-pow-secret.timer       # OnCalendar=daily
sudo systemctl daemon-reload && sudo systemctl enable --now rotate-pow-secret.timer
sudo systemctl start rotate-pow-secret.service && sudo systemctl status rotate-pow-secret.service --no-pager   # manual trigger
```

---

## 🛡️ Rate limits: ModSecurity or limit_req

Same policy on both servers (per real client address): `pow.php` 60/min, `pow-verify.php` 15/min, `action.php`/`beacon.php` 60-120/min.  The PHP side adds `AB_VERIFY_RATE` (per IP) and `AB_CID_RATE` (per pass cookie).

**nginx** - nothing to install: the three `limit_req_zone`s are in `nginx/conf.d/ab_pow.conf.example`, the server block applies them (HTTP 429).  Tune `rate=` / `burst=`.
```bash
for i in $(seq 1 80); do curl -sk https://example.com/__ab/pow.php -o /dev/null -w "%{http_code}\n"; done | sort | uniq -c    # 200s then 429s
```
**Apache - ModSecurity v2** (rules in `modsecurity/ab_pow_ratelimit.conf`; the client address is `REMOTE_ADDR` as restored by `mod_remoteip`, never a raw `CF-Connecting-IP`):
```bash
sudo apt update && sudo apt install -y libapache2-mod-security2 && sudo a2enmod security2
sudo sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/modsecurity/modsecurity.conf
sudo mkdir -p /etc/modsecurity && sudo cp modsecurity/ab_pow_ratelimit.conf /etc/modsecurity/ab_pow_ratelimit.conf
#   in the vhost or security2.conf:   IncludeOptional /etc/modsecurity/ab_pow_ratelimit.conf
sudo apachectl configtest && sudo systemctl reload apache2
for i in $(seq 1 80); do curl -sk "https://example.com/__ab/pow.php?next=/" -o /dev/null -w "%{http_code}\n"; done | sort | uniq -c
```
(ModSecurity v3 for nginx has no persistent per-IP collections - that is why nginx uses `limit_req`.  Notes: `docs/modsecurity-global-notes.md`.)

### Additional DDoS mitigation (server level)

PoW is application-layer cost: it helps against bot spam, naive floods and large-scale scraping.  It does not stop every L7 attack.  Pair it with connection-level protections:

| | Apache | nginx |
|-|--------|-------|
| Slow clients | `mod_reqtimeout` (`RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500`) | `client_header_timeout 10s; client_body_timeout 10s; send_timeout 10s; reset_timedout_connection on;` |
| Connection caps | MPM tuning (`MaxRequestWorkers`), `KeepAliveTimeout 5` | `limit_conn_zone $binary_remote_addr zone=ab_conn:10m; limit_conn ab_conn 30;`, `keepalive_timeout 15s;` |
| Real IP | `mod_remoteip` (Cloudflare ranges only) | `realip` (`set_real_ip_from` Cloudflare ranges only) |

> 📝 Pattern matters more than specific values; deploy thresholds appropriate to your traffic.

---

## ☁️ Cloudflare

Full notes: [`docs/cloudflare-notes.md`](docs/cloudflare-notes.md).  Important settings:
- ❌ **Bot Fight Mode / "Stop Bot Attack"**: OFF (it interferes with PoW)
- 🚫 **Cache bypass** for `/__ab/pow.php`, `/__ab/pow-verify.php`, `/__ab/action.php`, `/__ab/beacon.php`, `/__ab/honeypot.php` (and consider *Early Hints* off if you enforce the beacon)
- 🌍 **Restore the real client IP from Cloudflare ranges only** - Apache `mod_remoteip` (`apache/conf-available/cloudflare-realip.conf.example`) or nginx `realip`
  (`nginx/conf.d/cloudflare-realip.conf.example`); keep the lists current with `scripts/update-cloudflare-ips.sh.example` (writes the Apache, nginx, ModSecurity and PHP-gate formats)
- 🔒 **Firewall the origin** to Cloudflare's ranges, otherwise anyone can bypass Cloudflare and spoof headers
- 🧬 Optional: managed transform "Add bot protection headers" (`cf-ja4`, `cf-ja3-hash`) for `AB_TLS_BIND`; they are only believed when the TCP peer is Cloudflare
- 🔮 Hybrid post-quantum TLS key exchange (X25519MLKEM768) on Apache, nginx and Cloudflare: [`docs/post-quantum-tls.md`](docs/post-quantum-tls.md) (docs only)

---

## 🚦 Staged rollout: monitor, then enforce

Every enforcement feature has `off | monitor | enforce`; **monitor** evaluates the rule and writes the decision to the log without changing the response.  Correctness fixes default to `enforce`,
new detections and optional features to `monitor`.

1. Deploy with `AB_GATE_MODE=monitor` (+ `AB_BIND_IP=monitor`): nothing is blocked; read `ev:"gate"` entries (`dec:"challenge"`, reason codes such as `no-cookie`, `cookie-sig`, `ipb-mismatch`) in the decision log.
2. Add exclusions for webhooks/APIs (`AB_EXCLUDE_PATHS=/webhooks,/api/callback`, the gate also covers POST), then `AB_GATE_MODE=enforce` (the default).
3. Turn on binding/detection one at a time in `monitor`: `AB_TLS_BIND`, `AB_ACTION_MODE_LOGIN`, `AB_HONEYPOT_MODE`, `AB_BEACON_MODE`, ...; flip each to `enforce` after a week of clean logs (honeypot first).
4. Rollback at any time: `AB_GATE_MODE=monitor|off`, or remove the `auto_prepend_file` line.  Upgrading from v1/v2: [`docs/MIGRATION.md`](docs/MIGRATION.md) (also covers rollback).

---

## 🔑 Per-request PoW for sensitive actions

Login, registration, password reset, search and comments can require **fresh, single-use work per request**, bound to the action, the network prefix, the visitor's pass cookie and the **HMAC** of the account name,
with a difficulty that rises with failures per address / account / globally (cap 24 bits) - escalation instead of lock-out, one generic error message, no user enumeration.

```php
echo '<form method="post"' . pow_action_form_attrs('login', 'username') . '>';   // + your fields
echo pow_action_form_fields('login');                                             // action.js solves in a Web Worker on submit
// handler:
$pow = pow_action_verify('login', $_POST['pow_token'] ?? '', $_POST['pow_counter'] ?? '', $_POST['username'] ?? '');
if (!$pow['ok']) { http_response_code(403); exit($pow['message']); }
// ... check credentials ... then pow_action_record_failure('login', $user) or pow_action_record_success('login', $user)
```
Working example: [`examples/login.php`](examples/login.php); full documentation: [`docs/ACTIONS.md`](docs/ACTIONS.md).  Ships in `monitor`; `AB_ACTION_MODE_LOGIN=enforce` switches it on.

---

## 🕵️ Behavioural detection and revocation

Watches what a client does *after* it passed, keyed by the random pass-cookie id (no fingerprinting, no third parties) - all signals ship in **`monitor`**:

| Signal | Idea |
|--------|------|
| **Honeypots** | decoy paths that do not exist on your site (`/.env`, `/.git`, `/backup.sql`, ...), a `robots.txt` `Disallow` decoy and an off-screen, `aria-hidden`, `tabindex=-1` link; a hit revokes the cookie, blocks the address for a TTL, logs it |
| **Asset-ratio beacon** | a signed 43-byte same-origin image announced with `Link: rel=preload`; many HTML loads with zero beacon loads add risk |
| **Velocity / 404 ratio** | far-above-human request bursts; clients that mostly ask for things that do not exist |
| **Default-tool User-Agents** | python-requests, Go-http-client, curl, nuclei, sqlmap, ffuf, headless Chrome ... are *scored* (tier up), never blocked; only an **empty** UA is refused (enforce) |

Signals fold into one score; reaching `AB_REVOKE_SCORE` (80) revokes the cookie id and forces **tier 3** (or 403) for a TTL.  Route the decoys to PHP with the shipped Apache/nginx rule
(`php scripts/ab-cli.php honeypot` prints it plus the robots.txt lines and the hidden link).  Full guide: [`docs/DETECTION.md`](docs/DETECTION.md).

---

## ⚙️ Configuration at a glance

Settings are environment variables (`SetEnv` on Apache, `fastcgi_param` on nginx, `env[]` in php-fpm).  The full reference is [`docs/CONFIG.md`](docs/CONFIG.md).

> **⭐ Configuration Templates:** Copy [`docs/nginx-ab_pow_env.conf.template`](docs/nginx-ab_pow_env.conf.template) or [`docs/apache-pow-shield.conf.template`](docs/apache-pow-shield.conf.template) to your server, uncomment the lines you need, and customize the values. These templates include every setting with descriptions, defaults, and recommended rollout vs. production patterns. See [`CONFIG-TEMPLATE-GUIDE.md`](docs/CONFIG-TEMPLATE-GUIDE.md) for step-by-step usage.

| Setting | Default | |
|---------|---------|--|
| `AB_POW_SECRET` | - (required, >= 256 bit) | HKDF-derived keys for tokens, cookies, nonces, log hashing |
| `AB_GATE_MODE` | `enforce` | `off` / `monitor` / `enforce` |
| `AB_GATE_METHODS` | `*` | which HTTP methods are gated (`GET,HEAD` = old behaviour) |
| `AB_EXCLUDE_PATHS` | none | prefixes that bypass the gate (canonical path, whole segments, query never inspected) |
| `AB_BITS_T0..T3` | `18 20 22 24` | difficulty per risk tier, hard cap 24 bits |
| `AB_COOKIE_TTL` | `21600` | pass lifetime (6 h) |
| `AB_BIND_IP` / `AB_TLS_BIND` | `enforce` / `monitor` | network-prefix / TLS-fingerprint binding |
| `AB_CID_RATE` | `240` | requests per minute per pass cookie |
| `AB_ACTION_MODE[_<ACTION>]` | `monitor` | per-request PoW for sensitive actions |
| `AB_TRUSTED_PROXIES[_FILE]`, `AB_REALIP_HEADER` | none | who may set the forwarded client address |
| `AB_STATE_DIR`, `AB_STORE` | `<tmp>/ab_pow_state_v3`, `auto` | state store (APCu when available) and decision-log location |
| `AB_REVOKE_SCORE` | `80` | enforced detection points that revoke a pass cookie |
| `AB_HONEYPOT_MODE`, `AB_BEACON_MODE`, `AB_VELOCITY_MODE`, `AB_RATIO404_MODE`, `AB_UA_MODE` | `monitor` | behavioural signals (`off|monitor|enforce`) |
| `AB_SHOW_VERSION` | `1` | show `PoW Shield v<version>` on the challenge page |

---

## 🔧 Troubleshooting

### Infinite "Checking your browser…" loop

**Common causes:** Cloudflare caching PoW endpoints · Cloudflare bot challenges enabled · cookies blocked · a WAF blocking `/__ab/pow-verify.php` · PoW used as an `ErrorDocument 403` (can recurse) ·
a pre-filter that does not accept the v3 cookie shape · an HTTPS vhost that redirects to itself (older installer output; re-run the installer).

**Fix:** disable Bot Fight / Stop Bot Attack · bypass cache for the `/__ab/*` endpoints · confirm `Set-Cookie: abp=v3....` is issued over HTTPS · use a static error page for 403 ·
check the pre-filter accepts `v3` (Apache `abp=v[23]\.`, nginx `map $http_cookie $ab_has_pass`).

### `403 pow-required` where a page should load / POST webhooks fail

The gate covers all methods.  Exclude the route (`AB_EXCLUDE_PATHS=/webhooks`) or restrict the gated methods (`AB_GATE_METHODS=GET,HEAD`).  Run with `AB_GATE_MODE=monitor` to see what would be challenged.

### 502 / 404 on nginx

`502` = `fastcgi_pass` points at a stopped/wrong php-fpm socket (`ls /run/php/*.sock`); `404` on `/index.php` = `root`/`try_files` mismatch; check `nginx -t` and `/var/log/nginx/error.log`.

### LibreWolf / hardened Firefox shows "slow-device"

The solver is pure JS in a Web Worker (no WebCrypto needed).  Privacy/mobile UAs get an easier challenge at tier 0-1 only; extend `AB_CHALLENGE_TTL`; make sure cookies are allowed for the site.

### HTTP 429 during testing

Rate limits are working as intended (ModSecurity / `limit_req` / `AB_VERIFY_RATE` / `AB_CID_RATE`); wait for the window (about 60 s).

### The pass dies after a short time

The secret rotation interval is shorter than `AB_COOKIE_TTL` (only one previous secret is kept).  Rotate daily.

---

## 🔒 Security notes

- `AB_POW_SECRET` >= 256 bits (`openssl rand -base64 48`); it is never used directly: HKDF-SHA256 derives separate keys for tokens, cookies, nonces, binding tags and log hashing
- Everything signed is HMAC-SHA-256 (symmetric; no RSA/ECDSA/DH anywhere); tokens carry `typ` and `alg`; unknown algorithms and `none` are rejected; a post-quantum `PowSigner` can be plugged in via `__ab/ext/` later
- Never commit secrets to git; rotate with overlap (`AB_POW_SECRET_PREV`), at most once per cookie lifetime
- Keep PoW endpoints uncached and allow POST to `/__ab/pow-verify.php`; never serve `/__ab/lib` or `/__ab/ext`
- Behind Cloudflare: restore the real IP from Cloudflare ranges only (mod_remoteip / nginx realip), firewall the origin; forwarded headers and TLS-fingerprint headers are ignored (and stripped) unless the TCP peer is trusted
- The decision log (`AB_LOG_DIR`) stores hashed IPs (daily-rotating key), reason codes and canonical paths only - no raw IPs, User-Agents, cookies, query strings or usernames; retention 7 days by default
- Privacy: the challenge page hot-links two pictures by default (GitHub and the author's server see the visitor's IP and User-Agent, no Referer); `AB_MEME_SRC=/assets/img/clank.jpg` + `AB_FOOTER_GIF=none` keep it first-party
- Hybrid post-quantum TLS key exchange: [`docs/post-quantum-tls.md`](docs/post-quantum-tls.md)

---

## 🧪 Tests

```bash
php tests/run.php                  # unit + localhost integration tests
php tests/run.php --suite=unit
php tests/run.php --full-tiers     # also solves a real 24-bit challenge
AB_TEST_NGINX=/usr/sbin/nginx php tests/run.php --suite=integration --filter=nginx   # runs the shipped nginx examples against a real nginx + php-cgi
```

All traffic stays on 127.0.0.1 (the harness refuses any other target).  See [`tests/README.md`](tests/README.md).

## 📚 More documentation

[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/CONFIG.md`](docs/CONFIG.md) · [`docs/ACTIONS.md`](docs/ACTIONS.md) · [`docs/DETECTION.md`](docs/DETECTION.md) · [`docs/MIGRATION.md`](docs/MIGRATION.md) (migration + rollback) ·
[`docs/SECURITY-FINDINGS.md`](docs/SECURITY-FINDINGS.md) · [`docs/apache.md`](docs/apache.md) · [`docs/nginx.md`](docs/nginx.md) · [`docs/checklist.md`](docs/checklist.md) ·
[`docs/cloudflare-notes.md`](docs/cloudflare-notes.md) · [`docs/post-quantum-tls.md`](docs/post-quantum-tls.md) · [`CHANGELOG.md`](CHANGELOG.md)

**Configuration Templates:**
- [`docs/nginx-ab_pow_env.conf.template`](docs/nginx-ab_pow_env.conf.template) - nginx FastCGI environment with all settings
- [`docs/apache-pow-shield.conf.template`](docs/apache-pow-shield.conf.template) - Apache SetEnv configuration with all settings
- [`docs/CONFIG-TEMPLATE-GUIDE.md`](docs/CONFIG-TEMPLATE-GUIDE.md) - How to use the templates, recommended patterns

**WordPress:** the plugin [pow-shield-wp](https://github.com/AfterPacket/pow-shield-wp) (3.0.0-main) vendors this library (`includes/lib`) and gates a WordPress site at the PHP level on Apache or nginx; it has its own README, tests (a real WordPress per scenario) and findings; it also includes the same configuration templates.

---

## 🧩 Contributing

Contributions are welcome! To participate:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-enhancement`
3. Run `php tests/run.php` (and `php scripts/set-version.php --check`)
4. Commit your changes: `git commit -m "Add: your feature"`
5. Push to your fork and open a Pull Request

---

## 🐛 Issues & Support

Found a bug or have a feature request? Please [open an issue](https://github.com/AfterPacket/pow-shield-php/issues) with:

- Steps to reproduce
- Expected vs actual behavior
- PHP version, **web server (Apache or nginx) and version**
- Operating system

---

## 📄 License

This project is licensed under the **GNU General Public License v3.0**.  
See the [LICENSE](LICENSE) file for full details.

---

**Enjoy Fighting BOTS** 🤖🛡️
