# pow-shield-php

[![Version](https://img.shields.io/badge/version-3.0.0--dev-orange.svg)](CHANGELOG.md)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPLv3-green.svg)](https://opensource.org/licenses/GPL-3.0)
[![PHP 8+](https://img.shields.io/badge/php-8+-blue.svg)](https://www.php.net/)
[![Apache 2.4+](https://img.shields.io/badge/apache-2.4+-red.svg)](https://httpd.apache.org/)

A lightweight **Proof-of-Work (PoW)** gateway for PHP sites that reduces abusive traffic **without CAPTCHAs, third-party services or tracking**.  
It issues a signed cookie (`abp`) after a browser completes a **SHA-256** work check, then allows normal access.
Works with **Apache or nginx** (the security logic is PHP: `__ab/gate.php`, loaded with `auto_prepend_file`).

**Version:** 3.0.0-dev (see `VERSION` and `CHANGELOG.md`; token format `v3`).

> **v3 hardening (branch `dev`):** authoritative server-side cookie verification, single-use challenge tokens, IP-prefix binding,
> per-cookie rate limits and revocation, optional TLS-fingerprint binding (JA4/JA3), HKDF sub-keys with `typ` tags, bounded atomic state.  See `docs/ARCHITECTURE.md`,
> `docs/SECURITY-FINDINGS.md` and `CHANGELOG.md`.  Honest limits: a PoW gate raises the *cost* of automation; it cannot stop a
> determined agent that drives a real browser (details in `docs/SECURITY-FINDINGS.md`).

## ✨ What's Included

This repository includes:

- ✅ **Authoritative gate** `__ab/gate.php` (verifies the HMAC pass cookie on every PHP request, all methods) + library `__ab/lib/`
- ✅ PoW challenge page: `__ab/pow.php` (nonce-based CSP, Web Worker solver `__ab/solver.js`)
- ✅ PoW verifier + signed cookie: `__ab/pow-verify.php` (single-use tokens, identity binding)
- ✅ Apache vhost examples (sanitized to `example.com`) **and nginx** examples (`nginx/`), cookie-shape pre-filter + clean URLs
- ✅ ModSecurity rate limits (Apache) / `limit_req` zones (nginx) for the PoW endpoints
- ✅ Cloudflare compatibility notes (cache bypass + real client IP restore, trusted-proxy handling)
- ✅ Secret rotation script (Apache and nginx) + systemd service/timer examples, operator CLI `scripts/ab-cli.php`
- ✅ Test harness `tests/` (localhost only) and security audit notes `docs/SECURITY-FINDINGS.md`

This repository intentionally excludes:

- ❌ TLS certificates / private keys
- ❌ secrets (your `AB_POW_SECRET`)
- ❌ server logs / user data

---

## 🔄 How it works (request flow)

1. The web server (or the gate itself) sees a request **without a valid pass cookie** `abp`
2. A **cheap pre-filter** (Apache `RewriteCond` / nginx `map`, shape check only) and, authoritatively, `__ab/gate.php` answer with the
   challenge page; the URL stays the same.  Non-browser clients (curl, XHR, POST) get `403 {"error":"pow-required"}`
3. `pow.php` runs the PoW in a Web Worker (fallback: WebCrypto):
   - find `counter` such that `sha256(TOKEN + "." + counter)` has enough leading zero bits
4. Browser submits the solution to `/__ab/pow-verify.php`
5. Server verifies:
   - token HMAC, type (`typ=chal`), expiry
   - **single use**: the token id (`jti`) is consumed atomically
   - binding to the client's **network prefix** and User-Agent
   - PoW difficulty (leading zero bits)
6. Server sets cookie `abp=v3.<payload>.<mac>` (Secure, HttpOnly, SameSite=Lax) with a random id, the IP-prefix tag and the tier
7. On every later PHP request the **gate re-verifies the MAC**, the revocation list, the network binding and a per-cookie rate limit

**Goal:** make abusive traffic expensive while normal visitors pass quickly.  Pre-filter regexes are optimisations, never the security boundary.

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

### Automatic Installation
The installer handles all dependencies automatically. Simply run:
```bash
sudo ./install.sh
```

### Manual Requirements
If installing manually, you need:

### Origin
- PHP **8.0+** (tested on 8.0 and 8.2)
- HTTPS (required for the Secure cookie)
- **Apache 2.4+** (mod_php or php-fpm) **or nginx + php-fpm**

### Optional / recommended
- **APCu** (shared atomic state; otherwise a bounded flock file store is used)
- **ModSecurity** (Apache) / `limit_req` (nginx) for rate-limiting `/__ab/*`
- If behind Cloudflare: Apache `mod_remoteip` / nginx `realip` configured to restore the **real client IP** from Cloudflare ranges only

### Secret (required)
- `AB_POW_SECRET` must be set in the environment
- **Minimum: 256 bits** - `openssl rand -base64 48` or `openssl rand -hex 32`.  Shorter, repetitive or placeholder values are refused (fail closed)
- Every entry point (gate, `pow.php`, `pow-verify.php`) enforces it

---

## 📂 Repository layout

```
pow-shield-php/
├─ __ab/
│  ├─ gate.php            # authoritative gate (auto_prepend_file)
│  ├─ pow.php             # challenge page
│  ├─ pow-verify.php      # verifies the PoW, issues the pass cookie
│  ├─ pow_tier.php        # procedural wrappers (backwards compatible)
│  ├─ solver.js           # Web Worker PoW solver
│  ├─ lib/                # library (tokens, keys, store, path, net, risk, ...)
│  └─ ext/                # optional extensions (e.g. an ML-DSA PowSigner)
├─ apache/                # vhost, mod_remoteip, pow.env examples
├─ nginx/                 # vhost, http-context pre-filter + rate limits, realip, snippets
├─ modsecurity/           # Apache rate-limit rules
├─ scripts/               # rotate-pow-secret.sh.example, update-cloudflare-ips.sh.example, ab-cli.php
├─ systemd/               # rotation service + timer
├─ tests/                 # localhost-only test harness (php tests/run.php)
├─ assets/img/            # challenge page images
├─ docs/                  # ARCHITECTURE, CONFIG, MIGRATION, SECURITY-FINDINGS, nginx, cloudflare, post-quantum TLS
├─ CHANGELOG.md
├─ install.sh             # automated installer (Apache or nginx)
├─ uninstall.sh           # automated uninstaller
└─ README.md
```

---

## 🚀 Quick Installation

We provide automated installation scripts for easy setup:

### Option A: Automated Installation (Recommended)

```bash
# Clone the repository
git clone https://github.com/AfterPacket/pow-shield-php.git
cd pow-shield-php

# Make scripts executable
chmod +x install.sh uninstall.sh

# Run interactive installer
sudo ./install.sh
```

> 📖 **Full Installation Guide**: See [INSTALL.md](INSTALL.md) for detailed instructions, troubleshooting, and advanced configuration options.

The installer will:
- ✅ Install all required dependencies (Apache, PHP, OpenSSL)
- ✅ Generate secure PoW secret automatically
- ✅ Deploy PoW endpoints and assets
- ✅ Configure Apache virtual hosts
- ✅ Set up ModSecurity rate limiting (optional)
- ✅ Configure Let's Encrypt SSL (optional)
- ✅ Set up automatic secret rotation

### Installation Options

**Interactive Mode (Default)**
```bash
sudo ./install.sh
```
Follow the prompts to configure your installation.

**Non-Interactive with Let's Encrypt**
```bash
sudo ./install.sh -d example.com -w /var/www/html -l admin@example.com -e
```

**Non-Interactive with Existing SSL**
```bash
sudo ./install.sh -d example.com -w /var/www/html \
  -c /etc/ssl/certs/cert.pem -k /etc/ssl/private/key.pem -e
```

**Skip ModSecurity**
```bash
sudo ./install.sh -d example.com -w /var/www/html -s
```

### Installation Flags

| Flag | Description |
|------|-------------|
| `-d, --domain` | Domain name (e.g., example.com) |
| `-w, --webroot` | Web root directory path |
| `-c, --cert` | SSL certificate path (optional) |
| `-k, --key` | SSL key path (optional) |
| `-l, --letsencrypt` | Use Let's Encrypt with email |
| `-e, --enable` | Enable site with a2ensite after install |
| `-s, --skip-modsec` | Skip ModSecurity installation |
| `-n, --non-interactive` | Run without prompts |
| `-h, --help` | Show help message |

---

## 🗑️ Uninstallation

To completely remove pow-shield-php:

```bash
# Interactive uninstaller
sudo ./uninstall.sh

# Force removal without prompts
sudo ./uninstall.sh -d example.com -w /var/www/html -f

# Keep the PoW secret file
sudo ./uninstall.sh -d example.com -w /var/www/html -k

# Also remove ModSecurity rules
sudo ./uninstall.sh -d example.com -w /var/www/html -m
```

The uninstaller will:
- ✅ Backup all files before removal
- ✅ Disable and remove virtual hosts
- ✅ Remove PoW endpoints
- ✅ Remove systemd rotation (optional)
- ✅ Remove ModSecurity rules (optional)
- ✅ Test Apache config before reload

---

## 🛠️ Manual Installation

If you prefer manual installation:

### 1) Deploy `/__ab/` and load the gate

Copy the **whole** `__ab/` directory into your site webroot (not just `pow.php`): `gate.php`, `pow.php`, `pow-verify.php`, `pow_tier.php`,
`solver.js`, `lib/`, `ext/`.  They must resolve at:
- `https://example.com/__ab/pow.php`
- `https://example.com/__ab/pow-verify.php`

Then load the gate for every PHP request (pick one; details in `docs/ARCHITECTURE.md`):

```ini
; php-fpm pool / .user.ini
auto_prepend_file = /var/www/example.com/public/__ab/gate.php
```
```nginx
fastcgi_param PHP_VALUE "auto_prepend_file=/var/www/example.com/public/__ab/gate.php";
```
```apache
php_value auto_prepend_file /var/www/example.com/public/__ab/gate.php   # mod_php
```

> ✅ **Tip**: keep `/__ab/` excluded from caching and from other WAF rules that might block POST, and make sure `/__ab/lib/` and
> `/__ab/ext/` are **not** served (the examples deny them).
> Start with `AB_GATE_MODE=monitor` to see what would be challenged before enforcing (docs/MIGRATION.md).

---

### 2) Add the image used by `pow.php` (optional UI)

Your `pow.php` references:
```
/assets/img/clank.jpg
```

To keep this path:
- place the image at `assets/img/clank.jpg` in your webroot

Or update `$MEME_SRC` inside `__ab/pow.php`.

---

## 🔐 Secret management (recommended): `/etc/apache2/pow.env`

Instead of embedding secrets in vhost configs, load them from a root-owned include file:

- `/etc/apache2/pow.env` (root-owned, mode `600`)
- included in your HTTPS vhost via:
  ```apache
  IncludeOptional /etc/apache2/pow.env
  ```

### Create the initial env file

```bash
sudo install -d -m 0755 /etc/apache2

sudo bash -c 'umask 077; SECRET="$(openssl rand -base64 64 | tr -d "\n")"; \
  printf "%s\n" "# Managed by pow-shield-php" "SetEnv AB_POW_SECRET \"$SECRET\"" > /etc/apache2/pow.env'

sudo chown root:root /etc/apache2/pow.env
sudo chmod 600 /etc/apache2/pow.env

sudo apachectl -t
sudo systemctl reload apache2
```

> ⚠️ **Never commit secrets to git.**

---

## 🔄 Secret rotation (optional): script + systemd service + timer

Rotating the PoW secret reduces replay value if a cookie/token leaks.  (`scripts/rotate-pow-secret.sh.example` handles Apache **and** nginx:
it rewrites `/etc/apache2/pow.env` and/or `/etc/nginx/ab_pow_secret.conf`.)
To avoid breaking in-flight challenges, rotate with overlap:

- New secret stored as `AB_POW_SECRET`
- Old secret preserved as `AB_POW_SECRET_PREV`

✅ The gate, `pow.php` and `pow-verify.php` accept the current and the previous secret.  The previous secret stays valid for exactly one rotation, so
keep the interval **>= the cookie lifetime** (`AB_COOKIE_TTL`, default 6 h): rotate **daily**, not hourly.

### A) Rotation script

Save as:
```
/usr/local/sbin/rotate-pow-secret.sh
```

```bash
#!/bin/bash
set -euo pipefail

OUT="/etc/apache2/pow.env"
TMP="$(mktemp)"
umask 077

# Pull current secret (if any) from existing file
CURRENT=""
if [[ -f "$OUT" ]]; then
  CURRENT="$(awk -F'"' '/SetEnv[[:space:]]+AB_POW_SECRET[[:space:]]+"/ {print $2; exit}' "$OUT" || true)"
fi

NEW="$(openssl rand -base64 64 | tr -d '\n')"

{
  echo '# Managed by rotate-pow-secret.sh'
  echo "SetEnv AB_POW_SECRET \"$NEW\""
  if [[ -n "${CURRENT}" ]]; then
    echo "SetEnv AB_POW_SECRET_PREV \"$CURRENT\""
  fi
} > "$TMP"

chown root:root "$TMP"
chmod 600 "$TMP"
mv -f "$TMP" "$OUT"

# Safety: verify Apache config first
apachectl -t

# Reload, not restart (keeps connections)
systemctl reload apache2
```

Install + test:

```bash
sudo install -m 0755 /usr/local/sbin/rotate-pow-secret.sh /usr/local/sbin/rotate-pow-secret.sh
sudo /usr/local/sbin/rotate-pow-secret.sh
```

### B) systemd service

Create:
```
/etc/systemd/system/rotate-pow-secret.service
```

```ini
[Unit]
Description=Rotate AB_POW_SECRET for pow-shield-php and reload Apache
Wants=apache2.service
After=apache2.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/rotate-pow-secret.sh
User=root
Group=root

# Hardening (safe defaults)
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/etc/apache2/pow.env
```

### C) systemd timer (daily)

Create:
```
/etc/systemd/system/rotate-pow-secret.timer
```

```ini
[Unit]
Description=Daily rotation for AB_POW_SECRET (pow-shield-php)

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=120
Unit=rotate-pow-secret.service

[Install]
WantedBy=timers.target
```

Enable:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now rotate-pow-secret.timer
sudo systemctl list-timers --all | grep rotate-pow-secret
```

Manual trigger:

```bash
sudo systemctl start rotate-pow-secret.service
sudo systemctl status rotate-pow-secret.service --no-pager
```

---

## 🌐 Install: Apache vhost or nginx server block

Use the sanitized examples in `apache/sites-available/` or `nginx/sites-available/` (+ `nginx/conf.d/`, `nginx/snippets/`; see `docs/nginx.md`).

Two common patterns for the pre-filter:

**Option A — Redirect to `/__ab/pow.php` (visible PoW URL)**
- simplest
- user sees `/__ab/pow.php?...`

**Option B — Internal rewrite (clean URL)**
- keeps the original URL in the address bar
- Apache `[PT]` / nginx `rewrite ... last` internally serve `pow.php`
- with the gate loaded the original `REQUEST_URI` is preserved, so the visitor lands where they wanted

In both options the pre-filter always skips:
- `/__ab/*` (prevents loops), `/status/*`, static assets that really exist on disk
and only looks at the cookie **shape** (`abp=v3.<payload>.<mac>`).  The PHP gate verifies the MAC and also covers POST/PUT/DELETE
(`AB_GATE_METHODS`) - the pre-filter alone never did.

> Apache note: in `<VirtualHost>` context `RewriteRule` patterns start with `/` (`^/status/`, `^/__ab/`); the old examples used `^status/` which never matched.

---

## 🛡️ ModSecurity (Apache) / limit_req (nginx): rate-limit only the PoW endpoints (recommended)

nginx users: the equivalent zones are in `nginx/conf.d/ab_pow.conf.example`.  The rest of this section is Apache/ModSecurity.

Rules are provided in:
```
modsecurity/ab_pow_ratelimit.conf
```

### A) Install ModSecurity (Debian/Ubuntu)

```bash
sudo apt update
sudo apt install -y libapache2-mod-security2
sudo a2enmod security2
sudo systemctl reload apache2
```

Confirm:

```bash
apachectl -M | grep -i security
```

### B) Enable engine

In `/etc/modsecurity/modsecurity.conf`:

```apache
SecRuleEngine On
SecRequestBodyAccess On
```

Reload:

```bash
sudo systemctl reload apache2
```

### C) Include PoW rules

Copy:

```bash
sudo mkdir -p /etc/modsecurity
sudo cp modsecurity/ab_pow_ratelimit.conf /etc/modsecurity/ab_pow_ratelimit.conf
```

Then include it in your vhost or global `security2` config:

```apache
IncludeOptional /etc/modsecurity/ab_pow_ratelimit.conf
Header always set Retry-After "30" env=AB_RL
```

### D) Verify enforcement

```bash
for i in $(seq 1 80); do
  curl -sk https://example.com/__ab/pow.php?next=/ >/dev/null -w "%{http_code}\n"
done
```

You should see `429` once the limit triggers.

---

## 🚨 Additional DDoS Mitigation (Apache-level)

PoW is application-layer cost. It helps with:
- Basic bot spam
- Naive request floods
- Large-scale scraping (makes it expensive per request)

It does not stop all L7 attacks by itself. Pair it with:
- ModSecurity rate limiting (especially on `/__ab/pow-verify.php`)
- `mod_reqtimeout` (Slowloris mitigation)
- Connection limits / MPM tuning
- Correct real-IP restoration when behind Cloudflare

> 📝 **Note**: Pattern matters more than specific values; deploy thresholds appropriate to your traffic.

---

## ☁️ Cloudflare (recommended configuration)

See `docs/cloudflare-notes.md`.

Important settings:
- ❌ **Bot Fight Mode / "Stop Bot Attack"**: OFF (can interfere with PoW)
- 🚫 **Cache bypass for:**
  - `/__ab/pow.php`
  - `/__ab/pow-verify.php`
- 🌍 **Restore real client IP** at the origin using `mod_remoteip`

---

## 🔧 Troubleshooting

### Infinite "Checking your browser…" loop

**Common causes:**
- Cloudflare caching PoW endpoints
- Cloudflare bot challenges enabled
- Cookies blocked by browser
- WAF blocking `/__ab/pow-verify.php`
- Using PoW as an `ErrorDocument 403` (can recurse)

**Fix:**
- Disable Bot Fight / Stop Bot Attack
- Bypass cache for PoW endpoints
- Confirm `Set-Cookie: abp=...` is issued over HTTPS
- Don't use PoW as 403 handler; use a static error page instead

### LibreWolf / hardened Firefox shows "slow-device"

- Lower difficulty for hardened UAs (or remove the "hard fail")
- Extend TTL for challenge tokens
- Ensure cookies aren't blocked for the site

### Getting HTTP 429 during testing

- ModSecurity limits are working as intended
- Wait for the window to expire (often 60 seconds)

---

## 🔒 Security notes

- `AB_POW_SECRET` must be >= 256 bits (`openssl rand -base64 48`); it is never used directly: HKDF-SHA256 derives separate keys for tokens, cookies, nonces and log hashing
- Everything signed is HMAC-SHA-256 (symmetric; no RSA/ECDSA/DH anywhere); tokens carry `typ` and `alg`, unknown algorithms and `none` are rejected
- Never commit secrets to git
- Rotate the secret with overlap (`AB_POW_SECRET_PREV`), at most once per cookie lifetime
- Keep PoW endpoints uncached and allow POST to `/__ab/pow-verify.php`
- If behind Cloudflare: restore the real IP from Cloudflare ranges only (mod_remoteip / nginx realip) before using per-IP rate limits, and firewall the origin
- The decision log (`AB_LOG_DIR`) stores hashed IPs (daily-rotating key), reason codes and canonical paths only; retention 7 days by default
- Hybrid post-quantum TLS key exchange (X25519MLKEM768): `docs/post-quantum-tls.md`

---

## 🧪 Tests

```bash
php tests/run.php                  # unit + localhost integration tests
php tests/run.php --suite=unit
php tests/run.php --full-tiers     # also solves a real 24-bit challenge
```

All traffic stays on 127.0.0.1 (the harness refuses any other target).  See `tests/README.md`.

## 📚 More documentation

`docs/ARCHITECTURE.md` · `docs/CONFIG.md` · `docs/MIGRATION.md` (migration + rollback) · `docs/SECURITY-FINDINGS.md` · `docs/nginx.md` ·
`docs/cloudflare-notes.md` · `docs/post-quantum-tls.md` · `CHANGELOG.md`

---

## 🧩 Contributing

Contributions are welcome! To participate:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-enhancement`
3. Commit your changes: `git commit -m "Add: your feature"`
4. Push to your fork: `git push origin feature/your-enhancement`
5. Open a Pull Request

---

## 🐛 Issues & Support

Found a bug or have a feature request? Please [open an issue](https://github.com/YourUsername/pow-shield-php/issues) with:

- Steps to reproduce
- Expected vs actual behavior
- PHP and Apache versions
- Operating system

---

## 📄 License

This project is licensed under the **GNU General Public License v3.0**.  
See the [LICENSE](LICENSE) file for full details.

---

**Enjoy Fighting BOTS** 🤖🛡️
