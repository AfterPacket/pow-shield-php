# Installation Guide

Complete guide for installing pow-shield-php on your server - **Apache or nginx** (both are supported; the security logic is
the PHP gate `__ab/gate.php`, see `docs/ARCHITECTURE.md`).

---

## 🚀 Quick Start (5 Minutes)

### 1. Clone Repository

```bash
git clone https://github.com/AfterPacket/pow-shield-php.git
cd pow-shield-php
```

### 2. Make Scripts Executable

```bash
chmod +x install.sh uninstall.sh
```

### 3. Run Installer

```bash
sudo ./install.sh                  # asks which web server to configure when both are installed
sudo ./install.sh --server nginx   # or: --server apache
```

Follow the interactive prompts and you're done! 🎉

> **Apache or nginx?** Both are first-class.  The security logic is the PHP gate (`__ab/gate.php`); the installer wires it into the web server you
> pick: Apache vhost + `mod_php`/`.user.ini` + ModSecurity limits, or nginx server block + `fastcgi_param PHP_VALUE` + `limit_req` zones.

---

## 📋 Prerequisites

### Server Requirements
- **OS**: Debian/Ubuntu (or compatible)
- **Root Access**: Required for installation
- **Open Ports**: 80 (HTTP) and 443 (HTTPS)

### Software (Auto-installed)
The installer will automatically install:
- **Apache 2.4+** (with `libapache2-mod-php`) **or nginx + php-fpm** - choose with `--server apache|nginx` (auto-detected otherwise)
- PHP 8+ (8.0 or newer)
- OpenSSL
- ModSecurity (optional, Apache only; nginx uses `limit_req`)
- Certbot (if using Let's Encrypt)
- APCu (optional but recommended: atomic shared state; otherwise a bounded flock file store is used)

---

## 🎯 Installation Methods

### Method 1: Interactive Installation (Recommended)

Best for first-time setup or if you're unsure about configuration.

```bash
sudo ./install.sh
```

**What it asks:**
1. Domain name (e.g., example.com)
2. Web root path (default: /var/www/html)
3. SSL configuration:
   - Use existing certificates?
   - Use Let's Encrypt?
4. Enable site immediately?
5. Install ModSecurity?

**Example Session:**
```
Enter your domain name (e.g., example.com): mysite.com
Enter web root path [/var/www/html]: /var/www/mysite
Do you have existing SSL certificates? (y/n) [n]: n
Would you like to use Let's Encrypt for free SSL? (y/n) [y]: y
Enter your email for Let's Encrypt: admin@mysite.com
Enable site with a2ensite after installation? (y/n) [n]: y
Install/configure ModSecurity? (y/n) [y]: y
```

### Method 2: Non-Interactive with Let's Encrypt

Perfect for automation scripts or when you know your configuration.

```bash
sudo ./install.sh \
  -d example.com \
  -w /var/www/html \
  -l admin@example.com \
  -e
```

### Method 3: Non-Interactive with Existing SSL

When you already have SSL certificates (e.g., from your hosting provider).

```bash
sudo ./install.sh \
  -d example.com \
  -w /var/www/html \
  -c /etc/ssl/certs/example.com.crt \
  -k /etc/ssl/private/example.com.key \
  -e
```

### Method 4: Minimal Install (No SSL, No ModSec)

For testing or development environments.

```bash
sudo ./install.sh \
  -d example.com \
  -w /var/www/html \
  -s \
  -n
```

### Method 5: nginx + php-fpm

```bash
# interactive
sudo ./install.sh --server nginx

# non-interactive with Let's Encrypt (webroot challenge through a temporary server block)
sudo ./install.sh --server nginx -d example.com -w /var/www/example.com/public -l admin@example.com -e -n
```

What the nginx installer does:
1. installs `nginx` + `php-fpm` if missing, generates the secret into `/etc/nginx/ab_pow_secret.conf` (root, 0600)
2. deploys `__ab/` (+ `.user.ini`), copies `nginx/conf.d/ab_pow.conf.example` -> `/etc/nginx/conf.d/ab_pow.conf` (cookie pre-filter map + `limit_req` zones),
   renders `nginx/snippets/ab_pow_php.conf.example` -> `/etc/nginx/snippets/ab_pow_php.conf` (php-fpm socket auto-detected, gate via `PHP_VALUE auto_prepend_file`)
3. renders the server block from `nginx/sites-available/example.com.conf.example` (HTTP-only fallback when no certificate is given), runs `nginx -t`, enables the site and reloads nginx
4. installs the daily secret-rotation timer (works for both servers)

---

## 🔧 Command-Line Options

| Option | Description | Example |
|--------|-------------|---------|
| `-d, --domain DOMAIN` | Your domain name | `-d example.com` |
| `-w, --webroot PATH` | Web root directory | `-w /var/www/html` |
| `-c, --cert PATH` | SSL certificate path | `-c /path/to/cert.pem` |
| `-k, --key PATH` | SSL key path | `-k /path/to/key.pem` |
| `-l, --letsencrypt EMAIL` | Use Let's Encrypt | `-l admin@example.com` |
| `-e, --enable` | Enable site after install | `-e` |
| `-s, --skip-modsec` | Skip ModSecurity (Apache only) | `-s` |
| `--server apache\|nginx` | Web server to configure | `--server nginx` |
| `-n, --non-interactive` | No prompts | `-n` |
| `-h, --help` | Show help | `-h` |

---

## 🔐 SSL Configuration

### Option A: Let's Encrypt (Recommended)

**Free, automatic, and renews automatically.**

```bash
sudo ./install.sh -d example.com -l admin@example.com -e
```

Requirements:
- Domain must point to your server (A record)
- Port 80 must be accessible
- Valid email address

The installer will:
1. Install certbot
2. Obtain certificates for `example.com` and `www.example.com` (Apache: `certbot --apache`; nginx: `certbot certonly --webroot` through a temporary server block)
3. Configure Apache / nginx automatically
4. Set up auto-renewal

**Certificate Renewal:**
Automatic! Certbot creates a systemd timer that renews certificates automatically.

Check renewal status:
```bash
sudo systemctl status certbot.timer
```

### Option B: Existing Certificates

If you already have SSL certificates:

```bash
sudo ./install.sh \
  -d example.com \
  -c /path/to/fullchain.pem \
  -k /path/to/privkey.pem \
  -e
```

**Common Certificate Locations:**
- Let's Encrypt: `/etc/letsencrypt/live/DOMAIN/`
- Self-signed: `/etc/ssl/certs/` and `/etc/ssl/private/`
- cPanel: `/var/cpanel/ssl/apache_tls/DOMAIN/`

### Option C: Configure Later

Install without SSL and add it later:

```bash
sudo ./install.sh -d example.com -n
```

Then add the certificate to the generated site:

Apache - `/etc/apache2/sites-available/example.com.conf`:
```apache
SSLCertificateFile /path/to/cert.pem
SSLCertificateKeyFile /path/to/key.pem
```

nginx - `/etc/nginx/sites-available/example.com.conf` (the installer writes an HTTP-only site when no certificate is given; start from
`nginx/sites-available/example.com.conf.example` to add the TLS server block):
```nginx
ssl_certificate     /path/to/fullchain.pem;
ssl_certificate_key /path/to/privkey.pem;
```
(and remove `AB_COOKIE_SECURE "0"` from `/etc/nginx/snippets/ab_pow_php.conf` once HTTPS is on - the pass cookie is `Secure`).

---

## 🛡️ Rate limits: ModSecurity (Apache) or limit_req (nginx)

**nginx:** nothing to install - `nginx/conf.d/ab_pow.conf.example` defines three `limit_req_zone`s (`pow.php` 60/min, `pow-verify.php` 15/min, `action.php`/`beacon.php`
120/min per client address) and the server block applies them to the `/__ab/*.php` locations (HTTP 429).  Tune the `rate=`/`burst=` values there.
ModSecurity v3 for nginx has no persistent per-IP collections, so `limit_req` is the supported mechanism.

**Apache:** ModSecurity as described below.

### Automatic Installation (Apache)

By default, the installer sets up ModSecurity with PoW-specific rate limits.

**What it does:**
- Installs `libapache2-mod-security2`
- Enables ModSecurity engine
- Installs PoW rate limit rules (`ab_pow_ratelimit.conf`)
- Rate limits `/__ab/pow.php` and `/__ab/pow-verify.php`

### Skip ModSecurity

If you don't want ModSecurity:

```bash
sudo ./install.sh -d example.com -s
```

### Manual ModSecurity Setup

After installation:

```bash
# Install ModSecurity
sudo apt-get install libapache2-mod-security2
sudo a2enmod security2

# Enable engine
sudo sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' \
  /etc/modsecurity/modsecurity.conf

# Install PoW rules
sudo cp modsecurity/ab_pow_ratelimit.conf /etc/modsecurity/

# Reload Apache
sudo systemctl reload apache2
```

---

## 🔄 Secret Management

The installer automatically:
1. Creates `/etc/apache2/pow.env` (Apache, `SetEnv`) or `/etc/nginx/ab_pow_secret.conf` (nginx, `fastcgi_param`) with permissions 600
2. Generates a 512-bit random secret (pow-shield refuses anything under 256 bits)
3. Installs rotation script at `/usr/local/sbin/rotate-pow-secret.sh` (handles both servers)
4. Sets up a systemd timer for **daily** rotation (the previous secret stays valid for one rotation; keep the interval >= `AB_COOKIE_TTL`, default 6 h)

### Manual Secret Rotation

```bash
# Rotate now
sudo /usr/local/sbin/rotate-pow-secret.sh

# Check rotation timer
sudo systemctl status rotate-pow-secret.timer

# View recent rotations
sudo journalctl -u rotate-pow-secret.service
```

### Disable Auto-Rotation

```bash
sudo systemctl stop rotate-pow-secret.timer
sudo systemctl disable rotate-pow-secret.timer
```

---

## ✅ Post-Installation

### 1. Verify Installation

**Check the web server:**
```bash
sudo systemctl status apache2        # Apache
sudo systemctl status nginx php*-fpm # nginx + php-fpm
sudo nginx -t                        # nginx syntax   (Apache: sudo apachectl configtest)
sudo -u www-data php scripts/ab-cli.php --env-file /etc/apache2/pow.env check          # Apache secret/store check
sudo -u www-data php scripts/ab-cli.php --env-file /etc/nginx/ab_pow_secret.conf check # nginx
```

**Test PoW endpoint:**
```bash
curl -I https://example.com/__ab/pow.php
```

Should return `200 OK` (the challenge page).

**Test protection (same on Apache and nginx):**
```bash
curl -si https://example.com/ -H 'Accept: text/html' | head -5     # 200 + challenge page (URL unchanged)
curl -si https://example.com/ | head -5                              # curl: 403 {"ok":false,"error":"pow-required"}
curl -si -X POST https://example.com/anything -d x=1 | head -5      # 403 as well - the PHP gate covers POST
```

If the POST is **not** answered with 403 the gate is not loaded: check `auto_prepend_file` (Apache `php_value` / `.user.ini` / pool setting, nginx `fastcgi_param PHP_VALUE`).
Start with `AB_GATE_MODE=monitor` if you want to observe before enforcing (docs/MIGRATION.md).

### 2. Check Logs

**Apache logs:**
```bash
sudo tail -f /var/log/apache2/example.com-error.log
sudo tail -f /var/log/apache2/example.com-access.log
sudo tail -f /var/log/apache2/modsec_audit.log        # ModSecurity
```

**nginx logs:**
```bash
sudo tail -f /var/log/nginx/error.log
sudo tail -f /var/log/nginx/access.log
sudo journalctl -u 'php*-fpm' -f                       # php-fpm
```

**pow-shield decision log** (both servers; JSON Lines, hashed IPs, reason codes, 7-day retention - `AB_LOG_DIR`, default `<AB_STATE_DIR>/log`):
```bash
sudo tail -f /tmp/ab_pow_state_v3/log/decisions-$(date -u +%Y%m%d).jsonl   # path depends on AB_STATE_DIR / PHP's sys_get_temp_dir()
```

### 3. Test Rate Limiting

```bash
for i in {1..100}; do
  curl -sk https://example.com/__ab/pow.php >/dev/null -w "%{http_code}\n"
done
```

You should see `429 Too Many Requests` after ~60 requests.

---

## 🎨 Customization

### Change PoW Difficulty

Difficulty is configuration, not code.  Set (Apache `SetEnv`, nginx `fastcgi_param`):

```
AB_BITS_T0=18  AB_BITS_T1=20  AB_BITS_T2=22  AB_BITS_T3=24     # leading zero bits per risk tier, hard cap 24
```

All settings are listed in `docs/CONFIG.md`.

### Customize Challenge Page

Settings (Apache `SetEnv` / nginx `fastcgi_param`):

```
AB_MEME_SRC=/assets/img/your-image.jpg      # image above the status text: a same-origin path or an https:// URL, `none` hides it
                                            #   default: hot-linked from GitHub (raw.githubusercontent.com/AfterPacket/pow-shield-php/main/assets/img/clank.jpg)
AB_FOOTER_GIF=/assets/img/your-footer.gif   # footer credit picture, same rules; default: https://lassiter.eu/assets/img/5465.gif
                                            #   (hot-linked pictures: the visitor's IP/User-Agent are visible to GitHub / lassiter.eu, no Referer is sent;
                                            #    fully first-party: AB_MEME_SRC=/assets/img/clank.jpg  AB_FOOTER_GIF=none)
AB_SHOW_VERSION=0                           # hide "PoW Shield v3.x" on the page
```
The markup lives in `__ab/lib/challenge.tpl.php` and the CSS in `__ab/lib/challenge.css.txt` if you want to restyle it.

### Adjust Rate Limits

Apache: edit `/etc/modsecurity/ab_pow_ratelimit.conf`; nginx: edit the `limit_req_zone` lines in `/etc/nginx/conf.d/ab_pow.conf`.  In-PHP limits:
`AB_CID_RATE` (per pass cookie), `AB_VERIFY_RATE` (per IP on `pow-verify.php`).  The Apache example:

```apache
# Change from 60 requests per minute to 100
SecAction "id:909001,phase:1,pass,initcol:ip=%{REMOTE_ADDR},setvar:ip.pow_requests=0"
```

### Skip Paths from PoW

The gate decides, so the exclusion goes into the gate configuration (path prefixes, matched on whole segments of the canonical path;
the query string is never inspected):

```
AB_EXCLUDE_PATHS=/api/callback,/webhooks,/.well-known/acme-challenge
```

(The web-server pre-filter in the vhost has its own skip rules for `/status/` and static files.  Note: the gate also covers POST/PUT/DELETE, so
webhooks must be excluded.)

---

## 🐛 Troubleshooting

### Installation Fails

**Check log output carefully:**
The installer shows colored output indicating issues.

**Common issues:**
1. Not running as root: `sudo ./install.sh`
2. Port 80/443 already in use: Check existing Apache config
3. Domain doesn't resolve: Update DNS first for Let's Encrypt

### Can't Access Site After Install

**Apache**
```bash
sudo apache2ctl -S | grep example.com            # is the site enabled?
sudo a2ensite example.com.conf example.com-redirect.conf && sudo systemctl reload apache2
sudo apachectl configtest
```

**nginx**
```bash
sudo nginx -T | grep -n "server_name example.com"   # is the site loaded?
sudo ln -s /etc/nginx/sites-available/example.com.conf /etc/nginx/sites-enabled/ && sudo nginx -t && sudo systemctl reload nginx
ls /run/php/*.sock                                   # does fastcgi_pass in snippets/ab_pow_php.conf point at a real socket?
sudo tail -n 50 /var/log/nginx/error.log             # 502 = wrong/stopped php-fpm socket, 404 on /index.php = missing try_files / root
```

### Let's Encrypt Fails

**Common causes:**
- Domain doesn't point to server
- Port 80 blocked by firewall
- Existing webserver on port 80

**Solutions:**
```bash
# Check DNS
dig example.com

# Check port 80
sudo netstat -tulpn | grep :80

# Try manual certbot
sudo certbot certonly --standalone -d example.com
```

### Infinite Redirect Loop / "Checking your browser…" forever

**Causes:** Cloudflare or a CDN caching PoW endpoints; cookies blocked; a pre-filter that does not accept the v3 cookie shape (`abp=v3.<payload>.<mac>`);
the vhost redirecting HTTPS to itself (older installer output - re-run the installer, F13).

**Solution:**
1. Bypass cache for `/__ab/*` in Cloudflare
2. Disable Bot Fight Mode
3. Check the pre-filter accepts `v3` (Apache `RewriteCond ... abp=v[23]\.`, nginx `map $http_cookie $ab_has_pass`)
4. See `docs/cloudflare-notes.md`

### 429 Too Many Requests

**This is normal!** Rate limiting is working.

**To adjust:**
Apache: edit `/etc/modsecurity/ab_pow_ratelimit.conf`.  nginx: edit `limit_req_zone`/`burst` in `/etc/nginx/conf.d/ab_pow.conf` and the server block.
PHP-side limits: `AB_VERIFY_RATE`, `AB_CID_RATE` (docs/CONFIG.md).

---

## 🔄 Updating

To update pow-shield-php:

```bash
cd pow-shield-php
git pull origin main

# Reinstall (preserves secret)
sudo ./install.sh -d example.com -w /var/www/html -e                    # Apache
sudo ./install.sh --server nginx -d example.com -w /var/www/html -e    # nginx
```

The installer will:
- ✅ Backup existing config
- ✅ Preserve your secret
- ✅ Update files (the whole `__ab/` tree)
- ✅ Reload Apache / nginx

Upgrading from v1/v2?  Read `docs/MIGRATION.md` first (monitor mode, exclusions, rollback).

---

## 🗑️ Uninstallation

```bash
sudo ./uninstall.sh                         # Apache (interactive)
sudo ./uninstall.sh --server nginx -d example.com -w /var/www/html
```

nginx: removes `conf.d/ab_pow.conf`, `snippets/ab_pow_php.conf`, the site, the secret include (backups are kept as `*.removed.<timestamp>`), the gate line in
`.user.ini`, `__ab/` and the rotation timer, then reloads nginx.  If other server blocks include `snippets/ab_pow_php.conf` or use `$ab_need_challenge`, edit them first.

---

## 📚 Additional Resources

- [README.md](README.md) - Project overview
- [docs/cloudflare-notes.md](docs/cloudflare-notes.md) - Cloudflare configuration
- [docs/apache.md](docs/apache.md) / [docs/nginx.md](docs/nginx.md) - web-server specific guides (side by side)
- [docs/checklist.md](docs/checklist.md) - install checklist (Apache and nginx)
- [docs/modsecurity-global-notes.md](docs/modsecurity-global-notes.md) - ModSecurity details (Apache)
- [docs/CONFIG.md](docs/CONFIG.md) - every `AB_*` setting · [docs/MIGRATION.md](docs/MIGRATION.md) - upgrade + rollback

---

## 💬 Need Help?

- 🐛 [Open an issue](https://github.com/AfterPacket/pow-shield-php/issues)
- 📖 [Read the docs](https://github.com/AfterPacket/pow-shield-php/tree/main/docs)
- 💡 [Check discussions](https://github.com/AfterPacket/pow-shield-php/discussions)

---

**Happy Installing!** 🚀🛡️
