# Running pow-shield-php with Apache

> pow-shield-php v3.0.0-main.  The nginx counterpart of this page is [nginx.md](nginx.md); both describe the same architecture: the PHP gate
> (`__ab/gate.php`) is authoritative, the web-server rules are a cheap pre-filter and edge rate limit.

| Piece | Apache | nginx |
|-------|--------|-------|
| Load the gate | `php_value auto_prepend_file …/__ab/gate.php` (mod_php) / pool `php_admin_value[auto_prepend_file]` / `.user.ini` | `fastcgi_param PHP_VALUE "auto_prepend_file=…/__ab/gate.php";` |
| Pass the secret | `SetEnv AB_POW_SECRET` in `/etc/apache2/pow.env` (`IncludeOptional`) | `fastcgi_param AB_POW_SECRET` in `/etc/nginx/ab_pow_secret.conf` |
| Cookie-shape pre-filter | `RewriteCond %{HTTP:Cookie} !(^|;\s*)abp=v[23]\.…` + `RewriteRule ^ /__ab/pow.php?… [PT,L,NE]` | `map $http_cookie $ab_has_pass` + `if ($ab_need_challenge) { rewrite ^ /__ab/pow.php last; }` |
| Edge rate limits | ModSecurity v2 (`modsecurity/ab_pow_ratelimit.conf`) | `limit_req_zone` (`nginx/conf.d/ab_pow.conf.example`) |
| Real client IP (Cloudflare) | `mod_remoteip` (`apache/conf-available/cloudflare-realip.conf.example`) | `realip` (`nginx/conf.d/cloudflare-realip.conf.example`) |
| Hide library code | `<LocationMatch "^/__ab/((lib\|ext)(/\|$)\|gate\.php$\|pow_tier\.php$)">Require all denied` | `location ^~ /__ab/lib/ { return 404; }` (+ nested `\.php$` rule) |
| TLS fingerprints (optional) | `ab-fp-strip.conf` (`RequestHeader unset … "expr=!(%{CONN_REMOTE_ADDR} -ipmatch …)"`) + `SetEnv AB_FP_TRUST always` | `geo $realip_remote_addr` + `map` → `fastcgi_param AB_TLS_JA4 …` |

Files: `apache/sites-available/example.com.conf.example` (HTTPS vhost), `example.com-redirect.conf.example` (HTTP → HTTPS), `apache/pow.env`, `apache/conf-available/cloudflare-realip.conf.example`,
`apache/conf-available/security2.conf.example`, `modsecurity/ab_pow_ratelimit.conf`.  `install.sh` (default `--server apache`) renders and enables all of it.

## Step by step

```bash
# 1. files + modules
sudo cp -r __ab /var/www/example.com/public/ && sudo cp -r assets /var/www/example.com/public/
sudo a2enmod rewrite headers ssl            # + remoteip behind Cloudflare, + security2 for ModSecurity
# 2. secret (512-bit, root 0600) and a persistent state directory
sudo install -m 0755 scripts/rotate-pow-secret.sh.example /usr/local/sbin/rotate-pow-secret.sh
sudo POW_TARGET=apache /usr/local/sbin/rotate-pow-secret.sh
sudo install -d -m 0700 -o www-data -g www-data /var/lib/ab_pow && echo 'SetEnv AB_STATE_DIR "/var/lib/ab_pow"' | sudo tee -a /etc/apache2/pow.env >/dev/null
# 3. vhost (edit ServerName / paths / certificates), enable, reload
sudo cp apache/sites-available/example.com.conf.example /etc/apache2/sites-available/example.com.conf
sudo apachectl configtest && sudo a2ensite example.com && sudo systemctl reload apache2
# 4. rate limits (optional but recommended)
sudo apt install -y libapache2-mod-security2 && sudo a2enmod security2
sudo cp modsecurity/ab_pow_ratelimit.conf /etc/modsecurity/ && echo 'IncludeOptional /etc/modsecurity/ab_pow_ratelimit.conf' | sudo tee -a /etc/apache2/conf-available/security2.conf >/dev/null
```

Loading the gate with **php-fpm**: a vhost cannot set `php_value`; use the pool (`php_admin_value[auto_prepend_file] = /var/www/example.com/public/__ab/gate.php` in
`/etc/php/8.x/fpm/pool.d/www.conf`, then `systemctl reload php8.x-fpm`) or a `.user.ini` in the document root (the installer writes one; PHP re-reads it every `user_ini.cache_ttl`, default 300 s).

## Things that are specific to Apache

* **`RewriteRule` patterns in `<VirtualHost>` context start with `/`.**  `^status/` and `^__ab/` (used by the previous examples) can never match there, so the intended skips silently did nothing (finding F12).
  The examples now use `^/status(/|$)` and `^/__ab/`.  `%{REQUEST_FILENAME}` is only the URL in vhost context, so the static-file skip tests `%{DOCUMENT_ROOT}%{REQUEST_URI} -f`.
* **ModSecurity keys on `REMOTE_ADDR`** - the address `mod_remoteip` restored from a *trusted* proxy.  A client-supplied `CF-Connecting-IP` is never copied into the rate-limit key (F6).
  Without `mod_remoteip` use option B in the rules (header trusted only from Cloudflare ranges via `@ipMatchFromFile`).
* **`CONN_REMOTE_ADDR`** (Apache expression) is the real TCP peer even when `mod_remoteip` rewrote `REMOTE_ADDR`; that is what `ab-fp-strip.conf` uses to decide whether `cf-ja4` / `cf-ja3-hash` may survive.
* `SetEnv` values are available to PHP through `$_SERVER` *and* `getenv()` with mod_php and php-fpm (`proxy:fcgi` passes them as FastCGI params); pow-shield reads both.
* `AllowOverride None` for `/__ab` (the installer sets it): `.htaccess` there only matters if you do not run the `LocationMatch` deny.
* ModSecurity IDs `1001000`-`1001031` are used by `ab_pow_ratelimit.conf` (avoid CRS clashes).  I could not execute ModSecurity in the project's test environment: validate with `apachectl configtest` and the 429 loop below.

## Verify

```bash
apachectl configtest && systemctl reload apache2
curl -si https://example.com/ -H 'Accept: text/html' | head -5           # 200 + challenge page, URL unchanged
curl -si https://example.com/ | head -5                                    # 403 {"ok":false,"error":"pow-required"}
curl -si -X POST https://example.com/anything -d x=1 | head -5            # 403 too: POST is gated
for i in $(seq 1 80); do curl -sk https://example.com/__ab/pow.php -o /dev/null -w "%{http_code}\n"; done | sort | uniq -c   # 429s once ModSecurity trips
sudo -u www-data php scripts/ab-cli.php --env-file /etc/apache2/pow.env check
```
