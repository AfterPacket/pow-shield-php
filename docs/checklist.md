# Installation checklist (Apache and nginx)

> pow-shield-php v3.0.0-main.  Tick the boxes for your web server; the rest applies to both.  `install.sh` covers most of this (`--server apache|nginx`);
> side-by-side details: [apache.md](apache.md) / [nginx.md](nginx.md).

## Files
- [ ] the **whole** `__ab/` directory deployed (`gate.php`, `pow.php`, `pow-verify.php`, `action.php`, `solver.js`, `action.js`, `pow_tier.php`, `lib/`, `ext/`) and `assets/img/` (optional UI image)
- [ ] `/__ab/lib/` and `/__ab/ext/` are **not** served over HTTP (Apache `LocationMatch … Require all denied` / nginx `location ^~ /__ab/lib/ { return 404; }`)
- [ ] the gate is loaded for every PHP request: `auto_prepend_file=…/__ab/gate.php` via
  - [ ] Apache + mod_php: `php_value` in the vhost, **or**
  - [ ] php-fpm (Apache or nginx): pool `php_admin_value[auto_prepend_file]` / `.user.ini` / nginx `fastcgi_param PHP_VALUE`
- [ ] `curl -si -X POST https://example.com/anything -d x=1` answers **403** `pow-required` (proves the gate is loaded and covers POST)

## Secret and state
- [ ] `AB_POW_SECRET` >= **256 bits** (`openssl rand -base64 48`), root-only file: Apache `/etc/apache2/pow.env` (`SetEnv`) / nginx `/etc/nginx/ab_pow_secret.conf` (`fastcgi_param`)
- [ ] `php scripts/ab-cli.php --env-file <that file> check` prints OK for the secret and the store
- [ ] `AB_STATE_DIR` is a persistent directory owned by the PHP user, mode 0700 (e.g. `/var/lib/ab_pow`); APCu enabled if you can
- [ ] daily rotation timer (`systemd/rotate-pow-secret.timer.example`) - interval >= `AB_COOKIE_TTL`

## Web-server configuration
- [ ] Apache: `a2enmod rewrite headers ssl`; vhost from `apache/sites-available/example.com.conf.example`; `apachectl configtest`
- [ ] nginx: `conf.d/ab_pow.conf` (http context), `snippets/ab_pow_php.conf`, `cloudflare-peers.conf`, site from `nginx/sites-available/example.com.conf.example`; `nginx -t`
- [ ] the pre-filter accepts the **v3** cookie shape (`abp=v3.<payload>.<mac>`; v2 accepted for rollback)
- [ ] static files are skipped only when they exist (Apache `-f` on `%{DOCUMENT_ROOT}%{REQUEST_URI}` / nginx `try_files $uri =404`)
- [ ] HTTPS enabled (the pass cookie is `Secure`; plain-HTTP development needs `AB_COOKIE_SECURE=0`)

## Rate limits
- [ ] Apache: ModSecurity rules `modsecurity/ab_pow_ratelimit.conf` installed (e.g. `/etc/modsecurity/`), engine `On`
- [ ] nginx: `limit_req_zone`s from `conf.d/ab_pow.conf` applied to the `/__ab/*.php` locations
- [ ] abuse triggers **429** on the PoW endpoints (`for i in $(seq 1 80); do curl -sk https://example.com/__ab/pow.php -o /dev/null -w "%{http_code}\n"; done | sort | uniq -c`)

## Cloudflare (if used)
- [ ] Bot Fight Mode **OFF**
- [ ] cache bypass for `/__ab/pow.php`, `/__ab/pow-verify.php`, `/__ab/action.php`, `/__ab/beacon.php`, `/__ab/honeypot.php`
- [ ] real client IP restored from Cloudflare ranges only: Apache `a2enmod remoteip` + `cloudflare-realip.conf` / nginx `cloudflare-realip.conf`; web server reloaded
- [ ] `scripts/update-cloudflare-ips.sh.example` scheduled (keeps Apache, nginx, ModSecurity and PHP-gate lists current)
- [ ] origin firewalled to Cloudflare ranges
- [ ] optional TLS-fingerprint headers (managed transform "Add bot protection headers"): inbound copies stripped for everybody but Cloudflare (`ab-fp-strip.conf` / nginx `geo`), then `AB_TLS_BIND=monitor`

## Validation
- [ ] a protected URL without cookie `abp` shows the challenge page (browser) / `403 pow-required` (curl); the URL does not change
- [ ] the PoW completes in a few seconds at most and sets `abp=v3.…` (`Secure; HttpOnly; SameSite=Lax`)
- [ ] a forged cookie (`abp=v3.AAAA.BBBB`) is **rejected** (challenge again), not accepted
- [ ] webhooks / APIs that must stay open are excluded: `AB_EXCLUDE_PATHS=/webhooks,/api/callback`
- [ ] rollout: `AB_GATE_MODE=monitor` first, decision log reviewed (`AB_LOG_DIR`, JSON Lines), then `enforce` ([MIGRATION.md](MIGRATION.md))
- [ ] `php tests/run.php` passes on the deployment's PHP version (development machines)
