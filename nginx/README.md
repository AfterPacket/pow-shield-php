# nginx/

nginx + php-fpm examples for pow-shield-php v3.0.0-dev (the Apache counterparts live in [`../apache/`](../apache/README.md)).  Guide: [`../docs/nginx.md`](../docs/nginx.md).
These files are exercised for real by `tests/integration/NginxTest.php` (nginx + php-cgi on loopback).

| File | Goes to | What it is |
|------|---------|------------|
| `conf.d/ab_pow.conf.example` | `/etc/nginx/conf.d/ab_pow.conf` (http{}) | cookie-shape `map`s (pre-filter), `limit_req_zone`s for the PoW endpoints, TLS-fingerprint `geo`/`map`, optional hardening |
| `conf.d/cloudflare-realip.conf.example` | `/etc/nginx/conf.d/cloudflare-realip.conf` | `realip`: restore the client IP from Cloudflare ranges only |
| `cloudflare-peers.conf.example` | `/etc/nginx/cloudflare-peers.conf` | Cloudflare peer ranges for the fingerprint `geo` block (written by `scripts/update-cloudflare-ips.sh.example`) |
| `snippets/ab_pow_php.conf.example` | `/etc/nginx/snippets/ab_pow_php.conf` | included by every PHP location: `fastcgi_pass`, gate (`PHP_VALUE auto_prepend_file`), secret include, fingerprint params |
| `ab_pow_secret.conf.example` | `/etc/nginx/ab_pow_secret.conf` (0600) | `fastcgi_param AB_POW_SECRET "…";` - filled by `scripts/rotate-pow-secret.sh.example` |
| `sites-available/example.com.conf.example` | `/etc/nginx/sites-available/example.com.conf` | port-80 redirect + HTTPS server block |
