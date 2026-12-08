# Running pow-shield-php with nginx

The gate is plain PHP (`__ab/gate.php`), so it behaves identically under Apache and nginx; only the web-server glue differs.

| Piece | Apache | nginx |
|-------|--------|-------|
| Load the gate | `php_value auto_prepend_file` (mod_php) / pool / `.user.ini` | `fastcgi_param PHP_VALUE "auto_prepend_file=…/__ab/gate.php";` |
| Pass the secret | `SetEnv AB_POW_SECRET` in `/etc/apache2/pow.env` | `fastcgi_param AB_POW_SECRET "…";` in `/etc/nginx/ab_pow_secret.conf` |
| Cookie-shape pre-filter | `RewriteCond %{HTTP:Cookie} …` | `map $http_cookie $ab_has_pass` + `if ($ab_need_challenge) { rewrite ^ /__ab/pow.php last; }` |
| Edge rate limits | ModSecurity (`modsecurity/ab_pow_ratelimit.conf`) | `limit_req_zone` (`nginx/conf.d/ab_pow.conf.example`) |
| Real client IP (Cloudflare) | `mod_remoteip` | `ngx_http_realip_module` (`set_real_ip_from`, `real_ip_header CF-Connecting-IP`) |
| Hide library code | `<LocationMatch "^/__ab/(lib\|ext)">Require all denied` | `location ^~ /__ab/lib/ { return 404; }` |
| TLS fingerprints (optional) | mod_ssl_ja4 / `RequestHeader` | `ssl_ja3`/`ja4` modules or Cloudflare headers, passed with `fastcgi_param` |

Files: `nginx/conf.d/ab_pow.conf.example` (http context), `nginx/conf.d/cloudflare-realip.conf.example`, `nginx/snippets/ab_pow_php.conf.example`,
`nginx/ab_pow_secret.conf.example`, `nginx/sites-available/example.com.conf.example`.  `install.sh --server nginx` does the copy/substitution for you.

## Things that are different on nginx

* ModSecurity's persistent `ip.` collections (used by the Apache rate-limit rules) are not available in ModSecurity v3 for nginx; use `limit_req`.
* nginx matches `location` blocks against the decoded, slash-merged, dot-segment-resolved `$uri`: that is exactly the canonical form the PHP gate
  computes, so the two views agree (no `//` or `%2e%2e` tricks).  nginx is case-sensitive; the gate lower-cases for matching, which can only make
  it *stricter* than your `location` blocks, never looser.
* `fastcgi_param` has no `$` expansion safety for secrets: keep the secret base64/hex (the rotate script does).  Only the **last**
  `fastcgi_param PHP_VALUE` in a context wins; merge multiple values with `\n`.
* Always `try_files $uri =404` before handing a request to PHP so PATH_INFO tricks (`/x.jpg/y.php`) never execute.
* nginx does not pass client headers that you set to an empty value with `fastcgi_param HTTP_FOO ""`: this is how inbound `CF-JA4`-style headers are
  stripped unless the TCP peer is Cloudflare (see docs/CONFIG.md, TLS fingerprint binding).

## Verify

```bash
nginx -t && systemctl reload nginx
curl -si https://example.com/ -H 'Accept: text/html' | head -20          # 200 + challenge page, Content-Security-Policy with a nonce
curl -si https://example.com/ | head -5                                   # 403 {"ok":false,"error":"pow-required"}
curl -si -X POST https://example.com/anything -d x=1 | head -5            # 403 too: POST is gated
sudo -u www-data php scripts/ab-cli.php --env-file /etc/nginx/ab_pow_secret.conf check
```
