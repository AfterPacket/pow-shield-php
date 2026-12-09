# Running pow-shield-php with nginx

> pow-shield-php v3.0.0-main.  The Apache counterpart of this page is [apache.md](apache.md).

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

## Step by step

```bash
# 1. files + packages
sudo apt install -y nginx php-fpm
sudo cp -r __ab /var/www/example.com/public/ && sudo cp -r assets /var/www/example.com/public/
# 2. secret (512-bit, root 0600) and a persistent state directory
sudo install -m 0600 nginx/ab_pow_secret.conf.example /etc/nginx/ab_pow_secret.conf
sudo install -m 0755 scripts/rotate-pow-secret.sh.example /usr/local/sbin/rotate-pow-secret.sh
sudo POW_TARGET=nginx /usr/local/sbin/rotate-pow-secret.sh            # fills the secret, runs nginx -t, reloads
sudo install -d -m 0700 -o www-data -g www-data /var/lib/ab_pow       # AB_STATE_DIR (set in the snippet)
# 3. the three config files (edit names, paths, php-fpm socket, certificates), enable, reload
sudo cp nginx/conf.d/ab_pow.conf.example               /etc/nginx/conf.d/ab_pow.conf
sudo cp nginx/cloudflare-peers.conf.example            /etc/nginx/cloudflare-peers.conf     # geo list for TLS-fingerprint headers (update-cloudflare-ips.sh keeps it current)
sudo cp nginx/snippets/ab_pow_php.conf.example         /etc/nginx/snippets/ab_pow_php.conf
sudo cp nginx/sites-available/example.com.conf.example /etc/nginx/sites-available/example.com.conf
sudo ln -s ../sites-available/example.com.conf /etc/nginx/sites-enabled/ && sudo nginx -t && sudo systemctl reload nginx
# 4. behind Cloudflare: real client IP from Cloudflare ranges only
sudo cp nginx/conf.d/cloudflare-realip.conf.example /etc/nginx/conf.d/cloudflare-realip.conf && sudo nginx -t && sudo systemctl reload nginx
```

`install.sh --server nginx` does steps 1-3 for you (including the php-fpm socket detection and an HTTP-only site when no certificate is supplied).  Add `fastcgi_param AB_STATE_DIR "/var/lib/ab_pow";`
to `snippets/ab_pow_php.conf` if you did it by hand (the installer does it).

### The files, in one paragraph each

* `conf.d/ab_pow.conf` (**http {}** context): `map $http_cookie $ab_has_pass` (cookie *shape*), `map "$request_method:$ab_has_pass" $ab_need_challenge`, three `limit_req_zone`s, and the TLS-fingerprint `geo`/`map`
  pair that only forwards `cf-ja4`/`cf-ja3-hash` as `AB_TLS_JA4`/`AB_TLS_JA3` when `$realip_remote_addr` is a Cloudflare address.
* `snippets/ab_pow_php.conf`: included by every PHP location: `fastcgi_pass`, `PHP_VALUE auto_prepend_file`, the secret include, the TLS-fingerprint params and blanking of the raw headers, optional `AB_*` settings.
* `sites-available/example.com.conf`: port-80 redirect (ACME allowed), the TLS server block: `/__ab/lib` + `/__ab/ext` hidden, one `location =` per endpoint with its `limit_req`, solver/action scripts served static with a nested rule that
  keeps `gate.php`/`pow_tier.php` from being served as source, existing static files only, PHP with `try_files $uri =404`, the front controller with the pre-filter `if`, and `/status/`.
* `ab_pow_secret.conf`: `fastcgi_param AB_POW_SECRET "…";` (+ `_PREV`), written by `rotate-pow-secret.sh.example`.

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

## `auth_request` mode (static files too; CloudPanel / Varnish-style two-tier setups)

The default layout loads the gate into PHP (`auto_prepend_file`) and uses a cookie-*shape* check in nginx as a pre-filter.  If you gate with nginx's
`auth_request` instead - nginx asks a small PHP script about **every** request and proxies it only on a 2xx - use `__ab/pow-check.php`.  Then the signature is
verified for **static files, downloads and PHP alike**, and PHP needs no `auto_prepend_file`.

```
browser -> nginx tier 1 (public)  --auth_request-->  /__ab/pow-check.php      204 allow | 401 challenge | 403 refuse | 500 misconfigured (fails closed)
                      |  204                                    401 -> error_page 401 = @pow_challenge -> /__ab/pow.php (challenge page, URL unchanged)
                      +--proxy_pass--> nginx tier 2 (127.0.0.1) -> files + php-fpm
```

Files: `nginx/sites-available/example.com-auth-request.conf.example` (both tiers), `nginx/snippets/ab_pow_env.conf.example` (secret + state dir + settings, included by every
location that runs a `/__ab` script - `fastcgi_param` is not inherited into a location that has its own), `__ab/pow-check.php`.  The example is exercised against a real
nginx by `tests/integration/NginxAuthTest.php`, together with a sanitised CloudPanel/Varnish-style production vhost.

* **One check per request needs a proxy tier.**  nginx runs `auth_request` again after every *internal* redirect (`try_files` fallback to `/index.php`, the `index` directive), so a single-tier
  front controller would be checked twice per page (double counters).  `proxy_pass` has no internal redirect.
* **What the check does:** the same decision code as the PHP gate (`PowGate::decide`): HMAC v3 cookie, expiry, User-Agent + network binding, revocation, per-cookie rate limit, honeypot decoys and
  address blocks, empty User-Agent, velocity, tool-UA scoring.  `AB_EXCLUDE_PATHS`, `AB_GATE_METHODS`, `AB_GATE_MODE`, `AB_FAIL_OPEN` work as documented (the check sees the **original**
  method, URI, address and headers: `fastcgi_params` hands over the main request's `$request_method`, `$request_uri`, `$remote_addr`; tested).
* **What it cannot do** (a body-less subrequest has no response): the beacon `Link` header, the 404-ratio signal and the hidden honeypot link are switched off in this mode.  A replayed cookie from another
  network is refused and gets a *normal* challenge - the "one tier harder" escalation and the shared-cookie revocation (`AB_MAX_REBINDS`) need the PHP gate, which carries the old cookie id into the new challenge.
  Throttling, honeypot hits and blocks all surface as `403` (`auth_request` knows only 2xx / 401 / 403); `AB_GATE_MODE=monitor` means **nothing is ever challenged** (the check is the only gate), it only logs.
* **Behind Cloudflare the real visitor address must reach PHP.**  Symptom otherwise: the first verification is refused (the page says "Couldn't complete the check. Please retry."), a retry works; the decision log shows `"ev":"verify","why":"ip-bind"`.
  The challenge token is bound to the network it was issued to, and without real-IP restoration the challenge page and the verification arrive from different Cloudflare edge addresses.  Fix: nginx `realip`
  (`set_real_ip_from` + `real_ip_header CF-Connecting-IP`; careful if an allow/deny list keyed on `$remote_addr` also restricts the origin to Cloudflare), **or** leave nginx alone and let PHP believe the header only from Cloudflare's
  ranges: `fastcgi_param AB_TRUSTED_PROXIES_FILE "<file with one CIDR per line>";` + `fastcgi_param AB_REALIP_HEADER "CF-Connecting-IP";` (commented lines in `snippets/ab_pow_env.conf.example`).  Note that `AB_BIND_IP=monitor`
  relaxes only the *cookie* binding, never the token's.  The same address feeds every per-IP counter (verify rate limit, honeypot blocks): without it they apply to a whole Cloudflare edge.
* **Cloudflare:** the page carries `Cache-Control: no-store, no-cache, no-transform` and `data-cfasync="false"` so Rocket Loader / auto-minify leave its nonce-CSP script alone.

### Upgrading a pre-3.0 `auth_request` setup

The 1.x/2.x `pow-check.php` (not shipped in the repository; written per site) validates the old cookie shape `issued.until.uaHash.sig` or `v2.`.  **It cannot read v3 cookies**: with the new
`pow-verify.php` every visitor who solved the challenge would be sent straight back to it, an endless loop.  So the check, the challenge and the verifier must be replaced together:

1. `__ab/` -> the new directory (it contains the new `pow-check.php`, `pow.php`, `pow-verify.php`, `solver.js`, `lib/`).  Keep the old directory for rollback.
2. The settings: `nginx/snippets/ab_pow_env.conf.example` -> `/etc/nginx/snippets/ab_pow_env.conf` (secret include, `AB_STATE_DIR`; first hours: `AB_FAIL_OPEN "1"` and `AB_BIND_IP "monitor"`), and
   `include snippets/ab_pow_env.conf;` in the three locations that run a `/__ab` script: the internal check, the challenge/verifier, and `@pow_challenge`.
3. `location = /__ab/solver.js { add_header Cache-Control "public, max-age=3600"; try_files $uri =404; }` (the 3.0 challenge loads its Web Worker from a static file; a generic static-asset rule with
   `expires max` would pin it for ten years).  Everything else in `/__ab/` stays hidden (`location /__ab/ { return 404; }`).
4. Optional: `fastcgi_param QUERY_STRING "next=$uri";` in `@pow_challenge` returns visitors to the page they asked for instead of the home page.
5. Cut over (vhost save and directory swap within seconds).  Every visitor solves one new challenge (a fraction of a second at tier 0).  Then remove `AB_FAIL_OPEN`, and `AB_BIND_IP "monitor"` once the real visitor address is confirmed
   (behind Cloudflare: `realip` must restore `$remote_addr`).
6. Rollback: put the old directory back; the old scripts read `AB_POW_SECRET` from the environment like the new ones, so the included snippet does not need to be removed.

## Hardening that pairs well with the gate (optional, http {} context)

```nginx
client_header_timeout 10s;  client_body_timeout 10s;  send_timeout 10s;  keepalive_timeout 15s;
reset_timedout_connection on;
limit_conn_zone $binary_remote_addr zone=ab_conn:10m;      # then, in the server block:  limit_conn ab_conn 30;
```

## Verify

```bash
nginx -t && systemctl reload nginx
curl -si https://example.com/ -H 'Accept: text/html' | head -20          # 200 + challenge page, Content-Security-Policy with a nonce
curl -si https://example.com/ | head -5                                   # 403 {"ok":false,"error":"pow-required"}
curl -si -X POST https://example.com/anything -d x=1 | head -5            # 403 too: POST is gated
sudo -u www-data php scripts/ab-cli.php --env-file /etc/nginx/ab_pow_secret.conf check
for i in $(seq 1 80); do curl -sk https://example.com/__ab/pow.php -o /dev/null -w "%{http_code}\n"; done | sort | uniq -c   # 200s then 429s (limit_req)
```

The shipped examples are exercised by the test suite against a real nginx + php-cgi (`tests/integration/NginxTest.php`; `AB_TEST_NGINX=/usr/sbin/nginx php tests/run.php --filter=nginx`):
`nginx -t`, the pre-filter, a forged cookie of valid shape being rejected by the gate, hidden library files, 404 for missing static files, `limit_req` answering 429, and trusted/untrusted fingerprint forwarding.
