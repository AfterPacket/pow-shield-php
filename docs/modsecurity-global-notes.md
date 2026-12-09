# ModSecurity global config notes (Apache, sanitized)

> pow-shield-php v3.0.0-main.  nginx does not use ModSecurity v2 rules: it uses `limit_req` (see [nginx.md](nginx.md)).  ModSecurity v3 for nginx has no persistent per-IP
> collections, which the rate-limit rules rely on.

This repo does not ship a full `/etc/modsecurity/modsecurity.conf`.  It documents the minimum global settings expected for the PoW endpoint limiter
(`modsecurity/ab_pow_ratelimit.conf`).

## Required
- `SecRuleEngine On` (or `DetectionOnly` during a staged rollout: nothing is denied, hits are only logged)
- a writable `SecDataDir` (the `ip.` collections that hold the counters live there)

## Client address
The rules key on `REMOTE_ADDR` as restored by Apache `mod_remoteip` (trusted Cloudflare ranges only).  A client-supplied `CF-Connecting-IP` is **never** copied into the key
(finding F6).  If you cannot use `mod_remoteip`, enable option B in `ab_pow_ratelimit.conf` (header believed only when the TCP peer is inside the Cloudflare list written by
`scripts/update-cloudflare-ips.sh.example`).  Verify from a non-Cloudflare address: `curl -H 'CF-Connecting-IP: 1.2.3.4' https://example.com/__ab/pow.php` must count against *your* address.

## Recommended
Enable the JSON request-body processor for `application/json` if other parts of your site need it.  The PoW endpoint limiter runs in `phase:1` and keys off the (URL-decoded, dot-segment-normalised,
lower-cased) `REQUEST_URI`, so it does not rely on body parsing.

```apache
SecRuleEngine On

SecRule REQUEST_HEADERS:Content-Type "application/json" \
  "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
```

## Rule ids
`1001000`-`1001031` are used by `ab_pow_ratelimit.conf` (client address, `pow.php`, `pow-verify.php`, `action.php`).  They avoid the OWASP CRS ranges.
