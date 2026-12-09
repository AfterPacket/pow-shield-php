# apache/

Apache 2.4 examples for pow-shield-php v3.0.0-main (the nginx counterparts live in [`../nginx/`](../nginx/README.md)).  Guide: [`../docs/apache.md`](../docs/apache.md).

| File | What it is |
|------|------------|
| `sites-available/example.com.conf.example` | HTTPS vhost: cookie-shape pre-filter (`abp=v[23]\.…`), `/__ab/` + `/status/` skips, existing-static-file skip, `/__ab/lib` + `/__ab/ext` denied, `mod_php` gate line, TLS-fingerprint notes |
| `sites-available/example.com-redirect.conf.example` | HTTP → HTTPS redirect vhost (ACME path left open) |
| `pow.env` | the root-only secret include (`SetEnv AB_POW_SECRET …`) and optional settings; rewritten by `scripts/rotate-pow-secret.sh.example` |
| `conf-available/cloudflare-realip.conf.example`, `remoteip-cloudflare.conf.example` | `mod_remoteip`: restore the real client IP from Cloudflare ranges only |
| `conf-available/security2.conf.example` | include for the ModSecurity rules |

Related: [`../modsecurity/ab_pow_ratelimit.conf`](../modsecurity/ab_pow_ratelimit.conf) (rate limits), [`../docs/modsecurity-global-notes.md`](../docs/modsecurity-global-notes.md).
