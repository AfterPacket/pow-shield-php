# Behavioural detection and revocation

> pow-shield-php v3.0.0-main - Item 4.  Library: `__ab/lib/Detect.php`; endpoints `__ab/beacon.php`, `__ab/honeypot.php`; web-server routing for decoys in
> `apache/…` and `nginx/…`.  Everything here ships in **monitor** mode: it evaluates and logs what *would* happen and changes no response until you set `enforce`.

The gate proves a client solved a PoW; detection watches what the client does **afterwards**, keyed by the random pass-cookie id (`cid`) - never by fingerprinting,
never by a third party.  Signals are folded into one score; when the enforced points of a cookie reach `AB_REVOKE_SCORE` (default **80**) the cookie id is revoked
server-side and forced to **tier 3** (the hardest challenge, 24 bits) - or answered with 403 (`AB_REVOKE_ACTION=block`) - for `AB_REVOKE_TTL`.  The offender's network
prefix also gets a risk penalty (`AB_PENALTY_TTL`), so a fresh solve from the same prefix is not cheap either.

## Signals

| Signal (reason code) | What it sees | Mode variable (default `monitor`) | Points | Fires when |
|----------------------|--------------|-----------------------------------|-------:|------------|
| `honeypot` | a request for a decoy path | `AB_HONEYPOT_MODE` | revoke at once | any hit (see below) |
| `beacon-missing` / `beacon-low` | HTML page loads vs beacon-image loads per cookie | `AB_BEACON_MODE` | 30 / 15 | `>= AB_BEACON_MIN_LOADS` (8) loads and **zero** beacons / `>= 4x` that and fewer than 1 beacon per 5 loads |
| `velocity` | gated requests per cookie in a short window | `AB_VELOCITY_MODE` | 25 | more than `AB_VELOCITY_MAX` (30) in `AB_VELOCITY_WINDOW` (10 s) |
| `ratio404` | share of 404 responses per cookie | `AB_RATIO404_MODE` | 35 | `>= AB_RATIO404_MIN` (15) gated responses and `>= AB_RATIO404_PCT` (50 %) of them 404 |
| `ua-tool` / `ua-headless` | default-tool or headless User-Agent (python-requests, Go-http-client, curl, wget, nuclei, sqlmap, ffuf, gobuster, nikto, ..., HeadlessChrome) | `AB_UA_MODE` | 30 / 20 | the UA contains a pattern (`AB_UA_TOOLS`, `AB_UA_HEADLESS` replace the lists) |
| `empty-ua` | no User-Agent at all | `AB_UA_MODE` | **403 in enforce** | the only hard block among the UA signals; tool UAs are scored, never blocked |

Mode semantics: `off` = ignored; `monitor` = evaluated, logged once per (cookie, signal) per `AB_DETECT_WINDOW` (30 min), counted in a *separate* "would-have" total (`monitor` / `would-revoke` log
lines show when the combination would have revoked); `enforce` = counts towards the threshold.  A tool UA also raises the **tier of new challenges** (score 30 = tier 1) in enforce mode, so scanners
pay more from the first request.

Signals fold: *tool UA (30) + zero beacons (30) = 60 < 80* stays allowed, adding a *burst (25) = 85* revokes (`DetectTest :: signals FOLD`).  Tune with `AB_*_POINTS` and `AB_REVOKE_SCORE`.

## Honeypots

* **Decoy paths** (`AB_HONEYPOT_PATHS`, default `/.env /.env.local /.env.production /.env.bak /.git /.aws /.ssh /backup.sql /dump.sql /internal-backup`).  They must **not exist** on your
  site (a real file at that path is never treated as a decoy).  Matching is by whole path segment on the canonical path: `/.git/logs/HEAD` hits, `/.gitignore` and `/environment` do not.
* **Route them to PHP.**  A missing static-looking path never reaches PHP by itself, so the web server sends decoys to `/__ab/honeypot.php`: Apache `RewriteRule ^/(…)(/|$) /__ab/honeypot.php [PT,L,NC]`,
  nginx `location ~* ^/(…)(/|$) { rewrite ^ /__ab/honeypot.php last; }` (in the shipped examples; a `.git`/`.env` deny rule elsewhere must come *after* it).
  `php scripts/ab-cli.php honeypot` prints the rules for your configured list.
* **robots.txt decoy.**  `php scripts/ab-cli.php honeypot` prints `Disallow:` lines for the decoys.  Well-behaved crawlers stay away; scrapers that mine `Disallow` lines for interesting paths do not.
* **Hidden link.**  `<a href="/internal-backup/" aria-hidden="true" tabindex="-1" rel="nofollow noindex" style="position:absolute;left:-10000px;…">` - off-screen, `aria-hidden` (screen readers skip it),
  `tabindex="-1"` (keyboard users never reach it).  Add it to your layout, or set `AB_HONEYPOT_INJECT=1` to have the gate insert it before `</body>` of HTML navigations.  Only a client that
  blindly harvests every `href` follows it.
* **A hit** (enforce): revoke the cookie id (also an *expired* one - the signature identifies it), penalise the prefix, block the address for `AB_HONEYPOT_BLOCK_TTL` (1 h; `AB_HONEYPOT_BLOCK_IP=0` revokes
  without blocking), write `honeypot` + `revoke` log lines.  The response is always a plain `404 Not Found.`; nothing tells the client it was a trap.  Monitor: the hit is logged, the 404 is the same, nothing else happens.

## Asset-ratio beacon

After a pass, HTML navigations carry `Link: </__ab/beacon.php?t=<signed token>>; rel=preload; as=image`.  A real browser fetches the 43-byte transparent GIF by itself, sending the pass cookie;
scrapers and scanners that only read HTML never do.  Many page loads with zero beacon loads for one cookie add `beacon-missing` points.

* **Signed, same-origin, no tracking.**  The token is `typ=bcn` (HMAC, HKDF sub-key `bcn`) and carries *no visitor data*.  It is bucketed per hour, so it is **byte-identical for every visitor** within the hour: CDN-cached
  pages and Cloudflare Early Hints can replay the header without cross-contaminating cookies.  The identity credited is the verified pass cookie sent with the image request.
* The response is never cached (`no-store`), always the same bytes (no oracle), never sets cookies.
* Honest limits: an agent that parses the `Link` header can fetch the image (that is what a real browser does anyway); the beacon catches HTTP-library clients (curl, ffuf, nuclei, sqlmap, requests), not real browsers.
  Possible false positives: text-mode browsers, clients that block images/preload, extreme privacy settings - which is why it ships in `monitor`, and why the consequence is a harder challenge (one solve), never a ban.
  Do not enable it for HTML that a CDN caches **per URL** without varying on the cookie, and consider turning Cloudflare *Early Hints* off for the protected zone.

## Velocity and 404 ratio

`velocity` counts gated requests per cookie in a sliding fixed window.  `ratio404` needs the final status of the response: the gate registers a shutdown function that records `http_response_code()` (the WordPress
plugin uses `is_404()`), so only PHP-served 404s are counted.  Both are cheap atomic counters (`PowState::bump`), bounded by TTL.

## Privacy

* Identity is the random cookie id; the decision log stores **only** reason codes, canonical paths and HMAC hashes (`ipp`, `cidh`) with a **daily-rotating** key, 7-day retention (`AB_LOG_RETENTION_DAYS`).
  No raw IPs, User-Agents, cookies, query strings or usernames (`DetectTest :: privacy`).
* Signals are logged once per (cookie, signal) per window so a flood cannot fill the log.
* No fingerprinting beyond what you opt into (`AB_TLS_BIND` uses keyed tags of a fingerprint your proxy already computed), no third-party requests; the beacon and honeypot are first-party.
* The "no tracking" promise holds: nothing here follows a person across sites or days (the cookie id is per pass, and expires with it).

Log events (`ev` / `why`): `honeypot`/`hit`, `revoke`/`honeypot`|`score:<signals>`|`rebind-flood`, `signal`/`velocity`|`beacon-missing`|`beacon-low`|`ratio404`|`ua-tool`|`ua-headless`
(enforce), `monitor`/the same codes plus `would-revoke`, `empty-ua`, `gate`/`ip-blocked`|`empty-ua`|`revoked`.

## Rollout

1. Leave everything in `monitor`; deploy the decoy routing; add the robots.txt lines and the hidden link.
2. Watch `ev:"monitor"` / `ev:"honeypot"` for a week: who would have been revoked?  Look for false positives (accessibility tools, text browsers, API clients on your pages).
3. Enforce one signal at a time, honeypot first (almost no false positives): `AB_HONEYPOT_MODE=enforce`, then `AB_UA_MODE`, `AB_VELOCITY_MODE`, `AB_RATIO404_MODE`, `AB_BEACON_MODE`.
4. Keep `AB_REVOKE_ACTION=tier3` (default): the worst case for a false positive is one 24-bit solve, not a lock-out.  Use `block` only for the honeypot.
5. Rollback: set the mode back to `monitor`/`off`; revocations expire by themselves (`AB_REVOKE_TTL`), or clear the state directory.

## What this does not do

It does not stop an agent that drives a real browser at human speed, fetches the beacon, avoids decoys and uses a normal User-Agent: that client looks like a person to every signal here, and the only remaining cost is the
PoW per identity and per sensitive action.  See `docs/SECURITY-FINDINGS.md` (residual risks).
