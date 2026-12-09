# Per-request proof-of-work for sensitive actions

> pow-shield-php v3.0.0-main - Item 3.  Library: `__ab/lib/Action.php`, endpoint `__ab/action.php`, browser helper `__ab/action.js`,
> example `examples/login.php`.  The WordPress hooks (`authenticate`, `wp_login_failed`, `registration_errors`, `lostpassword_post`,
> `preprocess_comment` / `rest_pre_insert_comment`, `parse_request` for search) live in the pow-shield-wp plugin
> (`includes/class-pow-actions.php`) and use the same primitives; see "Embedding in another application" below.

The pass cookie proves "this client solved a PoW once".  An **action PoW** makes a client pay for *every* sensitive request
(login, registration, password reset, search, comment), so a stolen/shared pass cookie is not enough to brute-force, stuff credentials or spam.

```
 form page                    browser                         server
 ─────────                    ───────                         ──────
 <form data-pow-action>  ──►  on submit: POST /__ab/action.php ─► challenge  typ=act { act, ipb, cid, uah, ah, jti, bits, exp<=120s }
                              solve in a Web Worker (solver.js)
                              fill pow_token + pow_counter
                              submit the form            ──────► pow_action_verify():  signature, typ, expiry,
                                                                   action, IP prefix, UA, cookie id, account tag,
                                                                   consume jti (atomic, single use),
                                                                   re-compute the CURRENT difficulty, check the work
                                                                 then the app checks the password
                                                                 pow_action_record_failure()/_success()
```

## Binding

| Claim | Meaning |
|-------|---------|
| `act` | the action (`login`, `register`, ...): a login token cannot open the search form |
| `ipb` | HMAC tag of the client's network prefix (/24, /56): a token fetched from one network is useless from another |
| `cid` | id of the visitor's pass cookie (empty if none): another visitor's cookie, or no cookie, is refused |
| `uah` | hash of the User-Agent |
| `ah` | HMAC (HKDF sub-key `acct`) of the lower-cased, trimmed account name - **never the name itself**.  A challenge fetched for account A cannot be spent on account B |
| `jti` | 128-bit random id, consumed atomically on first presentation |
| `exp` | at most **120 s** after issue (`AB_ACTION_TTL` cannot raise it) |

## Difficulty

`bits = min(cap, 24, base + ipStep + accountStep + globalStep)` with `base = AB_ACTION_BITS_BASE` (default 18).

| failures | per address (`af-ip`, window `AB_ACTION_FAIL_WINDOW`=15 min) | per hashed account (`af-acct`) | globally per action (`af-glob`, 5 min) |
|---------:|:--:|:--:|:--:|
| 0 | +0 | +0 | +0 |
| 1 | +1 | +1 | |
| 2-3 | +1 / +2 (>=3) | +2 | |
| 4-6 | +2 / +3 (>=5) | +3 | |
| 7-9 | +3 | +5 | |
| >=10 | +5 | +5 | |
| >=20 / >=100 / >=500 | | | +1 / +2 / +3 |

* Every step doubles the work.  The cap is **24 bits** (hard; `AB_ACTION_BITS_MAX` can only lower it).
* IPv4 failures are counted per address, IPv6 per /64 (an attacker owns a whole /64).
* The difficulty is **re-evaluated when the solution is verified**: a cheap challenge fetched before a burst of failures is rejected as
  `insufficient` (and burned), and the app is told `retry_bits`.
* **Escalate, do not lock.**  There is no lock-out by default: a legitimate user with a bad day just solves a harder puzzle.  A temporary soft
  lock-out is **opt-in** (`AB_ACTION_LOCKOUT=1`, `AB_LOCKOUT_FAILS`, `AB_LOCKOUT_SECONDS`) and is reported with the same generic message.
* **No user enumeration.**  The app records a failure for existing *and* unknown accounts (see the example), counters are keyed by HMAC, so
  the difficulty progression and the error text are identical in both cases (`ActionTest :: difficulty RISES… look identical`).  A client can only learn that
  *somebody failed on that name recently*.

What it costs (this machine: Node/V8 solver ~1.9 MH/s; a mid-range phone is typically 3-8x slower - estimates, not measurements):

| bits | expected hashes | desktop | mid-range phone (est.) | when |
|-----:|----------------:|--------:|-----------------------:|------|
| 18 | 262 144 | ~0.14 s | ~0.4-1.1 s | normal login (base) |
| 20 | 1 048 576 | ~0.55 s | ~1.7-4.4 s | a few failures |
| 22 | 4 194 304 | ~2.2 s | ~7-18 s | sustained failures from one address/account |
| 24 | 16 777 216 | ~8.8 s | ~26-70 s | cap: only under real attack |

Tune for your audience: `AB_ACTION_BITS_BASE=16` (~4x cheaper) for slow devices, `AB_ACTION_BITS_MAX=22` if you never want more than a few
seconds on desktop.  `php tests/run.php` prints the measured table.

## API for non-WordPress PHP apps

```php
require_once '/var/www/site/__ab/lib/bootstrap.php';          // already loaded when the gate is prepended

// 1. form: hooks for action.js (fetches a FRESH challenge on submit, solves it in a Web Worker, fills the fields)
echo '<form method="post"' . pow_action_form_attrs('login', 'username') . '>';
echo pow_action_form_fields('login');                           // hidden pow_token / pow_counter, aria-live status, <script src=action.js>

// 2. handler: verify BEFORE touching the credentials
$pow = pow_action_verify('login', $_POST['pow_token'] ?? '', $_POST['pow_counter'] ?? '', $_POST['username'] ?? '');
if (!$pow['ok']) { http_response_code(403); exit($pow['message']); }   // ONE generic text for every reason

// 3. after the credential check
pow_action_record_failure('login', $username);   // wrong password OR unknown user - the same call
pow_action_record_success('login', $username);   // resets that account's counter
```

Lower level: `pow_action_challenge($action, $account = null)` (returns `token`, `bits`, `exp`) for API clients / SPAs, and the class `PowAction`
(`challenge`, `verify`, `bitsFor`, `recordFailure`, `recordSuccess`) if you have your own request object.  A complete working page is
`examples/login.php` (demo account alice / `correct horse battery staple`).

`pow_action_verify()` returns `['ok','reason','retry_bits','mode','message']`.  `reason` is for your logs (`missing`, `replay`, `pow`, `insufficient`,
`action-mismatch`, `ip-bind`, `ua-mismatch`, `cid-mismatch`, `account-mismatch`, `typ`, `sig`, `expired`, `locked`, ...); show only `message`.

## Configuration

| Variable | Default | Meaning |
|----------|---------|---------|
| `AB_ACTIONS` | `login,register,reset,search,comment` | actions that may get challenges |
| `AB_ACTION_MODE` | `monitor` | `off` / `monitor` (evaluate + log, never reject) / `enforce`; per action: `AB_ACTION_MODE_LOGIN`, `..._REGISTER`, ... |
| `AB_ACTION_BITS_BASE` | `18` | base difficulty (per action: `AB_ACTION_BITS_BASE_LOGIN`, ...) |
| `AB_ACTION_BITS_MAX` | `24` | cap (never above 24) |
| `AB_ACTION_TTL` | `120` | challenge lifetime, capped at 120 |
| `AB_ACTION_FAIL_WINDOW` | `900` | seconds a failure counts for the per-address / per-account steps |
| `AB_ACTION_LOCKOUT` | `0` | opt-in soft lock-out; `AB_LOCKOUT_FAILS` (10), `AB_LOCKOUT_SECONDS` (300) |
| `AB_ACTION_CHALLENGE_RATE` | `60` | challenges per minute per IP from `/__ab/action.php` |

Rollout: ship with the default `monitor`, watch the decision log (`ev:"action"`, reason codes such as `missing` mean "this request would have been
rejected"), then set `AB_ACTION_MODE_LOGIN=enforce`.

## Embedding in another application (WordPress and friends)

`action.js` is configured through attributes of its own `<script>` tag (no inline script needed, so a strict Content-Security-Policy keeps working):

| Attribute | Meaning |
|-----------|---------|
| `data-base` | directory of `action.php` / `solver.js` (default `/__ab`) |
| `data-endpoint` | challenge URL when it is not `<base>/action.php` |
| `data-solver` | Web Worker solver URL when it is not `<base>/solver.js` |
| `data-action-param` | name of the POST field that carries the action name (default `action`; WordPress's admin-ajax already uses `action` to pick its handler) |
| `data-forms` | JSON list `[{"selector":"#loginform","action":"login","account":"log","autosubmit":false}]` of forms that cannot carry `data-*` attributes (`window.PowActionForms` works too) |

Form attributes: `data-pow-action`, `data-pow-account` (name of the field that holds the account; **empty = bind no account**, which comment and search forms need because auto-detection would pick up an e-mail
field), `data-pow-autosubmit` (the script runs the check by itself once the page is ready: interstitial pages for GET requests that need work).

## Accessibility and privacy browsers

No image or audio puzzle, no timing the user must beat, no third party.  The only visible element is a `role="status" aria-live="polite"`
line ("Running a short security check…"); buttons are marked `aria-disabled` while the (sub-second to few-second) work runs.  Workers and the
main-thread fallback both work in LibreWolf / hardened Firefox (no WebCrypto needed; the solver is pure JS).  Without JavaScript the form cannot be
submitted in `enforce` mode - a `<noscript>` note says so.

## Abuse controls of the challenge endpoint

`POST` only, `Sec-Fetch-Site: cross-site` refused, unknown actions refused, per-IP rate limit, no state is created by issuing a challenge (so
requesting many challenges costs the attacker, not the server), and the username is only used to look up counters.
