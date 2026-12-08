# `__ab/ext/` - optional extensions

Every `*.php` file placed directly in this directory is `require_once`d by `lib/bootstrap.php`.
The shipped repository contains no extension: nothing here is needed to run pow-shield.

## Post-quantum signatures (ML-DSA-65, FIPS 204)

Tokens and cookies use HMAC-SHA-256 with HKDF sub-keys today (symmetric, 256-bit keys: Grover leaves
~128-bit security, which is acceptable).  The `PowSigner` interface lets you add a lattice signature
without touching the gate - **only if you actually have an ML-DSA-65 implementation**
(a PHP extension such as liboqs bindings, or a vetted library).  pow-shield ships none and does not
depend on one.

```php
<?php
// __ab/ext/mldsa65.php  (example skeleton - you must supply the primitive)
declare(strict_types=1);

final class MlDsa65Signer implements PowSigner
{
    public function alg(): string { return 'ML-DSA-65'; }
    public function isAvailable(): bool { return extension_loaded('oqs'); }          // your detection
    public function sign(string $typ, string $kid, string $signingInput): ?string { /* ... */ }
    public function verify(string $typ, string $kid, string $signingInput, string $signature): bool { /* ... */ }
}
PowSigners::register(new MlDsa65Signer());
```

Then opt in explicitly (an unlisted algorithm is always rejected):

```
AB_ALLOWED_ALGS=HS256,ML-DSA-65     # verification accepts both during a migration
AB_SIGN_ALG=ML-DSA-65               # new tokens use it
```

Notes: the signing input is `"v3." || base64url(payload)`; `typ` selects the key/domain.  `alg` values
`none`, empty and anything not allowlisted+registered+available are rejected.  ML-DSA signatures are
~3.3 KB, far above cookie limits (4 KB for the whole header set) - use it for server-held tokens, or
keep cookies on HS256.
