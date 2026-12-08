# Post-quantum TLS key exchange (documentation only - no code in pow-shield)

pow-shield's own tokens and cookies are **symmetric** (HMAC-SHA-256 with 256-bit keys, HKDF sub-keys): Grover's
algorithm leaves ~128-bit security, which is acceptable, and nothing in the token scheme uses RSA, ECDSA or DH.  The part of
a deployment that *is* exposed to "harvest now, decrypt later" is the TLS key exchange in front of it.  This page shows how to turn
on the hybrid post-quantum group **X25519MLKEM768** (X25519 + ML-KEM-768, FIPS 203) on the web server and on Cloudflare.

* It is a TLS 1.3 feature (also used by HTTP/3).  TLS 1.2 clients keep using classical key exchange.
* The hybrid is additive: if ML-KEM were broken, X25519 still protects the session, and vice versa.
* Certificates/authentication (RSA/ECDSA) are a separate topic (ML-DSA, FIPS 204); this page is only about key exchange.
* Quantum computers cannot detect bots; this is hardening of the transport, not a bot-detection feature.

## Apache httpd (OpenSSL 3.5 or newer)

OpenSSL 3.5.0 ships ML-KEM and enables the `X25519MLKEM768` hybrid in its default TLS 1.3 group list, so httpd built against
OpenSSL >= 3.5 usually offers it without any change.  To make it explicit and to pin the preference order:

```apache
SSLProtocol -all +TLSv1.3 +TLSv1.2
# "Groups" is the SSL_CONF name in OpenSSL 3.x ("Curves" is the older spelling of the same command)
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1
```

Check which OpenSSL httpd runs against (`apachectl -V` / `ldd $(which apache2)`; `openssl version` must say 3.5.0 or later), reload, then verify
with a client that supports the group:

```bash
openssl s_client -connect example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -i "negotiated tls1.3 group"
# expected:  Negotiated TLS1.3 group: X25519MLKEM768
```

## nginx (OpenSSL 3.5 or newer)

nginx uses the OpenSSL it was built/linked with (`nginx -V` prints "built with OpenSSL ..."):

```nginx
ssl_protocols       TLSv1.2 TLSv1.3;
ssl_ecdh_curve      X25519MLKEM768:X25519:prime256v1:secp384r1;
```

(`nginx/sites-available/example.com.conf.example` carries this line commented out.)  Verify with the same `openssl s_client` command.

## Cloudflare

* **Visitor -> Cloudflare:** hybrid post-quantum key agreement (`X25519MLKEM768`) is supported on Cloudflare's edge for TLS 1.3 / HTTP/3 and is
  used automatically by browsers that offer it (Chromium 131+, Firefox, Safari); there is nothing to switch on.  Cloudflare Radar's
  browser check shows whether *your* browser negotiates it.
* **Cloudflare -> your origin:** the zone setting *Automatic key exchange* (SSL/TLS) is on by default.  It learns which key agreements
  the origin prefers and uses `X25519MLKEM768` when the origin supports it.  To get it, make the origin offer the group (Apache/nginx
  sections above).  Check the origin directly:

  ```bash
  openssl s_client -connect ORIGIN_IP:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -i "negotiated tls1.3 group"
  ```
* Do **not** set the "post-quantum hybrid compliance requirement" unless every origin supports it: Cloudflare answers 525 for origins that do
  not.  Keep *Automatic key exchange* (the default) for compatibility.
* The larger ClientHello (ML-KEM key share) can be split over two packets; old middleboxes/load balancers in front of the origin occasionally
  mishandle that.  Test before enabling on the origin side.
* Cloudflare Tunnel (`cloudflared`) also uses post-quantum key agreement towards Cloudflare's network.

Reference: Cloudflare docs, *SSL/TLS -> Post-quantum cryptography* (`/ssl/post-quantum-cryptography/`, "PQC support" and "PQC to your origin").
