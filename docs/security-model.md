---
icon: lucide/shield-half
---

# Security model

What the library takes care of, and what stays with you. To report a vulnerability, see the [security policy](https://github.com/d3vyce/fastapi-multiauth/security/policy).

## What the library handles

- **Tampering**: cookies are signed (HMAC-SHA256), JWTs and ID tokens are verified, OAuth `state` is checked against CSRF.
- **Confusion between sources**: a cookie signed for one cookie name is never accepted under another, a token no `MultiAuth` source takes never falls back to the cookie sent alongside it, a JWKS-backed `JWTValidator` requires an `audience`, and a JWT whose `typ` or `token_use` claim marks it as an ID or refresh token is refused as not an access token. Providers that leave their ID tokens unmarked are told apart by `audience`, or by the `typ` header you ask `JWTValidator` for.
- **Downgrades**: OAuth, OIDC and JWKS URLs must be HTTPS, and `HS*` algorithms are refused against a provider's keys.
- **Cross-site requests**: a cookie source [refuses requests sent from another origin](guide/cookie-sessions.md#csrf) unless you pass `csrf=False`.
- **Stolen tokens**: a [DPoP](guide/jwt-and-oauth2.md#sender-constrained-tokens-dpop)-bound token is refused without a fresh proof signed by its key.
- **Forged webhooks**: [`HMACSignatureAuth`](guide/webhooks.md) checks the sender's signature over the raw body, and refuses an old timestamp when the sender sends one.
- **Replayed one-time codes**: [`totp_verify`][fastapi_multiauth.totp_verify] refuses a code from a time step already used, given the `last_step` you [stored atomically](recipes/two-factor.md).
- **Open redirects**: the post-login destination is checked, relative paths only by default.
- **Timing attacks**: secrets, tokens and signatures are compared in constant time.
- **Misconfiguration**: short secrets, plain-HTTP endpoints, scopes a validator cannot check, and cookie settings a browser would drop are refused loudly instead of being skipped.

## What stays with you

- **Your validator.** The library hands you a credential; deciding whether it is valid is your code.
- **Storage.** Hash passwords with argon2, scrypt or bcrypt. [`hash_token`][fastapi_multiauth.hash_token] (SHA-256) is for random tokens only.
- **HTTPS** for your own app, including its [key exchange](#quantum-computers).
- **TOTP secrets.** Encrypt them at rest: unlike a password, a TOTP secret cannot be stored as a hash. See the [two-factor recipe](recipes/two-factor.md).
- **Body size limits.** Cap request bodies at your proxy. A webhook source only limits its own with [`max_body_size`](guide/webhooks.md#body-size).
- **Rate limiting** on login, one-time code and token endpoints, with failed codes capped per account. Refusals are [logged](guide/logging.md) so you can act on them.
- **CSRF** on cookie-authenticated routes where you pass [`csrf=False`](guide/cookie-sessions.md#csrf). Either way, keep `GET` routes free of side effects.

## Good to know

- **Signed is not encrypted.** Anyone holding a cookie or a JWT can read its content. Never put a secret in it.
- **Signed cookies are not revocable on their own.** A stolen cookie stays valid until it expires. Turn on [`session_id=True`](guide/cookie-sessions.md#revocable-sessions) when you need to end a session.
- **ID tokens are untrusted until validated** with `oauth_validate_id_token`.
- **Introspection answers are cached.** A token revoked at the provider keeps working until its cached answer expires, `cache_ttl` seconds at most.
- **The discovery URL is configuration.** Never build it from request input.
- **Sources and validators can be shared across threads.** One instance can serve several threads, each with its own event loop, as on a free-threaded Python build. Requests on one loop share a provider fetch in flight; another loop makes its own. Your validators and `replay_check` run concurrently too, so keep them thread-safe.

## Quantum computers

A large enough quantum computer would break RSA and elliptic-curve cryptography. Hashes and HMACs only lose part of their margin, and the keys used here keep enough of it. Here is where that leaves each part of the library:

- **Not at risk**: signed cookies and webhook signatures (HMAC-SHA256), `JWTValidator(secret=...)` tokens (`HS*`), [`hash_token`][fastapi_multiauth.hash_token] (SHA-256), PKCE, generated tokens and secrets, and TOTP codes (HMAC over a 160-bit secret).
- **At risk once such a computer exists**: provider JWTs and ID tokens verified against a JWKS, and DPoP proofs. Their RSA, EC and EdDSA signatures could then be forged. Recorded traffic gives an attacker nothing today: a signature is only checked when the request arrives, and these tokens expire within minutes or hours. The fix is post-quantum signatures (ML-DSA), which needs your provider to sign with them and PyJWT to verify them. Once both do, list the algorithm in `algorithms=`; a JWKS key of the ML-DSA type (`"kty": "AKP"`) carries its own `alg`, so nothing has to be inferred.
- **Your TLS**: traffic recorded today can be decrypted later, so this is where to act first. Turn on hybrid post-quantum key exchange (`X25519MLKEM768`) where you terminate TLS. The library's own calls to your provider (discovery, JWKS, token exchange) go through httpx and your Python's OpenSSL, which offers that key exchange by default from OpenSSL 3.5.

## Status codes

| Status | Meaning |
| --- | --- |
| 401 | no credential, or an invalid one; carries a `WWW-Authenticate` challenge where the scheme has one |
| 401 `insufficient_user_authentication` | valid, but authenticated too long ago or too weakly ([step-up](guide/step-up.md)) |
| 403 | authenticated, but not allowed, or sent from another origin ([CSRF](guide/cookie-sessions.md#csrf)) |
| 413 | a signed webhook larger than its [`max_body_size`](guide/webhooks.md#body-size) |
| 503 | a provider's keys cannot be fetched and none are cached, or its introspection endpoint is down; clients should retry |
