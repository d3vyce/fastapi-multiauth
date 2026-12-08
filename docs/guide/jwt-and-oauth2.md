---
icon: lucide/braces
---

# JWT and OAuth 2.0

When an identity provider issues the tokens (Keycloak, Auth0, Entra ID, Authentik...), you do not write the validator: [`JWTValidator`][fastapi_multiauth.JWTValidator] checks them for you.

```bash
uv add "fastapi-multiauth[jwt]"
```

## Validate provider tokens

```python
--8<-- "docs_src/jwt/jwks.py"
```

The validator fetches the provider's public keys (the JWKS) and checks the signature, expiry, audience and issuer. Keys are cached for an hour and refreshed when the provider rotates them; if the provider is down, the cached keys keep working.

!!! warning "`audience` is required"
    A provider signs the tokens of **all** its applications with the same keys. Without an audience check, a token issued for another app would be accepted here. Use `audience=JWTValidator.ANY_AUDIENCE` only if you really mean it.

    Pass your API's own identifier, not the client id of a front-end: the ID tokens the provider hands that front-end carry its client id as `aud`, and an ID token is not an access token. The validator refuses a token whose `typ` or `token_use` claim marks it as an ID or refresh token; with a provider issuing [RFC 9068](https://datatracker.ietf.org/doc/html/rfc9068) access tokens, `typ="at+jwt"` refuses everything else.

By default the route receives the token's claims. Pass `claims_to_identity=` to turn them into your own user object. For tokens you sign yourself, use `JWTValidator(secret=...)` instead of `jwks_url`.

## Sender-constrained tokens (DPoP)

Whoever holds a bearer token can use it. A [DPoP](https://datatracker.ietf.org/doc/html/rfc9449)-bound token only works with the private key the client proved when it got the token. Keycloak, Auth0, Okta and others issue them; [`HTTPDPoPAuth`][fastapi_multiauth.HTTPDPoPAuth] checks them:

```python
--8<-- "docs_src/jwt/dpop.py"
```

The client sends `Authorization: DPoP <token>` and a `DPoP` header: a short JWT signed with its key, naming the method and URL of this request and the hash of the token. The source checks that proof, passes the token to your validator, then checks the token's `cnf.jkt` claim names the key that signed the proof. A stolen token is useless without the key, and a proof cannot be moved to another URL or token.

A proof stays valid for `proof_max_age` (60 seconds). `replay_check` records each proof's `jti` so it cannot be sent twice. Make it atomic across your workers, e.g. Redis `SET NX` with the expiry it receives. Pass `HTTPDPoPAuth.NO_REPLAY_CHECK` to skip it knowingly.

!!! note "Bound tokens are refused as Bearer"
    A stolen bound token sent as `Bearer` would skip the proof, so `HTTPBearerAuth` and the OAuth 2.0 sources refuse an identity carrying `cnf.jkt`. This also holds with `claims_to_identity`: `JWTValidator` and `IntrospectionValidator` report the binding of the claims they verified. With your own validator, keep `cnf` in the identity or refuse bound tokens there. Pass `allow_dpop_bound=True` to accept them anyway.

Pass `public_origin="https://api.example.com"`, the scheme and host clients call. Without it the URL is read from the request, `Host` header included: behind a proxy that changes either, every proof is refused, and on a server answering any `Host`, a proof signed for another service accepting the same token would pass here. With `claims_to_identity`, pass `jkt=` to read the thumbprint from your identity.

## Opaque tokens

Some providers issue opaque tokens instead of JWTs, or let you choose them because they can be revoked. [`IntrospectionValidator`][fastapi_multiauth.IntrospectionValidator] asks the provider's [introspection endpoint](https://datatracker.ietf.org/doc/html/rfc7662) whether each token is still active:

```python
--8<-- "docs_src/jwt/introspection.py"
```

The route receives the provider's answer, which carries the same fields as JWT claims (`sub`, `scope`, `exp`...), so scopes, `fresh()` and `stepped_up()` work the same way. No extra is needed. Answers describing a refresh or ID token (Keycloak's `typ`, Ory Hydra's `token_use`) are refused.

Active answers are cached for `cache_ttl` seconds (60 by default), never past the token's `exp`. A revoked token therefore keeps working for up to a minute; set `cache_ttl=0` to ask on every request. Inactive answers are not cached, so a client sending junk tokens costs one request to the provider each: rate-limit the routes. If the provider is down, requests get a 503.

!!! warning "`audience` is required here too"
    The provider answers for the tokens of all its applications. Many providers leave `aud` out of the answer, and then every token is refused: check what yours returns, and use `audience=IntrospectionValidator.ANY_AUDIENCE` if it has no `aud` to check.

## A real Authorize button

With `HTTPBearerAuth`, `/docs` only shows a token box. The OAuth 2.0 sources also describe the login flow and its scopes, so `/docs` can log in for real:

```python
--8<-- "docs_src/jwt/oauth2_source.py"
```

Route scopes are checked against the token's `scope` claim; a missing scope gets a 403. Also available: [`OAuth2PasswordBearerAuth`][fastapi_multiauth.OAuth2PasswordBearerAuth] and [`OpenIdConnectAuth`][fastapi_multiauth.OpenIdConnectAuth].

`client_id` is the client `/docs` logs in as, so nobody has to type it in the Authorize dialog. Swagger UI, FastAPI's `/docs`, only reads it from the app's settings: [`swagger_ui_init_oauth()`][fastapi_multiauth.OAuth2AuthorizationCodeBearerAuth.swagger_ui_init_oauth] returns them, with PKCE turned on. The source also publishes it on each OpenAPI flow for the other docs UIs: `x-client-id` for [RapiDoc](https://rapidocweb.com) and `x-scalar-client-id` for [Scalar](https://scalar.com), with `x-pkce-only` and `x-usePkce` turning PKCE on for the authorization-code flow. An OpenID Connect scheme has no flow in OpenAPI, so with `OpenIdConnectAuth` only Swagger UI gets the client id.

!!! warning "Register a public client"
    Everyone who opens `/docs` sees this client id, and the page runs in their browser: register it at the provider as a public client with PKCE, without a secret, and with only the redirect URIs of the docs pages you serve, such as `https://<your-api>/docs/oauth2-redirect` for Swagger UI. Swagger UI takes a single client per app.

!!! note
    This library validates JWTs, it never issues them. To issue your own, look at [AuthX](https://github.com/yezz123/authx).
