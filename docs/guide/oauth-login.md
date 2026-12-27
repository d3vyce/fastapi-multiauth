---
icon: lucide/log-in
---

# OAuth login flow

The other pages *check* a credential. The OAuth helpers *obtain* one: they handle the tricky parts of a "Log in with..." button (discovery, CSRF protection, PKCE, code exchange, ID token validation), while you keep the routes.

```bash
uv add "fastapi-multiauth[oauth,jwt]"
```

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Your app
    participant P as Provider
    B->>A: GET /oauth/login
    A-->>B: redirect to the provider
    B->>P: log in
    P-->>B: redirect to /oauth/callback
    B->>A: GET /oauth/callback?code&state
    A->>P: exchange the code
    P-->>A: tokens
    A-->>B: your session cookie
```

## 1. Redirect to the provider

```python
--8<-- "docs_src/recipes/oidc_sign_in.py:login"
```

The state, nonce and PKCE verifier are kept in the server session (Starlette's `SessionMiddleware`) until the user comes back.

## 2. Handle the callback

```python
--8<-- "docs_src/recipes/oidc_sign_in.py:callback"
```

- `oauth_decode_state` refuses a callback this browser did not start, and only allows relative `next` URLs by default.
- `oauth_validate_issuer` refuses a callback from another provider than the one the login started with. If you offer several, give each its own callback route.
- `oauth_validate_id_token` checks the ID token's signature, issuer, audience, `azp`, expiry and nonce. Never trust an ID token before that.
- When you also read the profile with `oauth_fetch_userinfo`, pass `expected_sub=claims["sub"]`: a profile fetched with a substituted access token is refused.
- Every helper raises a subclass of [`OAuthError`][fastapi_multiauth.oauth.OAuthError], so one `except` covers the whole callback.

The [OpenID Connect recipe](../recipes/oidc-sign-in.md) shows the full file.

!!! warning "The discovery URL is configuration"
    Never build it from request input.

## 3. Sign out from the provider

When a user signs out at the provider, it can tell your app so with a [back-channel logout](https://openid.net/specs/openid-connect-backchannel-1_0.html) request. Register the route's URL with the provider, and install `python-multipart` to read the form:

```python
--8<-- "docs_src/oauth_login/backchannel_logout.py"
```

- Call `sign_in` at the end of the callback. It keeps the `sid` of the ID token, the provider's own session id, next to your session.
- The sessions need a [server-side store](../recipes/sign-out-everywhere.md): the request comes from the provider, so there is no browser cookie to delete.
- `oauth_validate_logout_token` refuses any other token of the provider, such as an ID token.
