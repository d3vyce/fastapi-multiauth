---
icon: lucide/layers
---

# Combining sources

## `MultiAuth`

[`MultiAuth`][fastapi_multiauth.MultiAuth] puts several sources on one route: browsers send a cookie, scripts send a token, both reach the same endpoints.

```python
--8<-- "docs_src/multiauth/multiauth.py"
```

Sources are tried **in order**, and the first one that finds a credential decides:

- If that credential is invalid, the request is refused. It does **not** fall through to the next source.
- A token no source takes, such as one without the expected prefix, is refused too: the cookie sent alongside it is never used instead.
- With no credential at all, the 401 lists every source's challenge.
- All sources appear in `/docs`.

Put the bearer source first: when a request carries both a token and a cookie, the token the client sent on purpose wins over the cookie the browser attached on its own.

## Knowing which source authenticated

Each source has its own validator, so let it say how the user signed in. Return the same type from each, with a field naming the source, and check it in the route:

```python
--8<-- "docs_src/multiauth/which_source.py"
```

Here only a browser session can delete the account: an API token gets a 403.

To protect several routes this way, put the check in a dependency. `authenticated()` tells whether a source authenticated the request, so the validators need no extra field:

```python
--8<-- "docs_src/multiauth/session_only.py"
```

To give each source its own request limit, see the [rate limiting recipe](../recipes/rate-limiting.md).

[CSRF protection](cookie-sessions.md#csrf) needs no such check. The cookie source applies it only when the cookie authenticated the request, so tokens on the same route are never affected.

## Optional authentication

`optional()` returns a copy that gives `None` instead of a 401 when the request has **no** credential. Use it for pages that work for everyone but show more to signed-in users:

```python
--8<-- "docs_src/multiauth/optional.py"
```

A credential that is present but invalid still gets a 401: `optional()` never turns a bad token into an anonymous visitor, one without the expected prefix included. To accept tokens of several prefixes on one route, combine the sources in a `MultiAuth` and make that optional. It works on single sources and on `MultiAuth`.

!!! warning
    `optional()` cannot be combined with [scopes](scopes.md) or [step-up](step-up.md) guards: an anonymous visitor can never satisfy them.
