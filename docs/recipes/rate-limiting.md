# Rate limiting

Scripts using an API key and people using a browser reach the same routes, but each gets its own limit. [`authenticated()`](../guide/multiauth.md#knowing-which-source-authenticated) tells which source was used:

```python
--8<-- "docs_src/recipes/rate_limiting.py"
```

- Each user has one counter per source, so a busy script never blocks its owner's browser.
- All of a user's API keys share a counter, so creating more keys does not raise the limit. To count per key, [leave its id on `request.state`](../guide/validators.md#reaching-the-request).
- Only authenticated requests are counted. Limit bad credentials by IP address, at your proxy for example, and logins with a [login lockout](login-lockout.md).
- The counter is kept simple: it lives in memory, and a burst across two windows can reach twice the limit. In production, replace `count_request()` with a library such as [`limits`](https://limits.readthedocs.io/), backed by Redis.
