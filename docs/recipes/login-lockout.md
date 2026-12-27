# Login lockout

Locking an account after a few wrong passwords stops guessing, but lets anyone lock someone else out. [`DeviceCookie`][fastapi_multiauth.DeviceCookie] marks the browsers that already signed in, so their attempts are counted apart from everyone else's:

```python
--8<-- "docs_src/recipes/login_lockout.py"
```

- Strangers share one counter per account. A known browser has its own, and still needs the password.
- `binding` is signed but never sent. Here it is the password hash, so changing the password makes every browser a stranger again. Call `device.set_cookie()` after a password reset too.
- Attempts are counted **before** the password is checked, so parallel guesses cannot slip past the limit.
- Count under the username as stored, not as typed, or `Alice` and `alice` get separate counters.
- Keep the counters in a store your workers share, such as Redis, with an expiry.
