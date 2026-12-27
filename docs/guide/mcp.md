---
icon: lucide/plug
---

# MCP servers

FastAPI dependencies do not run on [`app.mcp()`](https://fastapi.tiangolo.com/tutorial/mcp/) (FastAPI 0.169+), not even those set on the whole app. Protect the server with `auth=`, using the same source as your routes:

```python
--8<-- "docs_src/mcp/server.py"
```

A missing or invalid token gets a **401** before any tool is listed or called.

!!! warning
    Never use `Security(source)` on a tool parameter. FastMCP turns it into a tool argument, so the caller chooses who they are. Read the user with `TokenClaim` instead.

Three differences from routes:

- **Only bearer tokens work.** FastMCP does not pass cookies or API keys to the verifier.
- **Route scopes, `fresh()` and `stepped_up()` do not apply.** Check scopes with [FastMCP](https://gofastmcp.com/docs/servers/auth/authentication).
- **[`auth_surface()`](auditing.md) lists the server as unguarded**, even with `auth=`. See the [audit recipe](../recipes/audit-routes.md#mcp-servers).
