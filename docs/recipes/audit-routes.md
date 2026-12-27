# Audit your routes

A test that fails when a route can be reached without a credential, hidden routes included:

```python
--8<-- "docs_src/recipes/test_audit_routes.py"
```

When someone adds a route and forgets to protect it, CI fails until the route gets a guard or is added to `PUBLIC` on purpose. See [Auditing](../guide/auditing.md) for what `auth_surface` reports.

## MCP servers

`auth_surface` reports an [MCP server](../guide/mcp.md) as unguarded even with `auth=`. Add its path to `PUBLIC`, and test that it refuses a request without a token:

```python
--8<-- "docs_src/recipes/test_audit_mcp.py"
```
