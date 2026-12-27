from fastapi.testclient import TestClient

from ..mcp.server import app


def test_mcp_requires_a_token():
    client = TestClient(app, base_url="http://localhost")
    assert client.post("/mcp").status_code == 401
