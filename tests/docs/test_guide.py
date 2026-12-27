import base64
import hashlib
import hmac
import importlib
import time
from pathlib import Path

import pytest
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from . import idp
from .browser import browser

HTTPS = "https://testserver"


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _client(module: str, **kwargs) -> TestClient:
    return browser(importlib.import_module(f"docs_src.{module}").app, **kwargs)


def test_quickstart():
    client = _client("quickstart", base_url=HTTPS)
    assert client.get("/me").status_code == 401
    assert (
        client.get("/me", headers=_bearer("user_alice-token")).json()["name"] == "alice"
    )
    assert client.get("/me", headers=_bearer("user_nope")).status_code == 401

    from docs_src.quickstart import session

    response = Response()
    session.set_cookie(response, "1")
    name, value = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)
    client.cookies.set(name, value)
    assert client.get("/me").json()["name"] == "alice"


def test_readme_quickstart_matches_docs_src():
    readme = Path("README.md").read_text()
    code = readme.split("## Quick start\n\n```python\n", 1)[1].split("```", 1)[0]
    assert code == Path("docs_src/quickstart.py").read_text()


def test_validators_contract():
    client = _client("validators.contract")
    assert client.get("/me", headers=_bearer("alice-token")).status_code == 200
    assert client.get("/me", headers=_bearer("bob-token")).status_code == 403
    response = client.get("/me", headers=_bearer("nope"))
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_validators_require():
    client = _client("validators.require")
    assert client.get("/me", headers=_bearer("bob-token")).status_code == 200
    assert client.get("/admin", headers=_bearer("bob-token")).status_code == 403
    assert client.get("/admin", headers=_bearer("alice-token")).status_code == 200


def test_validators_request():
    client = _client("validators.request")
    response = client.get("/me", headers=_bearer("alice-token"))
    assert response.json() == {"name": "alice", "token_id": 7}


def _adopt_cookie(client: TestClient, response: Response) -> None:
    name, cookie = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)
    client.cookies.set(name, cookie)


def _sign_in(client: TestClient, session, value: str) -> None:
    response = Response()
    session.set_cookie(response, value)
    _adopt_cookie(client, response)


def _sign_in_long_ago(client: TestClient, session, value: str, monkeypatch) -> None:
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() - 3600)
    _sign_in(client, session, value)
    monkeypatch.setattr(time, "time", real_time)


def test_bearer_issue():
    from docs_src.bearer_tokens.issue import session

    client = _client("bearer_tokens.issue", base_url=HTTPS)
    assert client.post("/tokens").status_code == 401
    _sign_in(client, session, "alice")
    token = client.post("/tokens").json()["token"]
    assert token.startswith("user_")
    assert client.get("/me", headers=_bearer(token)).json() == {"owner": "alice"}
    client.cookies.clear()
    assert client.post("/tokens", headers=_bearer(token)).status_code == 401


def test_bearer_checksum():
    from docs_src.bearer_tokens.checksum import TOKEN_HASHES, user_tokens
    from fastapi_multiauth import hash_token

    token = user_tokens.generate_token()
    TOKEN_HASHES[hash_token(token)] = "alice"
    client = _client("bearer_tokens.checksum")
    assert client.get("/me", headers=_bearer(token)).json() == {"owner": "alice"}
    typo = token[:-1] + ("a" if token[-1] != "a" else "b")
    assert client.get("/me", headers=_bearer(typo)).status_code == 401


def test_cookie_login():
    client = _client("cookie_sessions.login", base_url=HTTPS)
    bad = {"username": "alice", "password": "nope"}
    assert client.post("/login", json=bad).status_code == 401
    good = {"username": "alice", "password": "wonderland"}
    assert client.post("/login", json=good).status_code == 200
    assert client.get("/me").json() == {"id": "1", "name": "alice"}
    client.post("/logout")
    assert client.get("/me").status_code == 401
    unknown = {"username": "mallory", "password": ""}
    assert client.post("/login", json=unknown).status_code == 401


def test_cookie_revocable():
    from docs_src.cookie_sessions.revocable import start_session

    client = _client("cookie_sessions.revocable", base_url=HTTPS)
    response = Response()
    assert start_session(response, "1")
    name, value = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)
    client.cookies.set(name, value)
    cookies = dict(client.cookies)
    assert client.get("/me").status_code == 200
    client.post("/logout")
    client.cookies.update(cookies)
    assert client.get("/me").status_code == 401


def test_cookie_csrf():
    from docs_src.cookie_sessions.csrf import app, session

    client = TestClient(app, base_url=HTTPS)
    _sign_in(client, session, "1")
    body = {"email": "alice@wonderland.example"}
    for headers in [
        {"Sec-Fetch-Site": "same-origin"},
        {"Origin": "https://testserver"},
        {"Origin": "https://app.example.com"},
    ]:
        assert client.post("/me/email", json=body, headers=headers).status_code == 200
    for headers in [{"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://evil.example"}, {}]:
        assert client.post("/me/email", json=body, headers=headers).status_code == 403


def test_api_key_header():
    client = _client("api_keys.header")
    ok = client.get("/reports", headers={"X-API-Key": "key-for-reporting"})
    assert ok.json() == {"client": "reporting-service"}
    assert client.get("/reports").status_code == 401


def test_basic():
    client = _client("api_keys.basic")
    response = client.get("/metrics")
    assert response.headers["www-authenticate"] == 'Basic realm="metrics"'
    creds = base64.b64encode(b"prometheus:scraper-password").decode()
    response = client.get("/metrics", headers={"Authorization": f"Basic {creds}"})
    assert response.json() == {"scraped_by": "prometheus"}
    accented = base64.b64encode("prometheus:pässword".encode()).decode()
    response = client.get("/metrics", headers={"Authorization": f"Basic {accented}"})
    assert response.status_code == 401


def test_jwt_jwks(provider):
    client = _client("jwt.jwks")
    token = idp.sign(iss=idp.REALM, aud="my-api", sub="42")
    assert client.get("/me", headers=_bearer(token)).json() == {"sub": "42"}
    other = idp.sign(iss=idp.REALM, aud="another-app", sub="42")
    assert client.get("/me", headers=_bearer(other)).status_code == 401


def test_jwt_dpop(provider):
    client = _client("jwt.dpop")
    token = idp.sign(iss=idp.REALM, aud="my-api", sub="42", cnf={"jkt": idp.client_thumbprint()})
    elsewhere = idp.dpop_proof("GET", "http://testserver/me", token)
    headers = {"Authorization": f"DPoP {token}", "DPoP": elsewhere}
    assert client.get("/me", headers=headers).status_code == 401
    proof = idp.dpop_proof("GET", "https://api.example.com/me", token)
    headers = {"Authorization": f"DPoP {token}", "DPoP": proof}
    assert client.get("/me", headers=headers).json() == {"sub": "42"}
    assert client.get("/me", headers=headers).status_code == 401
    stolen = {"Authorization": f"Bearer {token}"}
    assert client.get("/me", headers=stolen).status_code == 401


def test_jwt_introspection(provider):
    route = provider.post(idp.INTROSPECTION_URL)
    route.respond(json={"active": True, "sub": "42", "aud": "my-api"})
    client = _client("jwt.introspection")
    assert client.get("/me", headers=_bearer("opaque")).json() == {"sub": "42"}
    assert client.get("/me", headers=_bearer("opaque")).json() == {"sub": "42"}
    assert route.call_count == 1
    route.respond(json={"active": False})
    assert client.get("/me", headers=_bearer("revoked")).status_code == 401


def test_jwt_oauth2_source(provider):
    client = _client("jwt.oauth2_source")
    scheme = client.get("/openapi.json").json()["components"]["securitySchemes"]
    flow = next(iter(scheme.values()))["flows"]["authorizationCode"]
    assert flow["scopes"] == {"invoices:read": "Read invoices"}
    assert flow["x-client-id"] == flow["x-scalar-client-id"] == "api-docs"
    docs = client.get("/docs").text
    assert '"clientId": "api-docs"' in docs
    assert '"usePkceWithAuthorizationCodeGrant": true' in docs
    granted = idp.sign(iss=idp.REALM, aud="my-api", sub="42", scope="invoices:read")
    assert client.get("/invoices", headers=_bearer(granted)).status_code == 200
    denied = idp.sign(iss=idp.REALM, aud="my-api", sub="42", scope="profile")
    assert client.get("/invoices", headers=_bearer(denied)).status_code == 403


def test_webhook_github():
    client = _client("webhooks.github")
    body = b'{"action": "opened", "number": 7}'
    digest = hmac.new(b"docs-test-webhook-secret", body, hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json"}
    signed = {**headers, "X-Hub-Signature-256": f"sha256={digest}"}
    response = client.post("/webhooks/github", content=body, headers=signed)
    assert response.json() == {"action": "opened"}
    forged = body.replace(b"7", b"8")
    assert client.post("/webhooks/github", content=forged, headers=signed).status_code == 401
    assert client.post("/webhooks/github", content=body, headers=headers).status_code == 401


def test_webhook_senders():
    client = _client("webhooks.senders")
    t = str(int(time.time()))
    event = b'{"type": "invoice.paid"}'
    signed = f"{t}.".encode() + event
    digest = hmac.new(b"whsec_docs-test-stripe-secret", signed, hashlib.sha256).hexdigest()
    headers = {"Stripe-Signature": f"t={t},v1={digest}"}
    response = client.post("/webhooks/stripe", content=event, headers=headers)
    assert response.json() == {"type": "invoice.paid"}
    old = {"Stripe-Signature": f"t={int(t) - 600},v1={digest}"}
    assert client.post("/webhooks/stripe", content=event, headers=old).status_code == 401

    form = b"command=%2Fdeploy&text=prod"
    signed = f"v0:{t}:".encode() + form
    digest = hmac.new(b"docs-test-slack-signing-secret", signed, hashlib.sha256).hexdigest()
    headers = {
        "X-Slack-Signature": f"v0={digest}",
        "X-Slack-Request-Timestamp": t,
        "Content-Type": "application/x-www-form-urlencoded",
    }
    response = client.post("/webhooks/slack", content=form, headers=headers)
    assert response.json() == {"command": "/deploy"}
    replayed = {**headers, "X-Slack-Request-Timestamp": str(int(t) + 1)}
    assert client.post("/webhooks/slack", content=form, headers=replayed).status_code == 401


def test_multiauth():
    client = _client("multiauth.multiauth", base_url=HTTPS)
    ok = client.get("/me", headers=_bearer("user_alice-token"))
    assert ok.json() == {"username": "alice"}
    response = client.get("/me")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_multiauth_which_source():
    client = _client("multiauth.which_source", base_url=HTTPS)
    token = _bearer("user_alice-token")
    assert client.get("/me", headers=token).json() == {"name": "alice", "via": "token"}
    assert client.delete("/me", headers=token).status_code == 403

    from docs_src.multiauth.which_source import session

    _sign_in(client, session, "alice")
    assert client.get("/me").json() == {"name": "alice", "via": "session"}
    assert client.delete("/me").json() == {"deleted": "alice"}
    cross_site = {"Sec-Fetch-Site": "cross-site"}
    assert client.delete("/me", headers=cross_site).status_code == 403


def test_multiauth_session_only():
    client = _client("multiauth.session_only", base_url=HTTPS)
    token = _bearer("user_alice-token")
    assert client.get("/me", headers=token).json() == {"name": "alice"}
    assert client.put("/me/password", headers=token).status_code == 403
    assert client.put("/me/password").status_code == 401

    from docs_src.multiauth.session_only import session

    _sign_in(client, session, "alice")
    assert client.put("/me/password").json() == {"changed": "alice"}
    assert client.put("/me/password", headers=token).status_code == 403


def test_optional():
    client = _client("multiauth.optional")
    assert client.get("/articles/a").json()["show_drafts"] is False
    editor = client.get("/articles/a", headers=_bearer("editor-token"))
    assert editor.json()["show_drafts"] is True
    assert client.get("/articles/a", headers=_bearer("bad")).status_code == 401


def test_scopes():
    client = _client("scopes.scopes")
    assert client.get("/posts", headers=_bearer("reader-token")).status_code == 200
    assert client.post("/posts", headers=_bearer("reader-token")).status_code == 403
    assert client.post("/posts", headers=_bearer("writer-token")).status_code == 200


def test_step_up_fresh(monkeypatch):
    client = _client("step_up.fresh", base_url=HTTPS)
    from docs_src.step_up.fresh import session

    _sign_in_long_ago(client, session, "alice:0", monkeypatch)

    body = {"password": "new-password"}
    stale = client.post("/me/password", json=body)
    assert stale.status_code == 401
    assert stale.json()["detail"] == "Insufficient user authentication"
    assert (
        client.post("/me/re-auth", json={"password": "wonderland"}).status_code == 200
    )
    other_device = _client("step_up.fresh", base_url=HTTPS)
    other_device.cookies.update(client.cookies)
    assert client.post("/me/password", json=body).status_code == 200
    assert other_device.post("/me/re-auth", json=body).status_code == 401
    assert client.post("/me/re-auth", json=body).status_code == 200


def test_step_up_conditional(monkeypatch):
    from docs_src.step_up.conditional import ROLES, SESSIONS, session

    monkeypatch.setitem(ROLES, "bob", "member")
    monkeypatch.setitem(SESSIONS, "alice", {"laptop", "phone"})
    client = _client("step_up.conditional", base_url=HTTPS)
    _sign_in_long_ago(client, session, "alice", monkeypatch)

    member = {"username": "bob", "role": "member"}
    admin = {"username": "bob", "role": "admin"}
    bob = _client("step_up.conditional", base_url=HTTPS)
    _sign_in(bob, session, "bob")
    assert bob.post("/users/role", json=admin).status_code == 403
    assert client.post("/users/role", json=member).status_code == 200
    assert client.post("/users/role", json=admin).status_code == 401
    assert client.delete("/me/sessions").status_code == 401
    assert "alice" in SESSIONS

    script = _client("step_up.conditional", base_url=HTTPS)
    assert script.post("/users/role", json=admin, headers=_bearer("deploy-token")).status_code == 200
    assert ROLES["bob"] == "admin"

    _sign_in(client, session, "alice")
    assert client.delete("/me/sessions").status_code == 200
    assert "alice" not in SESSIONS


def test_step_up_acr(provider):
    client = _client("step_up.stepped_up")
    weak = idp.sign(iss=idp.REALM, aud="my-api", sub="42", acr="urn:password")
    response = client.post("/payouts", headers=_bearer(weak))
    assert response.status_code == 401
    assert 'acr_values="urn:mfa"' in response.headers["www-authenticate"]
    strong = idp.sign(iss=idp.REALM, aud="my-api", sub="42", acr="urn:mfa")
    assert client.post("/payouts", headers=_bearer(strong)).status_code == 200


def test_step_up_second_factor():
    from docs_src.step_up.second_factor import sign_in

    client = _client("step_up.second_factor", base_url=HTTPS)
    response = Response()
    sign_in(response, "alice")
    _adopt_cookie(client, response)

    weak = client.post("/payouts")
    assert weak.status_code == 401
    assert weak.json()["detail"] == "Insufficient user authentication"
    assert client.post("/login/otp", json={"code": "000000"}).status_code == 401
    assert client.post("/login/otp", json={"code": "123456"}).status_code == 200
    assert client.post("/payouts").json() == {"approved_by": "alice"}


def test_websocket():
    from docs_src.websockets.ws import app, session

    response = Response()
    session.set_cookie(response, "alice")
    cookie = response.headers["set-cookie"].split(";", 1)[0]
    client = TestClient(app)
    same_origin = {"cookie": cookie, "origin": "https://app.example.com"}
    with client.websocket_connect("/ws", headers=same_origin) as ws:
        assert ws.receive_json() == {"hello": "alice"}
    for headers in [{"cookie": cookie, "origin": "https://evil.example"}, {"cookie": cookie}]:
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect("/ws", headers=headers),
        ):
            pass
    with pytest.raises(WebSocketDisconnect), client.websocket_connect("/ws"):
        pass


def test_mcp():
    pytest.importorskip("fastapi._mcp")
    from docs_src.mcp.server import app

    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "whoami", "arguments": {}},
    }
    accept = {"Accept": "application/json, text/event-stream"}
    alice = _bearer("user_alice-token")
    with TestClient(app, base_url="http://localhost") as client:
        assert client.get("/me", headers=alice).json() == {"username": "alice"}
        assert "alice" in client.post("/mcp", json=call, headers=accept | alice).text
        for headers in ({}, _bearer("user_nope"), _bearer("alice-token")):
            response = client.post("/mcp", json=call, headers=accept | headers)
            assert response.status_code == 401


def test_custom_source():
    client = _client("custom_sources.client_cert", client=("10.0.0.1", 50000))
    ok = client.get("/invoices", headers={"X-Client-Cert": "ab:cd:ef"})
    assert ok.json() == {"client": "billing-service"}
    assert client.get("/invoices").status_code == 401
    direct = _client("custom_sources.client_cert")
    spoofed = direct.get("/invoices", headers={"X-Client-Cert": "ab:cd:ef"})
    assert spoofed.status_code == 401
    schemes = client.get("/openapi.json").json()["components"]["securitySchemes"]
    assert "ClientCert" in schemes


def test_auditing(capsys):
    from docs_src.auditing.surface import print_surface
    from docs_src.quickstart import app

    print_surface(app)
    assert "/me" in capsys.readouterr().out


@pytest.mark.skipif(not hasattr(FastAPI, "frontend"), reason="needs app.frontend()")
def test_auditing_frontend(tmp_path, monkeypatch):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.html").write_text("admin")
    monkeypatch.chdir(tmp_path)
    client = _client("auditing.frontend", base_url=HTTPS)
    assert client.get("/admin/").status_code == 401

    from docs_src.auditing.frontend import session

    _sign_in(client, session, "alice")
    assert client.get("/admin/").text == "admin"


def test_testing_page():
    from docs_src.testing import test_main

    test_main.test_admin_with_override()
    test_main.test_admin_requires_a_token()
    test_main.test_login_then_me()


def test_backchannel_logout(provider):
    pytest.importorskip("python_multipart")
    from docs_src.oauth_login.backchannel_logout import CLIENT_ID, app, sign_in

    def signed_in(sub: str, sid: str) -> TestClient:
        response = Response()
        sign_in(response, {"sub": sub, "sid": sid})
        name, value = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)
        client = _client("oauth_login.backchannel_logout", base_url=HTTPS)
        client.cookies.set(name, value)
        return client

    def logout(**claims: object):
        event = "http://schemas.openid.net/event/backchannel-logout"
        base = {"iss": idp.ISSUER, "aud": CLIENT_ID, "jti": "1", "events": {event: {}}}
        data = {"logout_token": idp.sign(**{**base, **claims})}
        return TestClient(app).post("/oauth/backchannel-logout", data=data)

    def statuses() -> list[int]:
        return [client.get("/me").status_code for client in (laptop, phone, other)]

    laptop, phone, other = signed_in("1", "a"), signed_in("1", "b"), signed_in("2", "c")
    refused = logout(sub="1", nonce="n")
    assert refused.status_code == 400
    assert refused.headers["cache-control"] == "no-store"
    assert statuses() == [200, 200, 200]

    done = logout(sub="1", sid="a")
    assert done.status_code == 200
    assert done.headers["cache-control"] == "no-store"
    assert statuses() == [401, 200, 200]
    assert logout(sub="1").status_code == 200
    assert statuses() == [401, 401, 200]


def test_every_example_is_shown_in_the_docs():
    pages = "".join(p.read_text() for p in Path("docs").rglob("*.md"))
    examples = [
        p.as_posix() for p in Path("docs_src").rglob("*.py") if p.name != "__init__.py"
    ]
    assert "--8 <" not in pages, "a snippet include line was reformatted"
    unused = [e for e in examples if f'--8<-- "{e}' not in pages]
    assert not unused, unused
