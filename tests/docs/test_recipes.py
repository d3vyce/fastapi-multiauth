import time
from urllib.parse import parse_qs, urlsplit

import pyotp
import pytest
from fastapi import Request
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from . import idp
from .browser import browser

HTTPS = "https://testserver"


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_sessions_and_tokens():
    from docs_src.recipes.sessions_and_tokens import app

    client = browser(app, base_url=HTTPS)
    token = client.get("/me", headers=_bearer("user_alice-script-token"))
    assert token.json() == {"name": "alice"}
    assert client.get("/me").status_code == 401
    client.post("/login", json={"username": "alice", "password": "wonderland"})
    assert client.get("/me").json() == {"name": "alice"}


def test_personal_access_tokens():
    from docs_src.recipes.personal_access_tokens import app, session

    client = browser(app, base_url=HTTPS)
    from fastapi import Response

    response = Response()
    session.set_cookie(response, "alice")
    name, value = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)
    client.cookies.set(name, value)

    created = client.post("/tokens", params={"name": "ci"}).json()
    assert client.get("/whoami", headers=_bearer(created["token"])).json() == {
        "owner": "alice"
    }
    assert client.get("/tokens").json() == [{"id": created["id"], "name": "ci"}]
    client.delete(f"/tokens/{created['id']}")
    assert client.get("/whoami", headers=_bearer(created["token"])).status_code == 401

    first, kept = (client.post("/tokens", params={"name": n}).json() for n in "ab")
    client.delete(f"/tokens/{first['id']}")
    assert client.post("/tokens", params={"name": "c"}).json()["id"] != kept["id"]
    assert client.get("/whoami", headers=_bearer(kept["token"])).status_code == 200


def test_role_gated_routes():
    from fastapi import Response

    from docs_src.recipes.role_gated_routes import app, session

    def login(username: str) -> TestClient:
        client = browser(app, base_url=HTTPS)
        response = Response()
        session.set_cookie(response, username)
        name, value = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)
        client.cookies.set(name, value)
        return client

    assert login("bob").get("/admin/stats").status_code == 403
    assert login("alice").get("/admin/stats").status_code == 200


def test_sign_out_everywhere():
    from docs_src.recipes.sign_out_everywhere import app

    laptop = browser(app, base_url=HTTPS, headers={"user-agent": "laptop"})
    phone = browser(app, base_url=HTTPS, headers={"user-agent": "phone"})
    assert laptop.post("/login", params={"username": "alice"}).status_code == 422
    wrong = {"username": "alice", "password": "nope"}
    assert laptop.post("/login", json=wrong).status_code == 401
    good = {"username": "alice", "password": "wonderland"}
    laptop.post("/login", json=good)
    phone.post("/login", json=good)

    sessions = laptop.get("/sessions").json()
    assert {"device": "laptop", "current": True} in sessions
    assert {"device": "phone", "current": False} in sessions

    laptop.post("/sessions/revoke-others")
    assert phone.get("/sessions").status_code == 401
    assert laptop.get("/sessions").status_code == 200
    laptop.post("/logout")
    assert laptop.get("/sessions").status_code == 401


def test_oidc_sign_in(provider):
    from docs_src.recipes.oidc_sign_in import CLIENT_ID, app

    client = browser(app, base_url="https://app.example.com", follow_redirects=False)
    login = client.get("/oauth/login", params={"next": "/dashboard"})
    query = parse_qs(urlsplit(login.headers["location"]).query)
    assert query["code_challenge_method"] == ["S256"]

    id_token = idp.sign(
        iss=idp.ISSUER, aud=CLIENT_ID, sub="42", nonce=query["nonce"][0]
    )
    provider.post(idp.TOKEN_URL).respond(
        json={"access_token": "at", "token_type": "Bearer", "id_token": id_token}
    )
    callback = client.get(
        "/oauth/callback", params={"code": "abc", "state": query["state"][0]}
    )
    assert callback.status_code == 303
    assert callback.headers["location"] == "/dashboard"
    assert client.get("/me").json() == {"user_id": "1"}


def test_oidc_sign_in_refuses_forged_state(provider):
    from docs_src.recipes.oidc_sign_in import app

    client = browser(app, base_url="https://app.example.com", follow_redirects=False)
    client.get("/oauth/login")
    forged = client.get("/oauth/callback", params={"code": "abc", "state": "forged"})
    assert forged.headers["location"] == "/login?error=oauth"


def test_oidc_sign_in_refuses_another_issuer(provider):
    from docs_src.recipes.oidc_sign_in import app

    client = browser(app, base_url="https://app.example.com", follow_redirects=False)
    login = client.get("/oauth/login")
    state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
    params = {"code": "abc", "state": state, "iss": "https://evil.example.com"}
    callback = client.get("/oauth/callback", params=params)
    assert callback.headers["location"] == "/login?error=oauth"
    assert not any(str(call.request.url) == idp.TOKEN_URL for call in provider.calls)


def test_websocket_tickets():
    from fastapi import Response

    from docs_src.recipes.websocket_tickets import app, session

    client = browser(app, base_url=HTTPS)
    response = Response()
    session.set_cookie(response, "alice")
    name, value = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)
    client.cookies.set(name, value)
    ticket = client.post("/ws-ticket").json()["ticket"]

    with client.websocket_connect(f"/ws?ticket={ticket}") as ws:
        assert ws.receive_json() == {"hello": "alice"}
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(f"/ws?ticket={ticket}"),
    ):
        pass


def test_two_factor(monkeypatch):
    from docs_src.recipes.two_factor import app, session

    def amr(client: TestClient) -> tuple[str, ...] | None:
        cookie = f"__Host-session={client.cookies['__Host-session']}".encode()
        return session.amr_of(
            Request({"type": "http", "headers": [(b"cookie", cookie)]})
        )

    now = [int(time.time())]
    monkeypatch.setattr(time, "time", lambda: now[0])
    good = {"username": "alice", "password": "wonderland"}

    laptop = browser(app, base_url=HTTPS)
    assert laptop.post("/login", json=good).json() == {"mfa_required": False}
    assert laptop.post("/payouts").status_code == 401
    authenticator = pyotp.parse_uri(laptop.post("/2fa/enroll").json()["uri"])
    assert isinstance(authenticator, pyotp.TOTP)
    assert laptop.post("/2fa/confirm", json={"code": "000000"}).status_code == 400
    confirmed = laptop.post("/2fa/confirm", json={"code": authenticator.at(now[0])})
    recovery_codes = confirmed.json()["recovery_codes"]
    assert len(recovery_codes) == 10
    assert laptop.post("/payouts").json() == {"approved_by": "alice"}

    phone = browser(app, base_url=HTTPS)
    assert phone.post("/login", json=good).json() == {"mfa_required": True}
    pending = phone.cookies["__Host-mfa-pending"]
    assert phone.post("/payouts").status_code == 401
    assert phone.post("/2fa/confirm", json={"code": "000000"}).status_code == 401
    forged = browser(app, base_url=HTTPS)
    forged.cookies.set("__Host-session", pending)
    assert forged.post("/2fa/confirm", json={"code": "000000"}).status_code == 401

    replay = {"code": authenticator.at(now[0])}
    assert phone.post("/login/verify", json=replay).status_code == 401
    now[0] += 30
    fresh_code = {"code": authenticator.at(now[0])}
    assert phone.post("/login/verify", json=fresh_code).json() == {
        "recovery_codes_left": 10
    }
    assert "__Host-mfa-pending" not in phone.cookies
    assert amr(phone) == ("pwd", "otp")
    assert phone.post("/payouts").json() == {"approved_by": "alice"}
    assert phone.post("/login/verify", json=fresh_code).status_code == 401

    tablet = browser(app, base_url=HTTPS)
    tablet.post("/login", json=good)
    used = {"code": recovery_codes[0].upper()}
    assert tablet.post("/login/verify", json=used).json() == {
        "recovery_codes_left": 9
    }
    assert amr(tablet) == ("pwd", "mfa")
    assert tablet.post("/payouts").status_code == 200
    tablet.post("/login", json=good)
    assert tablet.post("/login/verify", json=used).status_code == 401

    for _ in range(4):
        assert tablet.post("/login/verify", json={"code": "000000"}).status_code == 401
    now[0] += 30
    locked = {"code": authenticator.at(now[0])}
    assert tablet.post("/login/verify", json=locked).status_code == 429
    now[0] += 900
    tablet.post("/login", json=good)
    unlocked = {"code": authenticator.at(now[0])}
    assert tablet.post("/login/verify", json=unlocked).status_code == 200

    assert tablet.post("/2fa/disable").json() == {"ok": True}
    assert phone.post("/login", json=good).json() == {"mfa_required": False}


def test_two_factor_enrolment_cannot_be_guessed(monkeypatch):
    from docs_src.recipes import two_factor

    account = two_factor.Account(password=two_factor.hash_password("builder"))
    monkeypatch.setitem(two_factor.ACCOUNTS, "bob", account)
    now = [int(time.time())]
    monkeypatch.setattr(time, "time", lambda: now[0])
    good = {"username": "bob", "password": "builder"}
    client = browser(two_factor.app, base_url=HTTPS)

    def enroll() -> pyotp.TOTP:
        client.post("/login", json=good)
        authenticator = pyotp.parse_uri(client.post("/2fa/enroll").json()["uri"])
        assert isinstance(authenticator, pyotp.TOTP)
        return authenticator

    def confirm(code: str) -> int:
        return client.post("/2fa/confirm", json={"code": code}).status_code

    authenticator = enroll()
    now[0] += 301
    assert confirm(authenticator.at(now[0])) == 401

    now[0] += 300
    client.post("/login", json=good)
    assert confirm(authenticator.at(now[0])) == 400

    authenticator = enroll()
    for _ in range(5):
        assert confirm("not a code") == 400
    assert confirm(authenticator.at(now[0])) == 400

    assert confirm(enroll().at(now[0])) == 200


def test_login_lockout():
    from docs_src.recipes.login_lockout import ATTEMPTS, MAX_ATTEMPTS, app

    def attempt(client: TestClient, password: str, username: str = "alice") -> int:
        body = {"username": username, "password": password}
        return client.post("/login", json=body).status_code

    owner, other, stranger = (browser(app, base_url=HTTPS) for _ in range(3))
    for _ in range(MAX_ATTEMPTS + 1):
        assert attempt(owner, "wonderland") == 200
    assert attempt(other, "wonderland") == 200

    for username in ("alice", "nobody"):
        for _ in range(MAX_ATTEMPTS):
            assert attempt(stranger, "guess", username) == 401
        assert attempt(stranger, "guess", username) == 429
    assert attempt(stranger, "wonderland") == 429
    assert attempt(owner, "wonderland") == 200

    ATTEMPTS.clear()
    for _ in range(MAX_ATTEMPTS):
        assert attempt(owner, "guess") == 401
    assert attempt(owner, "wonderland") == 429
    assert attempt(stranger, "wonderland") == 200


def test_rate_limiting(monkeypatch):
    from fastapi import Response

    from docs_src.recipes import rate_limiting

    now = [1_200_000_015]
    monkeypatch.setattr(rate_limiting.time, "time", lambda: now[0])
    monkeypatch.setattr(rate_limiting, "COUNTERS", {})
    monkeypatch.setattr(rate_limiting, "API_KEY_LIMIT", 3)
    monkeypatch.setattr(rate_limiting, "SESSION_LIMIT", 2)

    script = browser(rate_limiting.app, base_url=HTTPS)
    script.headers["X-API-Key"] = "alice-key"
    person = browser(rate_limiting.app, base_url=HTTPS)
    response = Response()
    rate_limiting.session.set_cookie(response, "alice")
    name, value = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)
    person.cookies.set(name, value)

    for client, limit in ((script, 3), (person, 2)):
        for _ in range(limit):
            assert client.get("/me").json() == {"name": "alice"}
        refused = client.get("/me")
        assert refused.status_code == 429
        assert refused.headers["Retry-After"] == "45"

    assert script.get("/me", headers={"X-API-Key": "guess"}).status_code == 401

    now[0] += 45
    assert script.get("/me").status_code == 200
    assert person.get("/me").status_code == 200


def test_audit_routes():
    from docs_src.recipes.test_audit_routes import test_no_unguarded_routes

    test_no_unguarded_routes()


def test_audit_mcp():
    pytest.importorskip("fastapi._mcp")
    from docs_src.recipes.test_audit_mcp import test_mcp_requires_a_token

    test_mcp_requires_a_token()
