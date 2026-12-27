import os
from typing import Annotated, Any

from fastapi import FastAPI, Form, Response, Security

from fastapi_multiauth import APIKeyCookieAuth, UnauthorizedError
from fastapi_multiauth.oauth import (
    OAuthLogoutTokenError,
    oauth_validate_logout_token,
)

SECRET_KEY = os.environ["SECRET_KEY"]
ISSUER = "https://idp.example.com"
JWKS_URI = "https://idp.example.com/jwks"
CLIENT_ID = "my-app"
SESSIONS: dict[str, dict[str, str | None]] = {}


async def validate_session(user_id: str, *, session_id: str) -> str:
    if session_id not in SESSIONS:
        raise UnauthorizedError()
    return user_id


session = APIKeyCookieAuth(
    name="__Host-session",
    validator=validate_session,
    secret_key=SECRET_KEY,
    session_id=True,
)

app = FastAPI()


def sign_in(response: Response, claims: dict[str, Any]) -> None:
    session_id = session.set_cookie(response, claims["sub"])
    assert session_id is not None
    SESSIONS[session_id] = {"sub": claims["sub"], "sid": claims.get("sid")}


@app.post("/oauth/backchannel-logout")
async def backchannel_logout(logout_token: Annotated[str, Form()], response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        claims = await oauth_validate_logout_token(
            logout_token, issuer=ISSUER, jwks_uri=JWKS_URI, client_id=CLIENT_ID
        )
    except OAuthLogoutTokenError:
        response.status_code = 400
        return {"error": "invalid_request"}
    named = {name: claims[name] for name in ("sub", "sid") if name in claims}
    for session_id, row in list(SESSIONS.items()):
        if named.items() <= row.items():
            del SESSIONS[session_id]
    return {"ok": True}


@app.get("/me")
async def me(user_id: str = Security(session)):
    return {"user_id": user_id}
