import os
from typing import Annotated

from fastapi import Depends, FastAPI, Request, Security

from fastapi_multiauth import (
    APIKeyCookieAuth,
    ForbiddenError,
    HTTPBearerAuth,
    MultiAuth,
    UnauthorizedError,
    hash_token,
)

SECRET_KEY = os.environ["SECRET_KEY"]
TOKENS = {hash_token("user_alice-token"): "alice"}


async def validate_token(token: str) -> str:
    username = TOKENS.get(hash_token(token))
    if username is None:
        raise UnauthorizedError()
    return username


async def validate_session(username: str) -> str:
    return username


bearer = HTTPBearerAuth(validator=validate_token, prefix="user_")
session = APIKeyCookieAuth(
    name="__Host-session", validator=validate_session, secret_key=SECRET_KEY
)
CurrentUser = Annotated[str, Security(MultiAuth(bearer, session))]


async def session_user(request: Request, username: CurrentUser) -> str:
    if not session.authenticated(request):
        raise ForbiddenError("Sign in with a browser session")
    return username


app = FastAPI()


@app.get("/me")
async def me(username: CurrentUser):
    return {"name": username}


@app.put("/me/password")
async def change_password(username: Annotated[str, Depends(session_user)]):
    return {"changed": username}
