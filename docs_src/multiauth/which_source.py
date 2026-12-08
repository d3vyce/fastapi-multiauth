import os
from dataclasses import dataclass
from typing import Literal

from fastapi import FastAPI, Security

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


@dataclass
class User:
    name: str
    via: Literal["token", "session"]


async def validate_token(token: str) -> User:
    username = TOKENS.get(hash_token(token))
    if username is None:
        raise UnauthorizedError()
    return User(name=username, via="token")


async def validate_session(username: str) -> User:
    return User(name=username, via="session")


bearer = HTTPBearerAuth(validator=validate_token, prefix="user_")
session = APIKeyCookieAuth(
    name="__Host-session", validator=validate_session, secret_key=SECRET_KEY
)
auth = MultiAuth(bearer, session)

app = FastAPI()


@app.get("/me")
async def me(user: User = Security(auth)):
    return {"name": user.name, "via": user.via}


@app.delete("/me")
async def delete_account(user: User = Security(auth)):
    if user.via != "session":
        raise ForbiddenError()
    return {"deleted": user.name}
