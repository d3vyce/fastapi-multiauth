import os
import time
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, Security

from fastapi_multiauth import (
    APIKeyCookieAuth,
    APIKeyHeaderAuth,
    MultiAuth,
    UnauthorizedError,
    hash_token,
)

SECRET_KEY = os.environ["SECRET_KEY"]
API_KEYS = {hash_token("alice-key"): "alice"}
WINDOW_SECONDS = 60
API_KEY_LIMIT = 1000
SESSION_LIMIT = 100
COUNTERS: dict[tuple[str, str], tuple[int, int]] = {}


async def validate_api_key(key: str) -> str:
    username = API_KEYS.get(hash_token(key))
    if username is None:
        raise UnauthorizedError()
    return username


async def validate_session(username: str) -> str:
    return username


api_key = APIKeyHeaderAuth(name="X-API-Key", validator=validate_api_key)
session = APIKeyCookieAuth(
    name="__Host-session", validator=validate_session, secret_key=SECRET_KEY
)
auth = MultiAuth(api_key, session)


def count_request(key: tuple[str, str], limit: int) -> None:
    now = int(time.time())
    window = now // WINDOW_SECONDS
    counted_in, count = COUNTERS.get(key, (window, 0))
    if counted_in != window:
        count = 0
    if count >= limit:
        retry_after = WINDOW_SECONDS - now % WINDOW_SECONDS
        raise HTTPException(
            status_code=429,
            detail="Too many requests",
            headers={"Retry-After": str(retry_after)},
        )
    COUNTERS[key] = (window, count + 1)


async def rate_limited_user(
    request: Request, username: Annotated[str, Security(auth)]
) -> str:
    if api_key.authenticated(request):
        count_request(("api_key", username), API_KEY_LIMIT)
    else:
        count_request(("session", username), SESSION_LIMIT)
    return username


CurrentUser = Annotated[str, Depends(rate_limited_user)]

app = FastAPI()


@app.get("/me")
async def me(username: CurrentUser):
    return {"name": username}
