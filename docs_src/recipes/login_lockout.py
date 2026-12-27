import hashlib
import hmac
import os
import secrets
import time

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from fastapi_multiauth import APIKeyCookieAuth, DeviceCookie, UnauthorizedError

SECRET_KEY = os.environ["SECRET_KEY"]
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 900


def hash_password(password: str, salt: bytes | None = None) -> bytes:
    salt = salt or secrets.token_bytes(16)
    return salt + hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def check_password(password: str, stored: bytes) -> bool:
    return hmac.compare_digest(hash_password(password, stored[:16]), stored)


PASSWORDS = {"alice": hash_password("wonderland")}
NO_PASSWORD = hash_password("")
ATTEMPTS: dict[tuple[str, str | None], list[float]] = {}


class Credentials(BaseModel):
    username: str = Field(min_length=1)
    password: str


async def validate_session(username: str) -> str:
    return username


session = APIKeyCookieAuth(
    name="__Host-session", validator=validate_session, secret_key=SECRET_KEY
)
device = DeviceCookie(name="__Host-device", secret_key=SECRET_KEY)


def record_attempt(key: tuple[str, str | None]) -> None:
    now = time.time()
    recent = [at for at in ATTEMPTS.get(key, []) if at > now - LOCKOUT_SECONDS]
    if len(recent) >= MAX_ATTEMPTS:
        raise HTTPException(status_code=429, detail="Too many attempts")
    ATTEMPTS[key] = [*recent, now]


app = FastAPI()


@app.post("/login")
async def login(credentials: Credentials, request: Request, response: Response):
    username = credentials.username
    stored = PASSWORDS.get(username, NO_PASSWORD)
    device_id = device.device_id(request, username, binding=stored.hex())
    key = (username, device_id)
    record_attempt(key)
    valid = await run_in_threadpool(check_password, credentials.password, stored)
    if not valid or username not in PASSWORDS:
        raise UnauthorizedError()
    ATTEMPTS[key].pop()
    session.set_cookie(response, username)
    device.set_cookie(response, username, binding=stored.hex())
    return {"ok": True}
