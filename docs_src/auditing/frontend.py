import os

from fastapi import APIRouter, FastAPI, Security

from fastapi_multiauth import APIKeyCookieAuth

SECRET_KEY = os.environ["SECRET_KEY"]


async def validate_session(username: str) -> str:
    return username


session = APIKeyCookieAuth(
    name="__Host-session", validator=validate_session, secret_key=SECRET_KEY
)

admin = APIRouter(prefix="/admin", dependencies=[Security(session)])
admin.frontend("/", directory="dist")

app = FastAPI()
app.include_router(admin)
