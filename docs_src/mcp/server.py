from fastapi import FastAPI, Security
from fastmcp.server.auth import AccessToken, TokenVerifier
from fastmcp.server.dependencies import TokenClaim

from fastapi_multiauth import ForbiddenError, HTTPBearerAuth, UnauthorizedError

TOKENS = {"user_alice-token": "alice"}


async def validate_token(token: str) -> str:
    if token not in TOKENS:
        raise UnauthorizedError()
    return TOKENS[token]


bearer = HTTPBearerAuth(validator=validate_token, prefix="user_")


class BearerVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            username = await bearer.authenticate(token)
        except (UnauthorizedError, ForbiddenError):
            return None
        return AccessToken(
            token=token, client_id=username, scopes=[], claims={"sub": username}
        )


app = FastAPI()
mcp = app.mcp(auth=BearerVerifier())


@app.get("/me")
async def me(username: str = Security(bearer)):
    return {"username": username}


@mcp.tool
async def whoami(username: str = TokenClaim("sub")) -> str:
    return username
