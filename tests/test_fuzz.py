"""Hostile input is refused with the documented error, never another exception."""

import asyncio
import hashlib
import hmac
import json
import time
from typing import Any
from unittest.mock import patch
from urllib.parse import urlsplit

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse
from hypothesis import given, settings
from hypothesis import strategies as st
from jwt.algorithms import ECAlgorithm

from fastapi_multiauth import (
    APIKeyCookieAuth,
    APIKeyHeaderAuth,
    APIKeyQueryAuth,
    DeviceCookie,
    HMACSignatureAuth,
    HTTPBasicAuth,
    HTTPBearerAuth,
    HTTPDPoPAuth,
    IntrospectionValidator,
    JWTValidator,
    MultiAuth,
    UnauthorizedError,
    introspection,
    totp_verify,
    verify_token_checksum,
)
from fastapi_multiauth import jwt as jwt_module
from fastapi_multiauth.oauth import (
    OAuthIDTokenError,
    OAuthLogoutTokenError,
    OAuthStateError,
    oauth_decode_state,
    oauth_encode_state,
    oauth_validate_id_token,
    oauth_validate_logout_token,
)
from fastapi_multiauth.sources.dpop import _jwk_thumbprint
from fastapi_multiauth.utils import b64url_encode

settings.register_profile("fuzz", deadline=None, max_examples=500)
settings.load_profile("fuzz")

SECRET = "fuzz-secret-of-at-least-32-bytes-long"
JWKS_URL = "https://idp.example.com/jwks"
KEY = ec.generate_private_key(ec.SECP256R1())
JWK = json.loads(ECAlgorithm.to_jwk(KEY.public_key()))

characters = st.characters(exclude_categories=()) | st.sampled_from("\ud800\x00%/")
text = st.lists(characters, max_size=20).map("".join)
hostile = st.sampled_from(
    [10**400, float("inf"), float("nan"), "\ud800", "http://[", "/\ud800", "", [], {}]
)
scalars = st.none() | st.booleans() | st.integers() | st.floats() | text
values = hostile | st.recursive(
    scalars,
    lambda inner: (
        st.lists(inner, max_size=3) | st.dictionaries(text, inner, max_size=3)
    ),
    max_leaves=5,
)
nested = st.integers(1, 5000).map(lambda depth: b"[" * depth + b"]" * depth)
documents = values.map(lambda value: json.dumps(value).encode()) | nested
segments = st.binary(max_size=30).map(b64url_encode) | documents.map(b64url_encode)
tokens = st.lists(segments, min_size=3, max_size=3).map(".".join) | st.builds(
    lambda extra, rest: (
        b64url_encode(b'{"alg":"HS256","kid":"k","x":' + extra + b"}") + rest
    ),
    documents,
    st.sampled_from([".e30.AA", ".AA.AA", "."]),
)
raw = st.binary(max_size=60) | tokens.map(str.encode)


def claims_with(*names: str) -> st.SearchStrategy[dict[str, Any]]:
    """Some of `names`, each holding any JSON value."""
    return st.dictionaries(st.sampled_from(names), values, min_size=1, max_size=3)


async def identity(*credential: Any, **kwargs: Any) -> Any:
    return credential


async def refuse(*credential: Any, **kwargs: Any) -> Any:
    raise UnauthorizedError()


async def record(key: str, expires_at: float) -> bool:
    key.encode()
    return True


async def get_jwks(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return {"keys": [{**JWK, "kid": "k", "alg": "ES256"}]}


@pytest.fixture(scope="module", autouse=True)
def provider():
    with patch.object(jwt_module, "_get_json", get_jwks):
        yield


def _status(
    source: Any,
    *headers: tuple[bytes, bytes],
    method: str = "GET",
    query: bytes = b"",
    body: bytes = b"",
) -> int:
    """The status `source` answers a request with; any other exception is a bug."""

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": body, "more_body": False}

    request = Request(
        {
            "type": "http",
            "method": method,
            "scheme": "https",
            "path": "/me",
            "raw_path": b"/me",
            "query_string": query,
            "headers": [(b"host", b"api.example.com"), *headers],
            "server": ("api.example.com", 443),
        },
        receive,
    )
    try:
        asyncio.run(source.dispatch(request, []))
    except HTTPException as exc:
        assert exc.status_code in (401, 403, 413)
        return exc.status_code
    return 200


def _signed(claims: dict[str, Any], **header: Any) -> str:
    """An ES256 token, `claims` unchecked: `pyjwt.encode()` refuses some of them."""
    signing_input = ".".join(
        b64url_encode(json.dumps(part).encode())
        for part in ({"alg": "ES256", "kid": "k", **header}, claims)
    )
    signature = ECAlgorithm(ECAlgorithm.SHA256).sign(signing_input.encode(), KEY)
    return f"{signing_input}.{b64url_encode(signature)}"


JWT = JWTValidator(secret=SECRET)
JWKS = JWTValidator(jwks_url=JWKS_URL, audience="api")
COOKIE = APIKeyCookieAuth("session", identity, secret_key=SECRET, session_id=False)
DPOP = HTTPDPoPAuth(JWT, replay_check=record, public_origin="https://api.example.com")
WEBHOOK = HMACSignatureAuth(
    SECRET, header="sig", signature_key="v1", timestamp_key="t", max_body_size=10
)
WEBHOOK_SPLIT = HMACSignatureAuth(SECRET, header="sig", timestamp_header="ts")
MULTI = MultiAuth(HTTPBearerAuth(refuse, prefix="user_"), DPOP, COOKIE)


@given(
    source=st.sampled_from(
        [
            HTTPBearerAuth(JWT),
            HTTPBearerAuth(JWKS),
            HTTPBasicAuth(refuse),
            DPOP,
            MULTI,
            MULTI.optional(),
            APIKeyHeaderAuth("Authorization", refuse),
        ]
    ),
    scheme=st.sampled_from([b"", b"Bearer ", b"basic ", b"DPoP ", b"Bearer\t"]),
    credential=raw,
    proof=raw,
)
def test_authorization_headers(source, scheme, credential, proof):
    _status(source, (b"authorization", scheme + credential), (b"dpop", proof))


@given(cookie=raw, origin=raw, site=raw, method=st.sampled_from(["GET", "POST"]))
def test_cookies(cookie, origin, site, method):
    status = _status(
        COOKIE,
        (b"cookie", b"session=" + cookie),
        (b"origin", origin),
        (b"sec-fetch-site", site),
        method=method,
    )
    assert status in (401, 403)


@given(cookie=text, subject=text.filter(bool), binding=text.filter(bool))
def test_device_cookies(cookie, subject, binding):
    device = DeviceCookie("device", secret_key=SECRET)
    name = device._cookie_name(subject)
    header = f"{name}={cookie}".encode("utf-8", "surrogatepass")
    request = Request({"type": "http", "headers": [(b"cookie", header)]})
    assert device.device_id(request, subject, binding=binding) is None


@given(query=raw)
def test_query_strings(query):
    assert _status(APIKeyQueryAuth("key", refuse), query=b"key=" + query) == 401


@given(
    altered=st.tuples(claims_with("jwk", "typ", "x"), st.just({}))
    | st.tuples(
        st.just({}),
        claims_with("jti", "htm", "htu", "iat", "ath", "exp", "nbf", "aud"),
    )
)
def test_dpop_proofs(altered):
    header, overrides = altered
    now = int(time.time())
    cnf = {"jkt": _jwk_thumbprint(JWK)}
    token = pyjwt.encode({"exp": now + 300, "cnf": cnf}, SECRET)
    claims = {
        "jti": "proof",
        "htm": "GET",
        "htu": "https://api.example.com/me",
        "iat": now,
        "ath": b64url_encode(hashlib.sha256(token.encode()).digest()),
        **overrides,
    }
    proof = _signed(claims, **{"typ": "dpop+jwt", "jwk": JWK, **header})
    _status(
        DPOP, (b"authorization", f"DPoP {token}".encode()), (b"dpop", proof.encode())
    )


@given(
    header=raw,
    timestamp=raw,
    body=st.binary(max_size=20),
    layout=st.sampled_from(["t={now},v1={header}", "{header}", "t={header},v1={sig}"]),
)
def test_webhook_signatures(header, timestamp, body, layout):
    signature = hmac.new(b"another-key", body, hashlib.sha256).hexdigest()
    value = layout.format(
        now=int(time.time()), header=header.decode("latin-1"), sig=signature
    ).encode("latin-1")
    for source in (WEBHOOK, WEBHOOK_SPLIT):
        assert _status(source, (b"sig", value), (b"ts", timestamp), body=body) != 200


@given(claims=claims_with("exp", "nbf", "iat", "aud", "iss", "cnf", "typ", "scope"))
def test_signed_claims(claims):
    token = _signed({"exp": int(time.time()) + 300, "aud": "api", **claims})
    _status(HTTPBearerAuth(JWKS), (b"authorization", f"Bearer {token}".encode()))


@given(claims=claims_with("exp", "nbf", "aud", "iss", "cnf", "typ", "active"))
def test_introspection_answers(claims):
    async def answer(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"active": True, "aud": "api", **claims}

    validator = IntrospectionValidator(
        url="https://idp.example.com/introspect",
        client_id="api",
        client_secret="secret",
        audience="api",
        issuer="https://idp.example.com",
    )
    with patch.object(introspection, "_request_json", answer):
        _status(HTTPBearerAuth(validator), (b"authorization", b"Bearer opaque"))


@given(
    claims=claims_with(
        "exp", "iat", "nbf", "aud", "iss", "sub", "azp", "nonce", "at_hash"
    )
)
def test_id_tokens(claims):
    now = int(time.time())
    token = _signed(
        {
            "iss": "https://idp.example.com",
            "sub": "1",
            "aud": "app",
            "exp": now + 300,
            "iat": now,
            "nonce": "nonce",
            "at_hash": "hash",
            **claims,
        }
    )
    with pytest.raises(OAuthIDTokenError):
        asyncio.run(
            oauth_validate_id_token(
                token,
                issuer="https://idp.example.com",
                jwks_uri=JWKS_URL,
                client_id="app",
                nonce="nonce",
                access_token="token",
            )
        )


@given(claims=claims_with("exp", "iat", "aud", "iss", "sub", "sid", "jti", "events"))
def test_logout_tokens(claims):
    now = int(time.time())
    base = {"iss": "https://idp.example.com", "aud": "app", "exp": now + 300}
    token = _signed({**base, "iat": now, "jti": "1", "sub": "1", **claims})
    with pytest.raises(OAuthLogoutTokenError):
        asyncio.run(
            oauth_validate_logout_token(
                token,
                issuer="https://idp.example.com",
                jwks_uri=JWKS_URL,
                client_id="app",
            )
        )


@given(state=text | segments)
def test_forged_oauth_states(state):
    with pytest.raises(OAuthStateError):
        oauth_decode_state(state, expected_state_token="expected", fallback="/")


@given(
    destination=text
    | st.builds(
        lambda start, rest: start + rest,
        st.sampled_from(["/", "//", "/\\", "https://", "https://ok.example", "http:"]),
        text,
    )
)
def test_oauth_destinations(destination):
    state = oauth_encode_state(destination, "token")
    result = oauth_decode_state(
        state,
        expected_state_token="token",
        fallback="/",
        allowed_hosts=["ok.example"],
    )
    parts = urlsplit(result)
    assert "\\" not in result
    if parts.netloc:
        assert parts.hostname == "ok.example"
        assert "@" not in parts.netloc
    else:
        assert result.startswith("/")
        assert not result.startswith("//")
    RedirectResponse(result)


@given(code=text)
def test_one_time_codes_and_checksums(code):
    with patch.object(time, "time", return_value=0):
        assert totp_verify("A" * 32, code) in (None, 0, 1)
    assert not verify_token_checksum(code, prefix="user_")
