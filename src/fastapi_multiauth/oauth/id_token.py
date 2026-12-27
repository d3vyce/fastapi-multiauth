"""OpenID Connect ID and logout token validation, needs the `jwt` extra."""

import functools
from collections.abc import Sequence
from typing import Any

from .._http import DEFAULT_TIMEOUT, _require_https
from ..exceptions import OAuthError, OAuthIDTokenError, OAuthLogoutTokenError
from ..jwt import (
    _DECODE_ERRORS,
    _import_pyjwt,
    _JWKSKeySet,
    _JWKSUnavailable,
    _MalformedToken,
    _reject_symmetric,
    _UnknownKey,
)
from ..utils import b64url_encode, require_nonnegative_seconds, same_text

__all__ = ["oauth_validate_id_token", "oauth_validate_logout_token"]

_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"


@functools.lru_cache(maxsize=32)
def _key_set(jwks_uri: str, algorithms: tuple[str, ...], timeout: float) -> _JWKSKeySet:
    """The cached JWKS of one provider, shared by every callback."""
    return _JWKSKeySet(_import_pyjwt(), jwks_uri, algorithms, timeout=timeout)


def _check_at_hash(pyjwt: Any, alg: str, claim: Any, access_token: str) -> None:
    """Refuse an ID token whose `at_hash` does not bind `access_token`."""
    if not isinstance(claim, str):
        raise OAuthIDTokenError("ID token has no at_hash to bind the access token")
    try:
        digest = pyjwt.get_algorithm_by_name(alg).compute_hash_digest(
            access_token.encode("ascii")
        )
    except NotImplementedError:
        raise OAuthIDTokenError(f"at_hash cannot be checked for alg {alg!r}") from None
    except UnicodeEncodeError:
        raise OAuthIDTokenError("ID token at_hash does not match") from None
    expected = b64url_encode(digest[: len(digest) // 2])
    if not same_text(claim, expected):
        raise OAuthIDTokenError("ID token at_hash does not match")


async def _decode(
    token: str,
    label: str,
    error_cls: type[OAuthError],
    *,
    required: Sequence[str],
    issuer: str,
    jwks_uri: str,
    client_id: str,
    algorithms: Sequence[str],
    leeway: float,
    timeout: float,
) -> dict[str, Any]:
    """Check a token's signature and registered claims, and return it decoded."""
    pyjwt = _import_pyjwt()
    _require_https(jwks_uri, "OIDC jwks_uri")
    if not issuer:
        raise ValueError("issuer must be a non-empty string")
    if not client_id:
        raise ValueError("client_id must be a non-empty string")
    require_nonnegative_seconds(leeway, "leeway")
    accepted = tuple(algorithms)
    if not accepted:
        raise ValueError("algorithms must list at least one algorithm")
    _reject_symmetric(accepted, "jwks_uri")
    try:
        key = await _key_set(jwks_uri, accepted, timeout).key_for_token(token)
    except _MalformedToken:
        raise error_cls(f"{label} is malformed") from None
    except _UnknownKey:
        raise error_cls(f"{label} is signed with an unknown key") from None
    except _JWKSUnavailable as exc:
        raise error_cls("the provider's signing keys cannot be fetched") from exc
    try:
        return pyjwt.decode_complete(
            token,
            key=key,
            algorithms=list(accepted),
            audience=client_id,
            issuer=issuer,
            leeway=leeway,
            options={"require": list(required)},
        )
    except (pyjwt.PyJWTError, *_DECODE_ERRORS) as exc:
        raise error_cls(f"{label} failed validation: {exc}") from exc


async def oauth_validate_id_token(
    id_token: str,
    *,
    issuer: str,
    jwks_uri: str,
    client_id: str,
    nonce: str | None = None,
    access_token: str | None = None,
    algorithms: Sequence[str] = ("RS256", "ES256"),
    leeway: float = 0.0,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Validate an OpenID Connect ID token and return its claims.

    Needs the `jwt` extra too. Checks the signature against the provider's
    keys (cached as `JWTValidator` does), `iss`, `aud`, `azp`, `exp`,
    `iat` and `sub` ([OIDC Core 3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)).

    Args:
        id_token: The `id_token` of the token response.
        issuer: Expected `iss`, compared exactly (`OIDCEndpoints.issuer`).
        jwks_uri: HTTPS URL of the provider's keys (`OIDCEndpoints.jwks_uri`).
        client_id: Your client id: it must be in `aud`, and equal `azp`,
            which must be present when `aud` lists several audiences.
        nonce: The nonce sent with the login, compared in constant time.
            An empty string never matches; `None` skips the check.
        access_token: The access token issued alongside, checked against
            the token's `at_hash`. Omit it if the provider sends no `at_hash`.
        algorithms: Accepted algorithms; `HS*` is refused.
        leeway: Clock-skew tolerance in seconds for `exp` and `iat`.
        timeout: Timeout of the key fetch, in seconds.

    Returns:
        The verified claims.

    Raises:
        ValueError: If `jwks_uri` is not HTTPS, `issuer` or `client_id` is
            empty, `algorithms` is empty or includes `HS*`, or `leeway` is
            negative.
        OAuthIDTokenError: If any check fails, or the keys cannot be
            fetched and none are cached.
    """
    decoded = await _decode(
        id_token,
        "ID token",
        OAuthIDTokenError,
        required=("iss", "sub", "aud", "exp", "iat"),
        issuer=issuer,
        jwks_uri=jwks_uri,
        client_id=client_id,
        algorithms=algorithms,
        leeway=leeway,
        timeout=timeout,
    )
    claims = decoded["payload"]
    azp = claims.get("azp")
    aud = claims["aud"]
    if azp is None and isinstance(aud, list) and len(aud) > 1:
        raise OAuthIDTokenError("ID token lists several audiences without azp")
    if azp is not None and azp != client_id:
        raise OAuthIDTokenError("ID token was issued to another client (azp)")
    if nonce is not None:
        presented = claims.get("nonce")
        if (
            not nonce
            or not isinstance(presented, str)
            or not same_text(presented, nonce)
        ):
            raise OAuthIDTokenError("ID token nonce does not match")
    if access_token is not None:
        _check_at_hash(
            _import_pyjwt(),
            decoded["header"]["alg"],
            claims.get("at_hash"),
            access_token,
        )
    return claims


async def oauth_validate_logout_token(
    logout_token: str,
    *,
    issuer: str,
    jwks_uri: str,
    client_id: str,
    algorithms: Sequence[str] = ("RS256", "ES256"),
    leeway: float = 0.0,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Validate an OpenID Connect back-channel logout token.

    Needs the `jwt` extra too. The provider posts it as the `logout_token`
    form field when a user signs out there
    ([Back-Channel Logout 2.6](https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation)).
    End the sessions matching its `sid`, its `sub`, or both when it has both.

    Args:
        logout_token: The `logout_token` form field.
        issuer: Expected `iss`, compared exactly (`OIDCEndpoints.issuer`).
        jwks_uri: HTTPS URL of the provider's keys (`OIDCEndpoints.jwks_uri`).
        client_id: Your client id, which must be in `aud`.
        algorithms: Accepted algorithms; `HS*` is refused.
        leeway: Clock-skew tolerance in seconds for `exp` and `iat`.
        timeout: Timeout of the key fetch, in seconds.

    Returns:
        The verified claims, with a `sub`, a `sid` or both. Replays are not
        detected: remember `jti` until `exp` if they matter to you.

    Raises:
        ValueError: If `jwks_uri` is not HTTPS, `issuer` or `client_id` is
            empty, `algorithms` is empty or includes `HS*`, or `leeway` is
            negative.
        OAuthLogoutTokenError: If any check fails, or the keys cannot be
            fetched and none are cached.
    """
    decoded = await _decode(
        logout_token,
        "logout token",
        OAuthLogoutTokenError,
        required=("iss", "aud", "exp", "iat", "jti", "events"),
        issuer=issuer,
        jwks_uri=jwks_uri,
        client_id=client_id,
        algorithms=algorithms,
        leeway=leeway,
        timeout=timeout,
    )
    claims = decoded["payload"]
    events = claims["events"]
    if not isinstance(events, dict) or not isinstance(events.get(_LOGOUT_EVENT), dict):
        raise OAuthLogoutTokenError("logout token has no back-channel logout event")
    if "nonce" in claims:
        raise OAuthLogoutTokenError("logout token must not carry a nonce")
    subjects = [claims[name] for name in ("sub", "sid") if name in claims]
    if not subjects:
        raise OAuthLogoutTokenError("logout token has neither sub nor sid")
    if not all(isinstance(value, str) and value for value in subjects):
        raise OAuthLogoutTokenError("logout token sub and sid must be strings")
    return claims
