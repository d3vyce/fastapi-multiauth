"""JWT validation built on PyJWT, for use as a `HTTPBearerAuth` validator."""

import enum
import logging
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any, ClassVar

from anyio.lowlevel import current_token

from ._http import DEFAULT_TIMEOUT, _get_json, _require_https
from ._imports import require_extra
from .exceptions import UnauthorizedError
from .utils import (
    SingleFlight,
    ensure_async,
    record_verified_jkt,
    refusal,
    reject_other_token_kinds,
    require_nonnegative_seconds,
    require_scopes,
    service_unavailable,
)

logger = logging.getLogger(__name__)

_MIN_SECRET_BYTES = 32


class AnyAudience(enum.Enum):
    """Type of `JWTValidator.ANY_AUDIENCE`."""

    ANY = "any"

    def __repr__(self) -> str:
        return "JWTValidator.ANY_AUDIENCE"


# Inferred "alg" for JWKS entries that omit it (e.g. some Entra/ADFS setups).
# Post-quantum ML-DSA keys ("kty": "AKP") must carry their own "alg", so
# none is inferred for them: they load when their "alg" is in `algorithms`
# and PyJWT supports it.
_KTY_DEFAULT_ALG = {"RSA": "RS256"}
_CRV_DEFAULT_ALG = {
    ("EC", "P-256"): "ES256",
    ("EC", "P-384"): "ES384",
    ("EC", "P-521"): "ES512",
    ("OKP", "Ed25519"): "EdDSA",
    ("OKP", "Ed448"): "EdDSA",
}


class _JWKSFetchError(Exception):
    """JWKS endpoint unreachable or returned an unusable document."""


class _JWKSUnavailable(Exception):
    """No signing key is cached and the JWKS cannot be fetched."""


class _MalformedToken(Exception):
    """The token header does not parse."""


class _UnknownKey(Exception):
    """The JWKS does not hold the key that signed the token."""


def _reject_symmetric(algorithms: Sequence[str], url_param: str) -> None:
    """Refuse `HS*` algorithms against a public JWKS (key confusion)."""
    if any(alg.upper().startswith("HS") for alg in algorithms):
        raise ValueError(
            f"symmetric (HS*) algorithms cannot be used with {url_param}: "
            "a public JWKS key must never double as an HMAC secret "
            "(key-confusion attack)"
        )


def _normalize_typ(typ: str) -> str:
    """A JWT header `typ`, lowercased and without the optional `application/`."""
    return typ.lower().removeprefix("application/")


def _import_pyjwt() -> Any:
    try:
        import jwt as pyjwt
    except ImportError:  # pragma: no cover
        require_extra("pyjwt", "jwt")
    return pyjwt


def _default_alg(entry: dict[str, Any]) -> str | None:
    """Best-effort default algorithm for a JWKS entry without `alg`."""
    kty, crv = entry.get("kty"), entry.get("crv")
    if not isinstance(kty, str):
        return None
    if kty in ("EC", "OKP"):
        return _CRV_DEFAULT_ALG.get((kty, crv)) if isinstance(crv, str) else None
    return _KTY_DEFAULT_ALG.get(kty)


class _JWKSKeySet:
    """The signing keys of one JWKS document, cached and refreshed on rotation.

    Args:
        pyjwt: The imported `jwt` module.
        url: HTTPS URL of the JWKS document.
        algorithms: Accepted signature algorithms; entries for any other
            algorithm are never loaded.
        cache_ttl: Cache lifetime in seconds.
        refresh_cooldown: Minimum interval in seconds between fetch attempts.
        timeout: Timeout in seconds for the JWKS request.
    """

    def __init__(
        self,
        pyjwt: Any,
        url: str,
        algorithms: Sequence[str],
        *,
        cache_ttl: float = 3600.0,
        refresh_cooldown: float = 30.0,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._jwt = pyjwt
        self._url = url
        self._algorithms = list(algorithms)
        self._cache_ttl = cache_ttl
        self._refresh_cooldown = refresh_cooldown
        self._timeout = timeout
        self._keys: dict[str, Any] = {}
        self._fetched_at = float("-inf")
        self._attempts: dict[Any, float] = {}
        self._lock = threading.Lock()
        self._refreshes = SingleFlight()

    async def key_for_token(self, token: str) -> Any:
        """The key that signed `token`, found by its header `kid`.

        Raises:
            _MalformedToken: The token header does not parse.
            _UnknownKey: The JWKS does not hold the key, even after a refresh.
            _JWKSUnavailable: Nothing is cached and the JWKS cannot be fetched.
        """
        try:
            kid = self._jwt.get_unverified_header(token).get("kid")
        except self._jwt.InvalidTokenError:
            raise _MalformedToken() from None
        if self._cache_stale():
            await self._refresh()
        key = self._lookup_key(kid)
        if key is None:
            # Unknown kid: the provider may have rotated keys. The refresh is
            # rate-limited so unauthenticated junk can't force fetch storms.
            await self._refresh(force=True)
            key = self._lookup_key(kid)
        if key is None:
            raise _UnknownKey()
        return key

    def _lookup_key(self, kid: str | None) -> Any | None:
        if kid is not None:
            return self._keys.get(kid)
        if len(self._keys) == 1:
            return next(iter(self._keys.values()))
        return None

    def _cache_stale(self) -> bool:
        return not self._keys or time.monotonic() - self._fetched_at > self._cache_ttl

    async def _refresh(self, force: bool = False) -> None:
        """Refetch the JWKS, coalescing concurrent and repeated refreshes.

        Requests on one event loop share its refresh in flight. Each loop
        attempts at most one fetch per `refresh_cooldown`, and none within
        it of a fetch that succeeded on any loop; a failed fetch falls
        back on cached keys, or raises when the cache is empty.
        """
        loop = current_token()
        await self._refreshes.run(None, lambda: self._attempt(loop, force))

    async def _attempt(self, loop: Any, force: bool) -> None:
        if not self._claim_attempt(loop, force):
            if not self._keys:
                raise _JWKSUnavailable()
            return
        try:
            await self._fetch()
        except _JWKSFetchError as exc:
            logger.warning("JWKS refresh failed: %s", exc)
            if not self._keys:
                raise _JWKSUnavailable() from exc

    def _claim_attempt(self, loop: Any, force: bool) -> bool:
        """Whether `loop` may fetch now, recording the attempt when it may."""
        now = time.monotonic()
        cooldown = self._refresh_cooldown
        with self._lock:
            last = max(self._fetched_at, self._attempts.get(loop, float("-inf")))
            if now - last < cooldown or not (force or self._cache_stale()):
                return False
            self._attempts = {
                seen: at for seen, at in self._attempts.items() if now - at < cooldown
            }
            self._attempts[loop] = now
            return True

    async def _fetch(self) -> None:
        started = time.monotonic()
        document = await _get_json(
            self._url,
            timeout=self._timeout,
            error_cls=_JWKSFetchError,
            description="JWKS document",
        )
        if not isinstance(document.get("keys"), list):
            raise _JWKSFetchError("JWKS document has no 'keys' list")
        keys: dict[str, Any] = {}
        for entry in document["keys"]:
            if not isinstance(entry, dict):
                continue
            kid = entry.get("kid")
            if kid is not None and not isinstance(kid, str):
                continue
            if entry.get("use") not in (None, "sig"):
                continue
            if "alg" not in entry:
                alg = _default_alg(entry)
                if alg is None:
                    continue
                entry = {**entry, "alg": alg}
            if entry["alg"] not in self._algorithms:
                continue
            try:
                key = self._jwt.PyJWK(entry)
            except Exception as exc:  # noqa: BLE001
                # Unsupported or malformed entry: one broken key in the
                # provider's JWKS must not take down every login.
                logger.warning(
                    "skipping unloadable JWKS entry %r: %s",
                    kid,
                    type(exc).__name__,
                )
                continue
            keys[kid or ""] = key
        if not keys:
            raise _JWKSFetchError(
                f"JWKS document has no usable signing key "
                f"({len(document['keys'])} entries)"
            )
        with self._lock:
            if started >= self._fetched_at:
                self._keys = keys
                self._fetched_at = started


class JWTValidator:
    """Validator for JWTs, to pass to `HTTPBearerAuth` or an OAuth 2.0 source.

    Needs the `jwt` extra. Give either `secret` (tokens you sign) or
    `jwks_url` (tokens from an identity provider). Keys from a JWKS are
    cached and refreshed when the provider rotates them; if the provider
    is down, cached keys keep working, and a cold start answers 503.

    A token whose `typ` or `token_use` claim marks it as a refresh, ID or
    logout token is refused (`not_access_token`), as the introspection
    validator does. Providers that mark their access tokens in the header
    can be held to it with `typ`.

    Args:
        secret: Shared HMAC key of at least 32 bytes.
        jwks_url: HTTPS URL of the provider's public keys.
        algorithms: Accepted algorithms; `["HS256"]` with a secret,
            `["RS256", "ES256"]` with a JWKS, where `HS*` is refused.
        audience: Expected `aud`: your API's own identifier. Required with
            a JWKS, since a provider signs every application's tokens with
            the same keys; pass `ANY_AUDIENCE` to skip the check on purpose.
            Do not use the client id of a front-end here: the ID tokens the
            provider hands that front-end carry it as `aud` too.
        issuer: Expected `iss`; not checked when unset.
        leeway: Clock-skew tolerance in seconds for `exp`, `nbf` and `iat`.
        required_claims: Claims every token must carry.
        typ: Expected JWT header `typ`, e.g. `"at+jwt"` for a provider
            issuing [RFC 9068](https://datatracker.ietf.org/doc/html/rfc9068)
            access tokens. Compared case-insensitively, with or without the
            `application/` prefix. Not checked when unset.
        scopes_claim: Claim holding granted scopes: a space-separated string
            (`scope`) or a list (`scp`, `roles`). A missing route scope is a 403.
        claims_to_identity: Sync or async callable turning the verified
            claims into your identity; the claims are returned otherwise.
        jwks_cache_ttl: How long fetched keys are cached, in seconds.
        jwks_refresh_cooldown: Minimum delay between key fetches, in seconds.
        timeout: Timeout of the key fetch, in seconds.

    Raises:
        ValueError: On an invalid configuration, such as both or neither of
            `secret` and `jwks_url`, a short secret, a JWKS without `audience`,
            a negative `leeway`, or an empty `typ`.
    """

    ANY_AUDIENCE: ClassVar[AnyAudience] = AnyAudience.ANY
    """Explicit `audience` opt-out: accept a token whatever its `aud`."""

    def __init__(
        self,
        *,
        secret: str | None = None,
        jwks_url: str | None = None,
        algorithms: Sequence[str] | None = None,
        audience: str | Sequence[str] | AnyAudience | None = None,
        issuer: str | None = None,
        leeway: float = 0.0,
        required_claims: Sequence[str] = ("exp",),
        typ: str | None = None,
        scopes_claim: str = "scope",
        claims_to_identity: Callable[[dict[str, Any]], Any] | None = None,
        jwks_cache_ttl: float = 3600.0,
        jwks_refresh_cooldown: float = 30.0,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._jwt = _import_pyjwt()
        if (secret is None) == (jwks_url is None):
            raise ValueError("provide exactly one of 'secret' or 'jwks_url'")
        require_nonnegative_seconds(leeway, "leeway")
        if typ is not None:
            if not typ:
                raise ValueError("typ must be a non-empty string")
            typ = _normalize_typ(typ)
        self._typ = typ
        if secret is not None:
            if len(secret.encode()) < _MIN_SECRET_BYTES:
                raise ValueError(
                    f"secret must be at least {_MIN_SECRET_BYTES} bytes of "
                    "high-entropy material (e.g. secrets.token_urlsafe(32))"
                )
            self._algorithms = list(algorithms or ["HS256"])
        else:
            _require_https(jwks_url or "", "jwks_url")
            self._algorithms = list(algorithms or ["RS256", "ES256"])
            _reject_symmetric(self._algorithms, "jwks_url")
            if not audience:
                raise ValueError(
                    "audience is required with jwks_url: the provider's keys "
                    "also sign tokens for its other clients and tenants. Pass "
                    "audience=JWTValidator.ANY_AUDIENCE to skip the check"
                )
        if audience is AnyAudience.ANY:
            audience = None
        self._secret = secret
        self._audience = audience
        self._issuer = issuer
        self._leeway = leeway
        self._decode_options = {
            "require": list(required_claims),
            "verify_aud": audience is not None,
            "verify_iss": issuer is not None,
        }
        self._scopes_claim = scopes_claim
        errors = self._jwt.exceptions
        self._decode_reasons = (
            (errors.ExpiredSignatureError, "expired"),
            (errors.ImmatureSignatureError, "not_yet_valid"),
            (errors.InvalidAudienceError, "invalid_audience"),
            (errors.InvalidIssuerError, "invalid_issuer"),
            (errors.MissingRequiredClaimError, "missing_claim"),
            (errors.InvalidSignatureError, "invalid_signature"),
            (errors.InvalidAlgorithmError, "invalid_algorithm"),
        )
        self._claims_to_identity = (
            ensure_async(claims_to_identity) if claims_to_identity else None
        )
        self._key_set = (
            _JWKSKeySet(
                self._jwt,
                jwks_url,
                self._algorithms,
                cache_ttl=jwks_cache_ttl,
                refresh_cooldown=jwks_refresh_cooldown,
                timeout=timeout,
            )
            if jwks_url is not None
            else None
        )

    async def __call__(self, token: str, scopes: list[str] | None = None) -> Any:
        """Verify a token and return the identity.

        Raises:
            UnauthorizedError: If the signature or a claim is invalid (401).
            ForbiddenError: If the token lacks a scope the route requires (403).
            HTTPException: 503 if the keys cannot be fetched and none are cached.
        """
        if self._key_set is None:
            key: Any = self._secret
        else:
            key = await self._resolve_jwks_key(self._key_set, token)
        try:
            decoded = self._jwt.decode_complete(
                token,
                key=key,
                algorithms=self._algorithms,
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options=self._decode_options,
            )
        except (self._jwt.exceptions.PyJWTError, TypeError, ValueError) as exc:
            raise refusal(UnauthorizedError(), self._decode_reason(exc)) from None
        claims = decoded["payload"]
        self._reject_other_kinds(decoded["header"], claims)
        if scopes:
            require_scopes(claims, self._scopes_claim, scopes)
        record_verified_jkt(claims)
        if self._claims_to_identity is not None:
            return await self._claims_to_identity(claims)
        return claims

    def _reject_other_kinds(
        self, header: dict[str, Any], claims: dict[str, Any]
    ) -> None:
        """Refuse a verified token that is not an access token."""
        if self._typ is not None:
            typ = header.get("typ")
            if not isinstance(typ, str) or _normalize_typ(typ) != self._typ:
                raise refusal(UnauthorizedError(), "not_access_token")
        reject_other_token_kinds(claims)

    def _decode_reason(self, exc: Exception) -> str:
        """The reason code of a failed decode, by PyJWT exception class."""
        for error_cls, reason in self._decode_reasons:
            if isinstance(exc, error_cls):
                return reason
        return "invalid_token"

    @staticmethod
    async def _resolve_jwks_key(key_set: _JWKSKeySet, token: str) -> Any:
        """Resolve the verification key for `token` from the cached JWKS."""
        try:
            return await key_set.key_for_token(token)
        except _MalformedToken:
            raise refusal(UnauthorizedError(), "malformed") from None
        except _UnknownKey:
            raise refusal(UnauthorizedError(), "unknown_key") from None
        except _JWKSUnavailable as exc:
            raise service_unavailable("jwks_unavailable") from exc
