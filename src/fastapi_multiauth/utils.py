"""Standalone helpers: public token utilities plus internal source helpers."""

import base64
import copy
import functools
import hashlib
import hmac
import inspect
import logging
import math
import re
import secrets
import string
import threading
import time
import zlib
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any, TypeVar
from urllib.parse import urlsplit

import anyio
import anyio.to_thread
from anyio.lowlevel import current_token
from fastapi import HTTPException, status
from fastapi.requests import HTTPConnection

from .exceptions import ForbiddenError, UnauthorizedError


def b64url_encode(data: bytes) -> str:
    """Unpadded base64url, as JOSE, PKCE and the cookie payload carry bytes."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    """Decode unpadded base64url.

    Raises:
        ValueError: If `text` is not base64url.
    """
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def normalize_secret_keys(
    secret_key: str | Sequence[str], *, min_bytes: int
) -> list[str]:
    """Validate `secret_key`, one key or a list to rotate, into a list of keys.

    Raises:
        ValueError: If the list is empty or a key is shorter than `min_bytes`.
    """
    keys = [secret_key] if isinstance(secret_key, str) else list(secret_key)
    if not keys:
        raise ValueError("secret_key must contain at least one key")
    for key in keys:
        if len(key.encode()) < min_bytes:
            raise ValueError(
                f"each secret_key must be at least {min_bytes} bytes of "
                "high-entropy material (e.g. secrets.token_urlsafe(32))"
            )
    return keys


def require_positive_seconds(value: float, name: str) -> None:
    """Refuse a duration that is not a positive, finite number of seconds."""
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive, finite number of seconds")


def require_nonnegative_seconds(value: float, name: str) -> None:
    """Refuse a duration that is not a finite, non-negative number of seconds."""
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a finite, non-negative number of seconds")


_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def url_origin(url: str) -> str | None:
    """The `scheme://host[:port]` of `url`, normalized.

    Returns:
        The origin lowercased, without its scheme's default port, or `None`
        if `url` has no scheme or host, or an invalid port.
    """
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme, host = parts.scheme.lower(), parts.hostname
    if not scheme or not host:
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}"


def normalize_origin(origin: str, label: str) -> str:
    """Validate a configured origin, `scheme://host[:port]`, and normalize it.

    Returns:
        The origin lowercased, without its scheme's default port.

    Raises:
        ValueError: If `origin` is not an http(s) origin, or has a path,
            a trailing slash or credentials. `label` names it in the message.
    """
    lowered = origin.lower()
    parts = urlsplit(lowered)
    normalized = url_origin(lowered)
    if (
        parts.scheme not in ("http", "https")
        or normalized is None
        or "@" in parts.netloc
        or lowered != f"{parts.scheme}://{parts.netloc}"
    ):
        raise ValueError(
            f"{label} must be an origin such as 'https://app.example.com', "
            f"without path or trailing slash (got {origin!r})"
        )
    return normalized


def hash_token(token: str) -> str:
    """Return the SHA-256 hex digest of a token, to store instead of the token.

    Right for random tokens, which cannot be guessed. Never use it for
    passwords.

    Args:
        token: The token, prefix included.

    Returns:
        A 64-character lowercase hex digest.
    """
    return hashlib.sha256(token.encode()).hexdigest()


def verify_token_hash(token: str, stored_hash: str) -> bool:
    """Check a token against a stored hash, in constant time.

    Args:
        token: The token presented by the client.
        stored_hash: The digest stored with `hash_token()`.

    Returns:
        `True` if the token matches.
    """
    return hmac.compare_digest(hash_token(token), stored_hash)


_BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
_CHECKSUM_LENGTH = 6


def _base62(value: int, width: int) -> str:
    """`value` in base62, zero-padded to `width` characters."""
    digits = []
    for _ in range(width):
        value, digit = divmod(value, 62)
        digits.append(_BASE62[digit])
    return "".join(reversed(digits))


def _checksum(body: str) -> str:
    """The CRC32 of `body` in base62, six characters."""
    return _base62(zlib.crc32(body.encode()), _CHECKSUM_LENGTH)


def checksum_token_generator(nbytes: int = 32) -> str:
    """Generate a token body ending in a CRC32 checksum, GitHub-style.

    Pass it as `HTTPBearerAuth(..., token_generator=checksum_token_generator)`
    and check tokens with `verify_token_checksum()`. The checksum filters
    typos; it is not a security mechanism.

    Args:
        nbytes: Bytes of random entropy in the body.

    Returns:
        A base62 body followed by a six-character checksum: 49 characters
        at the default `nbytes`.

    Raises:
        ValueError: If `nbytes` is not positive.
    """
    if nbytes < 1:
        raise ValueError("nbytes must be a positive number of bytes")
    length = math.ceil(nbytes * 8 / math.log2(len(_BASE62)))
    body = _base62(int.from_bytes(secrets.token_bytes(nbytes)), length)
    return body + _checksum(body)


def verify_token_checksum(token: str, *, prefix: str | None = None) -> bool:
    """Check the checksum of a token made by `checksum_token_generator()`.

    Call it first in the validator to refuse a typo before the lookup.
    Anyone can compute a checksum, so passing proves nothing else.

    Args:
        token: The token as presented, prefix included.
        prefix: The source's prefix, stripped before the check.

    Returns:
        `True` if the token has the prefix, an alphanumeric body, and the
        right checksum.
    """
    if prefix is not None:
        if not token.startswith(prefix):
            return False
        token = token[len(prefix) :]
    body, checksum = token[:-_CHECKSUM_LENGTH], token[-_CHECKSUM_LENGTH:]
    if not body or not (token.isascii() and token.isalnum()):
        return False
    return _checksum(body) == checksum


_HTTPError = TypeVar("_HTTPError", bound=HTTPException)

_REFUSAL_REASON = "_fastapi_multiauth_reason"


def refusal(exc: _HTTPError, reason: str) -> _HTTPError:
    """Tag `exc` with the reason code logged when it refuses a request."""
    setattr(exc, _REFUSAL_REASON, reason)
    return exc


_RECORDED = "fastapi_multiauth.replay_recorded"


async def first_use(
    replay_check: Callable[[str, float], Awaitable[Any]],
    key: str,
    expires_at: float,
    request: HTTPConnection | None,
) -> bool:
    """Record `key` with `replay_check`, `False` when another request used it.

    A key this request already recorded with the same `replay_check` passes:
    FastAPI runs a dependency once per set of scopes, so one request can
    check the same proof twice. Another check never shares the memo, or a
    DPoP `jti` could pose as a webhook's key.
    """
    recorded = (
        request.scope.setdefault(_RECORDED, set()) if request is not None else set()
    )
    entry = (replay_check, key)
    if entry in recorded:
        return True
    if not await replay_check(key, expires_at):
        return False
    recorded.add(entry)
    return True


def refusal_reason(exc: HTTPException) -> str:
    """The reason code of a refusal, derived from its status when untagged."""
    reason = getattr(exc, _REFUSAL_REASON, None)
    if reason is not None:
        return reason
    if exc.status_code == 401:
        return "rejected"
    if exc.status_code == 403:
        return "forbidden"
    return "error"


def log_decision(
    logger: logging.Logger,
    level: int,
    reason: str,
    *,
    source: str,
    scheme: str | None,
    status: int | None = None,
) -> None:
    """Log one authentication decision, never the credential or the identity.

    Args:
        logger: The deciding module's logger.
        level: `WARNING` for a refusal, `DEBUG` for a success.
        reason: The decision's reason code (`"authenticated"` on success).
        source: Class name of the deciding source.
        scheme: Its OpenAPI security scheme name, `None` when it has none.
        status: The refusal's HTTP status, `None` when nothing was refused.
    """
    logger.log(
        level,
        "%s: %s",
        source,
        reason,
        extra={
            "auth_source": source,
            "auth_scheme": scheme,
            "auth_reason": reason,
            "auth_status": status,
        },
    )


def ensure_async(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap `fn` so it can always be awaited, regardless of sync or async."""
    if inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(
        getattr(fn, "__call__", None)  # noqa: B004 (detecting async __call__, not callability)
    ):
        return fn

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        result = await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs))
        if inspect.isawaitable(result):
            return await result
        return result

    return wrapper


class _Flight:
    """One call in flight and its outcome."""

    __slots__ = ("done", "error", "landed", "result")

    def __init__(self) -> None:
        self.done = anyio.Event()
        self.error: Exception | None = None
        self.landed = False
        self.result: Any = None


class SingleFlight:
    """Calls in flight, one per key and event loop, shared by the requests awaiting them.

    A request on another event loop makes its own call: nothing waits
    across threads.
    """

    def __init__(self) -> None:
        self._flights: dict[tuple[Any, Any], _Flight] = {}

    async def run(self, key: Any, call: Callable[[], Awaitable[Any]]) -> Any:
        """The outcome of `call()`, or of the call already in flight for `key`.

        A failure is raised to the requests sharing it as a copy.
        """
        slot = (current_token(), key)
        while (flight := self._flights.get(slot)) is not None:
            await flight.done.wait()
            if flight.error is not None:
                raise copy.copy(flight.error)
            if flight.landed:
                return flight.result
        flight = self._flights[slot] = _Flight()
        try:
            flight.result = await call()
            flight.landed = True
        except Exception as exc:
            flight.error = exc
            raise
        finally:
            del self._flights[slot]
            flight.done.set()
        return flight.result


class TTLCache:
    """A bounded cache of expiring entries, safe to share across threads.

    A read takes no lock. The entry stored first is evicted first.
    """

    def __init__(self, size: int) -> None:
        self._size = size
        self._entries: OrderedDict[Any, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, key: Any) -> Any | None:
        """The value stored for `key`, `None` when absent or expired."""
        entry = self._entries.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if time.monotonic() >= expires_at:
            with self._lock:
                self._entries.pop(key, None)
            return None
        return value

    def put(self, key: Any, value: Any, ttl: float) -> None:
        """Store `value` for `ttl` seconds, evicting the oldest entries past the size."""
        with self._lock:
            self._entries[key] = (time.monotonic() + ttl, value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._size:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        """Forget every entry."""
        with self._lock:
            self._entries.clear()


def granted_scopes(claims: dict[str, Any], claim: str) -> set[str]:
    """Read the scopes `claim`: a space-separated string or a list."""
    value = claims.get(claim)
    if isinstance(value, str):
        return set(value.split())
    if isinstance(value, (list, tuple)):
        return {item for item in value if isinstance(item, str)}
    return set()


def claims_jkt(identity: Any) -> Any:
    """The `cnf.jkt` of an identity that is the token's claims, `None` when absent."""
    if not isinstance(identity, (dict, Mapping)):
        return None
    cnf = identity.get("cnf")
    if cnf is None or not isinstance(cnf, (dict, Mapping)):
        return None
    return cnf.get("jkt")


class VerifiedBinding:
    """Where library validators report the `cnf.jkt` of the claims they verify."""

    __slots__ = ("jkt",)

    def __init__(self) -> None:
        self.jkt: Any = None


verified_jkt: ContextVar[VerifiedBinding | None] = ContextVar(
    "fastapi_multiauth.verified_jkt", default=None
)
"""The binding a bearer source is waiting on, `None` outside one.

A validator writes into the object rather than setting the variable: tasks
and threads started by a caller's own validator copy the context, and still
share the object. It is written before `claims_to_identity` runs, so the
source sees the binding when the identity no longer carries the claims.
"""


def record_verified_jkt(claims: Mapping[str, Any]) -> None:
    """Record the `cnf.jkt` of verified claims, the last verified ones winning."""
    binding = verified_jkt.get()
    if binding is not None:
        binding.jkt = claims_jkt(claims) if "cnf" in claims else None


_SURROGATE = re.compile("[\ud800-\udfff]")


def has_surrogate(text: str) -> bool:
    """Whether `text` holds a lone surrogate, which JSON allows and UTF-8 does not."""
    return _SURROGATE.search(text) is not None


def same_text(presented: str, expected: str) -> bool:
    """Compare untrusted text in constant time, lone surrogates included."""
    return hmac.compare_digest(
        presented.encode(errors="surrogatepass"),
        expected.encode(errors="surrogatepass"),
    )


def finite_number(value: Any) -> float | None:
    """`value` as a finite number, `None` when it is not one (booleans included)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return value if math.isfinite(value) else None
    except OverflowError:
        return None


def require_scopes(claims: dict[str, Any], claim: str, scopes: list[str]) -> None:
    """Refuse claims whose scopes `claim` lacks one of `scopes`, with a 403."""
    if set(scopes) - granted_scopes(claims, claim):
        raise refusal(ForbiddenError("Insufficient scope"), "insufficient_scope")


_OTHER_TOKEN_KINDS = {
    "typ": frozenset({"refresh", "offline", "id", "logout"}),
    "token_use": frozenset({"refresh_token", "id_token", "refresh", "id"}),
}


def reject_other_token_kinds(claims: Mapping[str, Any]) -> None:
    """Refuse claims describing a refresh, ID or logout token.

    Raises:
        UnauthorizedError: Tagged `not_access_token`, when `typ` or
            `token_use` names another kind of token.
    """
    for field, kinds in _OTHER_TOKEN_KINDS.items():
        kind = claims.get(field)
        if isinstance(kind, str) and kind.lower() in kinds:
            raise refusal(UnauthorizedError(), "not_access_token")


def service_unavailable(reason: str) -> HTTPException:
    """The 503 for a provider that cannot be reached, tagged with `reason`."""
    return refusal(
        HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Authentication temporarily unavailable",
        ),
        reason,
    )


def challenge_headers(challenge: str | None) -> dict[str, str] | None:
    """Build the `WWW-Authenticate` header dict for a 401 (RFC 7235 §4.1)."""
    if not challenge:
        return None
    return {"WWW-Authenticate": challenge}


def add_challenge(exc: HTTPException, challenge: str | None) -> None:
    """Attach a `WWW-Authenticate` challenge to a 401 that lacks one."""
    if exc.status_code != 401 or not challenge:
        return
    headers = dict(exc.headers or {})
    if "WWW-Authenticate" not in headers:
        headers["WWW-Authenticate"] = challenge
        exc.headers = headers


def credential_age(instant: Any) -> float | None:
    """Seconds since `instant`, or `None` when it is not a point in time.

    Epoch seconds or a `datetime` (naive read as UTC). Anything else,
    a missing or non-finite instant included, fails closed.
    """
    if isinstance(instant, datetime):
        if instant.tzinfo is None:
            instant = instant.replace(tzinfo=UTC)
        instant = instant.timestamp()
    elif isinstance(instant, bool) or not isinstance(instant, (int, float)):
        return None
    try:
        age = time.time() - instant
    except OverflowError:
        return None
    return age if math.isfinite(age) else None


def step_up_challenge(
    challenge: str | None,
    description: str,
    *,
    max_age: float | None = None,
    acr_values: tuple[str, ...] | None = None,
) -> dict[str, str] | None:
    """The RFC 9470 step-up `WWW-Authenticate` header, `None` without a challenge."""
    if not challenge:
        return None
    params = [
        'error="insufficient_user_authentication"',
        f'error_description="{description}"',
    ]
    if acr_values:
        params.append(f'acr_values="{" ".join(acr_values)}"')
    if max_age is not None:
        params.append(f'max_age="{max(1, int(max_age))}"')
    separator = ", " if " " in challenge else " "
    return challenge_headers(f"{challenge}{separator}{', '.join(params)}")


_SCHEME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


def authorization_scheme(request: HTTPConnection) -> str | None:
    """Return the lowercased scheme of the `Authorization` header, `None` without one.

    The scheme is the leading run of token characters (RFC 7230 §3.2.6),
    whatever follows it.
    """
    match = _SCHEME.match(request.headers.get("Authorization", ""))
    return match.group().lower() if match else None


def authorization_credential(request: HTTPConnection, scheme: str) -> str | None:
    """Extract the value of an `Authorization: <scheme> <value>` header.

    The scheme is matched case-insensitively (RFC 7235 §2.1). Returns `None`
    when the header is absent, carries a different scheme, or has an empty value.
    """
    authorization = request.headers.get("Authorization")
    if authorization is None:
        return None
    header_scheme, sep, value = authorization.partition(" ")
    if not sep or header_scheme.lower() != scheme:
        return None
    return value.strip() or None
