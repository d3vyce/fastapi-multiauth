"""Abstract base classes for authentication sources."""

import copy
import inspect
import logging
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, ClassVar, NamedTuple, Self

from fastapi import HTTPException
from fastapi.requests import HTTPConnection
from fastapi.security import SecurityScopes
from fastapi.security.base import SecurityBase

from fastapi_multiauth.exceptions import (
    InsufficientAuthenticationError,
    StaleCredentialError,
    UnauthorizedError,
)
from fastapi_multiauth.utils import (
    add_challenge,
    authorization_scheme,
    challenge_headers,
    credential_age,
    ensure_async,
    log_decision,
    refusal,
    refusal_reason,
    require_nonnegative_seconds,
    require_positive_seconds,
    step_up_challenge,
)

logger = logging.getLogger(__name__)

_AUTHENTICATED = "fastapi_multiauth.authenticated"

_RESERVED_KWARGS = {
    "scopes": "injected from the route by Security(..., scopes=[...])",
    "session_id": "injected by APIKeyCookieAuth(session_id=True)",
    "request": "injected when the validator declares a 'request' parameter",
}


def _reject_reserved_kwargs(kwargs: dict[str, Any]) -> None:
    """Reject validator kwargs the library injects itself."""
    for name, injected in _RESERVED_KWARGS.items():
        if name in kwargs:
            raise ValueError(
                f"'{name}' is a reserved validator kwarg ({injected}): "
                "the library sets it. Use a different keyword name."
            )


def _accepts_kwarg(fn: Callable[..., Any], name: str) -> bool:
    """Return whether `fn` declares a `name` parameter, `False` when uninspectable."""
    try:
        param = inspect.signature(fn).parameters.get(name)
    except (TypeError, ValueError):
        return False
    return param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )


def _unenforceable_scopes_error(
    owner: object, scopes: list[str], reason: str | None = None
) -> RuntimeError:
    """Error for scopes declared on a route that this source cannot check.

    Args:
        owner: The source (or combination) refusing the route.
        scopes: The scopes the route declared.
        reason: Why they cannot be checked, when it is not simply that this
            source's own validator does not accept them.
    """
    why = reason or "its validator does not declare a 'scopes' parameter"
    return RuntimeError(
        f"{type(owner).__name__} cannot enforce the security scopes "
        f"{scopes!r} declared on this route: {why}. "
        "Add one to the validator (or override authenticate_scoped()), "
        "or remove scopes=... from Security()."
    )


def _anonymous_scopes_error(owner: object, scopes: list[str]) -> RuntimeError:
    """Error for scopes declared on a route that also allows anonymous callers."""
    return RuntimeError(
        f"{type(owner).__name__} is optional() but this route declares the "
        f"security scopes {scopes!r}: an anonymous caller can never satisfy "
        "them, so the route would be gated or not depending on whether a "
        "credential was sent. Drop optional() or drop scopes=... from Security()."
    )


def _step_up_optional_error(owner: object, guard: str) -> ValueError:
    """Error for a dependency asking for both anonymous callers and a step-up."""
    return ValueError(
        f"{type(owner).__name__} cannot be both optional() and {guard}: an "
        "anonymous caller has proven no factor at all"
    )


def _wiring_error(owner: object) -> RuntimeError:
    """Error for `ensure_fresh()` on a credential `owner` did not authenticate."""
    return RuntimeError(
        f"{type(owner).__name__}.ensure_fresh() runs on a request carrying "
        "its credential, but it did not authenticate it: declare "
        "fresh_guard() after the auth dependency, or check authenticated() "
        "first when another source may have been used"
    )


def _freshness_window(
    sources: Sequence["AuthSource"],
    max_age: float,
    authenticated_at: Callable[..., Any] | None,
    leeway: float,
    caller: str,
) -> "_Freshness":
    """A checked freshness window, valid for every one of `sources`."""
    require_positive_seconds(max_age, "max_age")
    require_nonnegative_seconds(leeway, "leeway")
    if authenticated_at is None:
        for source in sources:
            if not source._dates_credentials():
                raise ValueError(
                    f"{type(source).__name__} cannot date a credential: "
                    f"{caller} needs authenticated_at=..."
                )
    return _Freshness(
        max_age=max_age,
        leeway=leeway,
        read=ensure_async(authenticated_at) if authenticated_at else None,
    )


def _step_up_optional_guard(owner: Any) -> str | None:
    """The step-up guard that keeps `owner` from being optional, if any."""
    if owner._freshness is not None:
        return "fresh()"
    if owner._assurance is not None:
        return "stepped_up()"
    return None


def _is_header_token(value: Any) -> bool:
    """Whether `value` fits a space-separated list inside a quoted-string."""
    return (
        isinstance(value, str)
        and bool(value)
        and value.isascii()
        and value.isprintable()
        and not any(char in value for char in ' "\\')
    )


def _validate_acr_values(acr_values: Sequence[str]) -> tuple[str, ...]:
    """Check `acr_values` can travel in the step-up challenge's quoted string."""
    if isinstance(acr_values, str):
        raise TypeError("acr_values must be a sequence of strings, not a string")
    values = tuple(acr_values)
    if not values:
        raise ValueError("acr_values must list at least one value")
    for value in values:
        if not _is_header_token(value):
            raise ValueError(
                f"each acr_values entry must be non-empty printable US-ASCII "
                f"without spaces, quotes or backslashes (got {value!r}): the "
                "values are space-separated inside a quoted-string (RFC 9470)"
            )
    return values


def _undeclared_scopes_error(
    owner: object, unknown: list[str], catalogue: dict[str, str]
) -> RuntimeError:
    """Error for route scopes missing from the source's published catalogue."""
    known = ", ".join(sorted(catalogue)) or "nothing"
    return RuntimeError(
        f"{type(owner).__name__} does not publish the security scopes "
        f"{unknown!r} declared on this route: its catalogue lists {known}. "
        "Add them to scopes={...} on the source, or correct the route."
    )


class _DocOnlyScheme(SecurityBase):
    """Inert stand-in for a `fastapi.security` scheme.

    Carries the scheme's OpenAPI metadata but never executes its parsing, so
    there is no second authentication path diverging from `extract()`.
    """

    def __init__(self, scheme: Any) -> None:
        self.model = scheme.model
        self.scheme_name = scheme.scheme_name

    async def __call__(self, request: HTTPConnection) -> None:
        return None


_SCHEME_CLASSES: dict[type, type] = {}


def _carry_scheme(dependency: Any, scheme: SecurityBase) -> None:
    """Make `dependency` itself the security scheme FastAPI puts in OpenAPI."""
    cls = type(dependency)
    promoted = _SCHEME_CLASSES.get(cls)
    if promoted is None:
        promoted = _SCHEME_CLASSES.setdefault(
            cls,
            type(
                cls.__name__,
                (cls, SecurityBase),
                {"__module__": cls.__module__, "__doc__": cls.__doc__},
            ),
        )
    dependency.__class__ = promoted
    dependency.model = scheme.model
    dependency.scheme_name = scheme.scheme_name


@dataclass(frozen=True, slots=True)
class _Freshness:
    """The window set by `fresh()`."""

    max_age: float
    leeway: float
    read: Callable[[Any], Awaitable[Any]] | None
    """Caller-supplied reader of the instant, `None` to use the source's own."""


async def _within(freshness: _Freshness, instant: Any, identity: Any) -> bool:
    """Whether a credential proven at `instant` falls inside `freshness`.

    `freshness.read`, when set, reads the instant off `identity` instead.
    """
    if freshness.read is not None:
        instant = await freshness.read(identity)
    age = credential_age(instant)
    return age is not None and (
        -freshness.leeway <= age <= freshness.max_age + freshness.leeway
    )


class _Record(NamedTuple):
    """What a source leaves in the request scope once it authenticated it."""

    source: "AuthSource"
    authenticated_at: Any
    """When the credential was proven, so `ensure_fresh()` never sees the credential."""
    identity: Any


@dataclass(frozen=True, slots=True)
class _Assurance:
    """The levels set by `stepped_up()`."""

    acr_values: tuple[str, ...]
    read: Callable[[Any], Awaitable[Any]] | None
    """Caller-supplied reader of the identity's `acr`, `None` to use the source's own."""


class AuthSource(ABC):
    """Base class for authentication sources.

    Subclass it to read a credential the built-in sources do not handle.
    Implement `extract()` and `authenticate()`; override `www_authenticate()`,
    `authenticated_at()`, `authenticated_acr()` or `authenticate_scoped()`
    when the source needs them, and set `authorization_scheme` on a source
    that reads the `Authorization` header.

    Args:
        scheme: A `fastapi.security` scheme describing the source in OpenAPI.
            Only its metadata is used; `extract()` always reads the credential.
    """

    scheme: SecurityBase | None
    authorization_scheme: str | None = None
    """The `Authorization` scheme this source reads, lowercased: `"*"` for any
    scheme, `None` when it does not read the header. Under `MultiAuth`, a
    header of a scheme a source reads, which no such source takes, is refused
    instead of passing to a cookie or an API key."""
    _optional: bool = False
    _scope_catalogue: dict[str, str] | None = None
    """The scopes this source publishes to OpenAPI, `None` when it has none."""
    _freshness: _Freshness | None = None
    _assurance: _Assurance | None = None
    _csrf: bool | None = None
    """Whether cross-origin requests are refused, `None` when the source does not say."""
    _lineage: object | None = None
    """Shared by a source and its copies, to recognise what any of them authenticated."""
    _logger: ClassVar[logging.Logger] = logger
    """Where this source logs its decisions: its module's logger."""

    def __init_subclass__(cls, **kwargs: Any) -> None:
        """Log a library source under its own module's logger."""
        super().__init_subclass__(**kwargs)
        if cls.__module__.startswith(f"{__package__}."):
            cls._logger = logging.getLogger(cls.__module__)

    def __init__(self, scheme: Any = None) -> None:
        self._lineage = object()
        self.scheme = _DocOnlyScheme(scheme) if scheme is not None else None
        if self.scheme is not None:
            _carry_scheme(self, self.scheme)

        parameters = [
            inspect.Parameter(
                "request",
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                annotation=HTTPConnection,
            ),
            inspect.Parameter(
                "security_scopes",
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                annotation=SecurityScopes,
            ),
        ]
        self.__signature__ = inspect.Signature(parameters, return_annotation=Any)

    @abstractmethod
    async def extract(self, request: HTTPConnection) -> str | None:
        """Return the credential found in the request, without validating it.

        Return `None`, never an empty string, when the credential is absent,
        empty, or belongs to another source: this is what lets `MultiAuth` try
        the next source and `optional()` serve an anonymous caller.
        """

    @abstractmethod
    async def authenticate(self, credential: str) -> Any:
        """Validate a credential and return the identity, or raise to refuse it."""

    def www_authenticate(self) -> str | None:
        """Return the `WWW-Authenticate` challenge sent with this source's 401s.

        Returns:
            The challenge, or `None` when the scheme has none (cookies, API keys).
        """
        return None

    async def authenticate_scoped(
        self,
        credential: str,
        scopes: list[str],
        *,
        request: HTTPConnection | None = None,
    ) -> Any:
        """Validate a credential against the scopes the route declares.

        The default refuses any route that declares scopes, since
        `authenticate()` cannot check them. Override it to enforce scopes or
        to use the request.

        Args:
            credential: The credential returned by `extract()`.
            scopes: The scopes declared on the route, empty when there are none.
            request: The request or WebSocket being authenticated, `None`
                when called outside one.
        """
        if scopes:  # fail closed: plain authenticate() cannot check scopes
            raise _unenforceable_scopes_error(self, scopes)
        return await self.authenticate(credential)

    def _enforces_scopes(self) -> bool:
        """Whether route-declared scopes reach an actual check in this source."""
        return type(self).authenticate_scoped is not AuthSource.authenticate_scoped

    async def _authenticate_with_challenge(
        self,
        credential: str,
        scopes: list[str],
        *,
        request: HTTPConnection,
    ) -> Any:
        """Authenticate, attaching this source's challenge to any 401 raised.

        A validator that returns `None` or `False` refuses the credential: a
        lookup that found nothing, or a comparison that failed, must never
        pass for an identity. Freshness is checked after the credential: an
        invalid one is refused as invalid, not as stale. Every outcome is logged.

        What is recorded for `ensure_fresh()` is when the credential was
        proven, not the credential itself, so the record never holds it.
        """
        try:
            identity = await self.authenticate_scoped(
                credential, scopes, request=request
            )
            if identity is None or identity is False:
                raise refusal(UnauthorizedError(), "no_identity")
            instant = self._credential_authenticated_at(credential, request)
            await self._enforce_step_up(credential, identity, request, instant)
        except HTTPException as exc:
            add_challenge(exc, self.www_authenticate())
            self._log(logging.WARNING, refusal_reason(exc), exc.status_code)
            raise
        records = request.scope.get(_AUTHENTICATED)
        if records is None:
            records = request.scope[_AUTHENTICATED] = {}
        records[self._record_key()] = _Record(self, instant, identity)
        if self._logger.isEnabledFor(logging.DEBUG):
            self._log(logging.DEBUG, "authenticated")
        return identity

    def _unauthorized(self, reason: str, level: int) -> UnauthorizedError:
        """Log and build a 401 carrying this source's challenge."""
        self._log(level, reason, 401)
        return UnauthorizedError(headers=challenge_headers(self.www_authenticate()))

    def _declines_authorization(self, request: HTTPConnection) -> bool:
        """Whether `request`, which `extract()` found nothing in, has a header of this scheme."""
        scheme = authorization_scheme(request)
        return scheme is not None and self.authorization_scheme in (scheme, "*")

    def _log(self, level: int, reason: str, status: int | None = None) -> None:
        """Log one decision of this source."""
        log_decision(
            self._logger,
            level,
            reason,
            source=type(self).__name__,
            scheme=self.scheme.scheme_name if self.scheme is not None else None,
            status=status,
        )

    def optional(self) -> Self:
        """Return a copy that yields `None` instead of a 401 when no credential is sent.

        A credential that is sent and refused still gets its 401 or 403, as
        does an `Authorization` header of this source's scheme it does not
        take, such as a token without the expected prefix.

        Raises:
            ValueError: On a copy made by `fresh()` or `stepped_up()`.
        """
        guard = _step_up_optional_guard(self)
        if guard is not None:
            raise _step_up_optional_error(self, guard)
        clone = copy.copy(self)
        clone._optional = True
        return clone

    def authenticated_at(self, credential: str) -> Any:
        """Return when a credential was proven, for `fresh()`.

        Override it in a source that can date its own credentials, as the
        signed cookie does. It runs on every authenticated request, whether
        or not the route asks for freshness, since `ensure_fresh()` may ask
        later: return `None` rather than raise for a credential it cannot date.

        Args:
            credential: The credential returned by `extract()`.

        Returns:
            Epoch seconds or a `datetime`, `None` when the source cannot tell.
        """
        return None

    def _dates_credentials(self) -> bool:
        """Whether this source can date a credential without a caller's help."""
        return type(self).authenticated_at is not AuthSource.authenticated_at

    def fresh(
        self,
        max_age: float,
        *,
        authenticated_at: Callable[..., Any] | None = None,
        leeway: float = 0.0,
    ) -> Self:
        """Return a copy that refuses a credential proven more than `max_age` ago.

        The refusal is a 401 with the [RFC 9470](https://datatracker.ietf.org/doc/html/rfc9470)
        `max_age` challenge. Composes with `stepped_up()` into one challenge.

        Args:
            max_age: Freshness window in seconds.
            authenticated_at: Sync or async callable taking the identity and
                returning when it was proven, as epoch seconds or a `datetime`
                (naive means UTC). Required when the source cannot date its
                credentials, and overrides `authenticated_at()` when given.
                A `None` result refuses the request.
            leeway: Clock-skew tolerance in seconds. It applies both ways: an
                instant further than `leeway` in the future is refused too.

        Raises:
            ValueError: If `max_age` is not positive, `leeway` is negative,
                either is not finite, the copy is `optional()` or already has
                a window, or the credential cannot be dated.
        """
        if self._optional:
            raise _step_up_optional_error(self, "fresh()")
        if self._freshness is not None:
            raise ValueError(
                f"{type(self).__name__} already has a freshness window: call "
                "fresh() once, on the source or on the MultiAuth"
            )
        clone = copy.copy(self)
        clone._freshness = _freshness_window(
            (self,), max_age, authenticated_at, leeway, "fresh()"
        )
        return clone

    def authenticated(self, request: HTTPConnection) -> bool:
        """Whether this source, or a copy of it, authenticated `request`.

        Lets a route served by several sources tell which one was used, e.g.
        to check freshness only for a cookie session.
        """
        return self._record_key() in request.scope.get(_AUTHENTICATED, ())

    def _record_key(self) -> object:
        """Where this source records what it authenticated in the request scope."""
        return self._lineage or self

    async def ensure_fresh(
        self,
        request: HTTPConnection,
        max_age: float,
        *,
        authenticated_at: Callable[..., Any] | None = None,
        leeway: float = 0.0,
    ) -> None:
        """Refuse `request` if this source authenticated it more than `max_age` ago.

        The `fresh()` check, for a handler that only knows once the body is
        parsed whether it needs a recent login. It reads what this source
        recorded when it authenticated the request: the validator never runs again.

        Args:
            request: The request this source authenticated.
            max_age: Freshness window in seconds.
            authenticated_at: As in `fresh()`, applied to the recorded identity.
            leeway: As in `fresh()`.

        Raises:
            StaleCredentialError: If the credential is too old or cannot be
                dated, with the same `max_age` and challenge as `fresh()`.
            UnauthorizedError: If the request carries no credential for this source.
            RuntimeError: If it carries one this source did not authenticate.
            ValueError: As `fresh()`, for the arguments.
        """
        await self._ensure_fresh(
            request,
            _freshness_window(
                (self,), max_age, authenticated_at, leeway, "ensure_fresh()"
            ),
        )

    def fresh_guard(
        self,
        max_age: float,
        *,
        authenticated_at: Callable[..., Any] | None = None,
        leeway: float = 0.0,
    ) -> Callable[[HTTPConnection], Awaitable[None]]:
        """Return a dependency running `ensure_fresh()`, for a whole route.

        Unlike `fresh()`, it adds a check after the route's own auth
        dependency instead of replacing it, so the validator runs once. It
        must come after that dependency: a parameter after it, or later in
        the same `dependencies=[...]` list.

        Raises:
            ValueError: As `fresh()`, for the arguments.
        """
        window = _freshness_window(
            (self,), max_age, authenticated_at, leeway, "fresh_guard()"
        )

        async def guard(request: HTTPConnection) -> None:
            await self._ensure_fresh(request, window)

        return guard

    async def _ensure_fresh(self, request: HTTPConnection, window: _Freshness) -> None:
        """Refuse `request` outside `window`, from what authentication recorded."""
        record = request.scope.get(_AUTHENTICATED, {}).get(self._record_key())
        if record is None:
            if await self.extract(request) is not None:
                raise _wiring_error(self)
            raise self._unauthorized("missing_credential", logging.INFO)
        await self._check_record(request, record, window)

    async def _check_record(
        self, request: HTTPConnection, record: _Record, window: _Freshness
    ) -> None:
        """Refuse the recorded authentication when it falls outside `window`."""
        if not await _within(window, record.authenticated_at, record.identity):
            assurance = record.source._assurance
            exc = refusal(
                self._challenge_error(
                    StaleCredentialError,
                    window.max_age,
                    assurance.acr_values if assurance else None,
                ),
                "stale",
            )
            self._log(logging.WARNING, "stale", exc.status_code)
            raise exc

    def authenticated_acr(self, credential: str) -> Any:
        """Return the `acr` a credential was proven at, for `stepped_up()`.

        Override it in a source that carries the level in its own
        credentials, as the signed cookie does.

        Args:
            credential: The credential returned by `extract()`.

        Returns:
            The level, `None` when the source cannot tell.
        """
        return None

    def _carries_acr(self) -> bool:
        """Whether this source can read a credential's level without a caller's help."""
        return type(self).authenticated_acr is not AuthSource.authenticated_acr

    def stepped_up(
        self,
        acr_values: Sequence[str],
        *,
        acr: Callable[..., Any] | None = None,
    ) -> Self:
        """Return a copy that refuses a credential not proven at one of `acr_values`.

        The refusal is a 401 with the [RFC 9470](https://datatracker.ietf.org/doc/html/rfc9470)
        `acr_values` challenge. Composes with `fresh()` into one challenge.

        Args:
            acr_values: The accepted authentication context class references;
                any one of them passes.
            acr: Sync or async callable taking the identity and returning the
                `acr` it achieved, e.g. `lambda claims: claims.get("acr")`.
                Required when the source cannot read the level itself, and
                overrides `authenticated_acr()` when given. Any value outside
                `acr_values`, `None` included, refuses the request.

        Raises:
            TypeError: If `acr_values` is a bare string.
            ValueError: If `acr_values` is empty or holds a value that cannot
                be sent in a header (whitespace, quotes, backslashes,
                non-ASCII), the copy is `optional()` or already has levels,
                or the level cannot be read.
        """
        values = _validate_acr_values(acr_values)
        if self._optional:
            raise _step_up_optional_error(self, "stepped_up()")
        if self._assurance is not None:
            raise ValueError(
                f"{type(self).__name__} already has acr_values: call "
                "stepped_up() once, on the source or on the MultiAuth"
            )
        if acr is None and not self._carries_acr():
            raise ValueError(
                f"{type(self).__name__} cannot read a credential's level: "
                "stepped_up() needs acr=..."
            )
        clone = copy.copy(self)
        clone._assurance = _Assurance(
            acr_values=values, read=ensure_async(acr) if acr else None
        )
        return clone

    async def _enforce_step_up(
        self,
        credential: str,
        identity: Any,
        request: HTTPConnection | None,
        instant: Any,
    ) -> None:
        """Refuse an identity outside the `fresh()` window or `stepped_up()` levels.

        `instant` is what `_credential_authenticated_at()` read for the credential.
        """
        freshness, assurance = self._freshness, self._assurance
        if freshness is not None and not await _within(freshness, instant, identity):
            raise refusal(self._step_up_error(StaleCredentialError), "stale")
        if assurance is not None:
            if assurance.read is not None:
                achieved = await assurance.read(identity)
            else:
                achieved = self._credential_acr(credential, request)
            if achieved not in assurance.acr_values:
                raise refusal(
                    self._step_up_error(InsufficientAuthenticationError),
                    "insufficient_acr",
                )

    def _credential_authenticated_at(
        self, credential: str, request: HTTPConnection | None
    ) -> Any:
        """`authenticated_at()` for the guards, which also know the request."""
        return self.authenticated_at(credential)

    def _credential_acr(self, credential: str, request: HTTPConnection | None) -> Any:
        """`authenticated_acr()` for the guards, which also know the request."""
        return self.authenticated_acr(credential)

    def _step_up_error(
        self, error_cls: type[InsufficientAuthenticationError]
    ) -> InsufficientAuthenticationError:
        """The refusal, its challenge listing every step-up requirement."""
        return self._challenge_error(
            error_cls,
            self._freshness.max_age if self._freshness else None,
            self._assurance.acr_values if self._assurance else None,
        )

    def _challenge_error(
        self,
        error_cls: type[InsufficientAuthenticationError],
        max_age: float | None,
        acr_values: tuple[str, ...] | None,
    ) -> InsufficientAuthenticationError:
        """A step-up refusal asking for `max_age` and `acr_values`."""
        return error_cls(
            headers=step_up_challenge(
                self.www_authenticate(),
                error_cls.error_description,
                max_age=max_age,
                acr_values=acr_values,
            ),
            max_age=max_age,
            acr_values=acr_values,
        )

    def _reject_undeclared_scopes(self, scopes: list[str]) -> None:
        """Refuse a route declaring scopes this source never published."""
        catalogue = self._scope_catalogue
        if catalogue is None:
            return
        unknown = [scope for scope in scopes if scope not in catalogue]
        if unknown:
            raise _undeclared_scopes_error(self, unknown, catalogue)

    async def dispatch(self, request: HTTPConnection, scopes: list[str]) -> Any:
        """Authenticate a request: extract the credential, then validate it.

        Args:
            request: The request or WebSocket being authenticated.
            scopes: The scopes declared on the route.

        Raises:
            UnauthorizedError: If no credential is present. Every 401 carries
                this source's `WWW-Authenticate` challenge.
            RuntimeError: If an `optional()` copy guards a route declaring
                scopes, which an anonymous caller could never satisfy.
        """
        if scopes:
            if self._optional:
                raise _anonymous_scopes_error(self, scopes)
            self._reject_undeclared_scopes(scopes)
        credential = await self.extract(request)
        if credential is None:
            if self._optional:
                if self._declines_authorization(request):
                    raise self._unauthorized("unclaimed_authorization", logging.WARNING)
                self._log(logging.DEBUG, "anonymous")
                return None
            raise self._unauthorized("missing_credential", logging.INFO)
        return await self._authenticate_with_challenge(
            credential, scopes, request=request
        )

    async def __call__(self, **kwargs: Any) -> Any:
        """FastAPI dependency dispatch."""
        return await self.dispatch(kwargs["request"], kwargs["security_scopes"].scopes)


class ValidatedAuthSource(AuthSource):
    """Base class for sources that hand their credential to a validator.

    It provides the validator plumbing shared by the built-in sources:
    sync and async validators, `require()`, and the `scopes`,
    `session_id` and `request` arguments. Subclasses implement `extract()`.

    Args:
        validator: Sync or async callable returning the identity, or raising to refuse.
        scheme: A `fastapi.security` scheme describing the source in OpenAPI.
        **kwargs: Keyword arguments passed to the validator on every call.
    """

    def __init__(
        self,
        validator: Callable[..., Any],
        scheme: Any = None,
        /,
        **kwargs: Any,
    ) -> None:
        _reject_reserved_kwargs(kwargs)
        self._validator = ensure_async(validator)
        self._accepts_scopes = _accepts_kwarg(validator, "scopes")
        self._accepts_request = _accepts_kwarg(validator, "request")
        self._kwargs = kwargs
        super().__init__(scheme)

    async def _call_validator(
        self,
        *args: Any,
        scopes: list[str],
        request: HTTPConnection | None = None,
        **injected: Any,
    ) -> Any:
        """Invoke the validator with scope, request and configured kwargs forwarding."""
        if self._accepts_scopes:
            injected["scopes"] = scopes
        elif scopes:  # fail closed: the validator cannot check them
            raise _unenforceable_scopes_error(self, scopes)
        if self._accepts_request:
            injected["request"] = request
        return await self._validator(*args, **self._kwargs, **injected)

    async def authenticate(
        self, credential: str, *, request: HTTPConnection | None = None
    ) -> Any:
        """Validate a credential and return the identity, ignoring route scopes."""
        return await self.authenticate_scoped(credential, [], request=request)

    async def authenticate_scoped(
        self,
        credential: str,
        scopes: list[str],
        *,
        request: HTTPConnection | None = None,
    ) -> Any:
        """Validate a credential, passing the route's scopes and request on."""
        return await self._call_validator(credential, scopes=scopes, request=request)

    def _enforces_scopes(self) -> bool:
        """The validator is the authority: every source funnels into it."""
        return self._accepts_scopes

    def require(self, **kwargs: Any) -> Self:
        """Return a copy that passes extra keyword arguments to the validator.

        Args:
            **kwargs: Keyword arguments added to, or overriding, the source's own.

        Raises:
            ValueError: If a reserved name (`scopes`, `session_id`, `request`)
                is passed.
        """
        _reject_reserved_kwargs(kwargs)
        clone = copy.copy(self)
        clone._kwargs = {**self._kwargs, **kwargs}
        return clone
