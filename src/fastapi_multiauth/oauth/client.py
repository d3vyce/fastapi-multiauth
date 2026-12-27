"""OAuth 2.0 / OIDC network operations: discovery, code exchange, userinfo."""

import contextlib
import functools
from typing import Any, Literal, NamedTuple
from urllib.parse import urlsplit

import httpx

from .._http import DEFAULT_TIMEOUT, _get_json, _require_https
from .._imports import require_extra
from ..exceptions import OAuthDiscoveryError, OAuthExchangeError, OAuthUserinfoError
from ..utils import SingleFlight, TTLCache

__all__ = [
    "OIDCEndpoints",
    "oauth_exchange_code",
    "oauth_fetch_userinfo",
    "oauth_resolve_provider_urls",
]

_DISCOVERY_SUFFIX = "/.well-known/openid-configuration"
_DISCOVERY_CACHE_TTL = 3600
_DISCOVERY_CACHE_SIZE = 32

TokenEndpointAuthMethod = Literal["client_secret_post", "client_secret_basic"]


class OIDCEndpoints(NamedTuple):
    """Endpoints read from a provider's discovery document.

    Every URL has been checked to be HTTPS (loopback hosts excepted, for a
    loopback discovery URL), and `issuer` to match the discovery URL. Optional
    fields are `None` when the provider does not advertise them.
    `iss_parameter_supported` says whether the provider's callbacks always carry `iss`,
    for `oauth_validate_issuer()`.
    """

    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str | None
    jwks_uri: str | None
    end_session_endpoint: str | None
    issuer: str
    iss_parameter_supported: bool = False


def _validate_issuer(discovery_url: str, issuer: Any) -> str:
    """Check the discovery document claims the issuer it was fetched from."""
    if not isinstance(issuer, str) or not issuer:
        raise OAuthDiscoveryError(
            f"discovery document has no usable 'issuer' (got {issuer!r})"
        )
    claimed = issuer.rstrip("/")
    parts = urlsplit(discovery_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path.rstrip("/")
    if path.endswith(_DISCOVERY_SUFFIX):
        expected = (origin + path.removesuffix(_DISCOVERY_SUFFIX)).rstrip("/")
        if claimed != expected:
            raise OAuthDiscoveryError(
                f"discovery document issuer {issuer!r} does not match the "
                f"expected issuer {expected!r} derived from the discovery URL"
            )
    elif claimed != origin and not claimed.startswith(f"{origin}/"):
        raise OAuthDiscoveryError(
            f"discovery document issuer {issuer!r} is not served by "
            f"{origin!r}, the origin the document was fetched from"
        )
    return issuer


@functools.lru_cache(maxsize=1)
def _import_httpx_oauth() -> Any:
    """Import `httpx_oauth.oauth2` lazily (the optional `oauth` extra)."""
    try:
        from httpx_oauth import oauth2
    except ImportError:  # pragma: no cover
        require_extra("httpx-oauth", "oauth")
    return oauth2


@functools.lru_cache(maxsize=1)
def _oauth2_client_class() -> type:
    """Return an httpx-oauth `OAuth2` subclass with an explicit timeout."""

    class _TimeoutOAuth2(_import_httpx_oauth().OAuth2):
        """OAuth2 client whose HTTP calls run under an explicit timeout."""

        def __init__(
            self,
            client_id: str,
            client_secret: str,
            access_token_endpoint: str,
            timeout: float,
            token_endpoint_auth_method: TokenEndpointAuthMethod,
            client: httpx.AsyncClient | None,
        ) -> None:
            super().__init__(
                client_id,
                client_secret,
                # Only the token endpoint is used; the authorization redirect
                # is built by oauth_build_authorization_redirect().
                authorize_endpoint="",
                access_token_endpoint=access_token_endpoint,
                token_endpoint_auth_method=token_endpoint_auth_method,
            )
            self._timeout = timeout
            self._client = client

        def get_httpx_client(self) -> Any:
            # httpx-oauth only uses the return value as an async context
            # manager, so a borrowed client is wrapped to survive the exit.
            if self._client is not None:
                return contextlib.nullcontext(self._client)
            return httpx.AsyncClient(timeout=self._timeout)

    return _TimeoutOAuth2


_discovery_cache = TTLCache(_DISCOVERY_CACHE_SIZE)
_discovery_flights = SingleFlight()


def _clear_discovery_cache() -> None:
    """Forget every cached discovery document."""
    _discovery_cache.clear()


async def oauth_resolve_provider_urls(
    discovery_url: str,
    timeout: float = DEFAULT_TIMEOUT,
) -> OIDCEndpoints:
    """Fetch a provider's discovery document and return its endpoints.

    Results are cached for an hour. The URL must come from your
    configuration, never from the request.

    Args:
        discovery_url: HTTPS URL of the provider's discovery document.
        timeout: Request timeout in seconds.

    Returns:
        The provider's endpoints.

    Raises:
        ValueError: If `discovery_url` is not HTTPS.
        OAuthDiscoveryError: If the document cannot be fetched, is
            malformed, lists a non-HTTPS endpoint (plain-HTTP loopback
            ones only pass from a loopback discovery URL), or names another
            issuer.
    """
    key = (discovery_url, timeout)

    async def fetch() -> OIDCEndpoints:
        endpoints = await _fetch_provider_urls(discovery_url, timeout)
        _discovery_cache.put(key, endpoints, _DISCOVERY_CACHE_TTL)
        return endpoints

    cached = _discovery_cache.get(key)
    if cached is not None:
        return cached
    return await _discovery_flights.run(key, fetch)


setattr(oauth_resolve_provider_urls, "cache_clear", _clear_discovery_cache)  # noqa: B010


async def _fetch_provider_urls(discovery_url: str, timeout: float) -> OIDCEndpoints:
    """Fetch and check one discovery document."""
    _require_https(discovery_url, "OIDC discovery URL")
    cfg = await _get_json(
        discovery_url,
        timeout=timeout,
        error_cls=OAuthDiscoveryError,
        description="OIDC discovery document",
    )
    issuer = _validate_issuer(discovery_url, cfg.get("issuer"))
    # Only a local provider may point at local plain-HTTP endpoints: a remote
    # one would make the app send its secret in clear to a local service.
    local = urlsplit(discovery_url).scheme == "http"

    def _endpoint(key: str) -> str:
        return _require_https(cfg[key], f"OIDC {key}", allow_loopback=local)

    def _optional(key: str) -> str | None:
        return None if cfg.get(key) is None else _endpoint(key)

    try:
        return OIDCEndpoints(
            authorization_endpoint=_endpoint("authorization_endpoint"),
            token_endpoint=_endpoint("token_endpoint"),
            userinfo_endpoint=_optional("userinfo_endpoint"),
            jwks_uri=_optional("jwks_uri"),
            end_session_endpoint=_optional("end_session_endpoint"),
            issuer=issuer,
            iss_parameter_supported=(
                cfg.get("authorization_response_iss_parameter_supported") is True
            ),
        )
    except KeyError as exc:
        raise OAuthDiscoveryError(
            f"OIDC discovery document is missing the {exc.args[0]!r} endpoint"
        ) from exc
    except ValueError as exc:
        raise OAuthDiscoveryError(str(exc)) from exc


async def oauth_exchange_code(
    *,
    token_url: str,
    code: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    required_scopes: str | None = None,
    code_verifier: str | None = None,
    token_endpoint_auth_method: TokenEndpointAuthMethod = "client_secret_post",  # noqa: S107 (a method name, not a secret)
    timeout: float = DEFAULT_TIMEOUT,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Exchange an authorization code for tokens.

    The exchange itself, PKCE included, is done by httpx-oauth.

    Args:
        token_url: HTTPS URL of the provider's token endpoint.
        code: The `code` query parameter of the callback.
        client_id: Your application's client id.
        client_secret: Your application's client secret.
        redirect_uri: The redirect URI sent with the authorization request.
        required_scopes: Space-separated scopes the grant must include.
        code_verifier: PKCE verifier from `oauth_generate_pkce_pair()`. An
            empty string is refused: it would silently drop PKCE.
        token_endpoint_auth_method: Send the client credentials in the
            request body (`client_secret_post`) or as HTTP Basic
            (`client_secret_basic`).
        timeout: Request timeout in seconds, unless `client` is given.
        client: An `httpx.AsyncClient` to reuse. It is not closed, and its
            own settings apply.

    Returns:
        The provider's token response: `access_token` and whatever else
        was granted. An `id_token` in it is unverified until
        `oauth_validate_id_token()` checks it.

    Raises:
        ValueError: If `token_url` is not HTTPS, or `code_verifier` is empty.
        OAuthExchangeError: If the provider refuses or the request fails,
            the response has no `access_token`, the token is not a bearer
            token, or a required scope is missing.
    """
    _require_https(token_url, "OAuth token_url")
    if code_verifier == "":
        raise ValueError(
            "code_verifier is empty: pass the verifier stored with the "
            "authorization request, or None when PKCE is not used"
        )

    oauth_client = _oauth2_client_class()(
        client_id, client_secret, token_url, timeout, token_endpoint_auth_method, client
    )
    try:
        token_data = await oauth_client.get_access_token(
            code, redirect_uri, code_verifier=code_verifier
        )
    except _import_httpx_oauth().GetAccessTokenError as exc:
        raise OAuthExchangeError(str(exc)) from exc

    access_token = token_data.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise OAuthExchangeError("token response has no access_token")

    token_type = token_data.get("token_type", "bearer")
    if not isinstance(token_type, str) or token_type.lower() != "bearer":
        raise OAuthExchangeError(f"unsupported token_type: {token_type!r}")

    if required_scopes is not None:
        scope = token_data.get("scope", "")
        # Fail closed on a malformed (non-string) scope field.
        granted = set(scope.split()) if isinstance(scope, str) else set()
        missing = set(required_scopes.split()) - granted
        if missing:
            raise OAuthExchangeError(
                f"provider did not grant required scopes: {missing}"
            )

    return dict(token_data)


async def oauth_fetch_userinfo(
    *,
    userinfo_url: str,
    access_token: str,
    expected_sub: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Fetch the user's profile from the userinfo endpoint.

    Args:
        userinfo_url: HTTPS URL of the provider's userinfo endpoint.
        access_token: Access token from `oauth_exchange_code()`.
        expected_sub: The `sub` of the validated ID token. The profile is
            refused unless its own `sub` is the same, as [OIDC Core 5.3.2](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse)
            requires: with a substituted access token, the provider would
            answer with someone else's profile. An empty string never
            matches; `None` skips the check.
        timeout: Request timeout in seconds, unless `client` is given.
        client: An `httpx.AsyncClient` to reuse. It is not closed, and its
            own settings apply.

    Returns:
        The JSON profile returned by the provider.

    Raises:
        ValueError: If `userinfo_url` is not HTTPS.
        OAuthUserinfoError: If the request fails, does not return a JSON
            object, or the profile's `sub` is not `expected_sub`.
    """
    _require_https(userinfo_url, "OAuth userinfo_url")
    profile = await _get_json(
        userinfo_url,
        timeout=timeout,
        error_cls=OAuthUserinfoError,
        description="userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
        client=client,
    )
    if expected_sub is not None and (
        not expected_sub or profile.get("sub") != expected_sub
    ):
        raise OAuthUserinfoError("userinfo sub does not match the ID token")
    return profile
