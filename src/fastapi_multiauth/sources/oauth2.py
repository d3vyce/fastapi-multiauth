"""OAuth 2.0 and OpenID Connect authentication sources.

These validate the bearer token an OAuth 2.0 or OIDC provider already issued.
They declare no flow of their own: the URLs and scope catalogue they carry are
OpenAPI metadata, which is what lets `/docs` offer a real Authorize dialog
with per-scope checkboxes. The login flow that mints those tokens lives in
`fastapi_multiauth.oauth`.

With `client_id=`, the interactive docs log in as that client without the
user typing it: Swagger UI reads it from `swagger_ui_init_oauth()`, RapiDoc
from the `x-client-id` extension and Scalar from `x-scalar-client-id`, both
published on each OAuth 2.0 flow. An OpenID Connect scheme has no flow in
OpenAPI, so `OpenIdConnectAuth` only presets Swagger UI.
"""

from collections.abc import Callable
from typing import Any, cast

from fastapi.openapi.models import OAuth2, OAuthFlow
from fastapi.security import (
    OAuth2AuthorizationCodeBearer,
    OAuth2PasswordBearer,
    OpenIdConnect,
)

from .bearer import _BearerSource


def _checked_client_id(client_id: str | None) -> str | None:
    if client_id is not None and (not client_id or client_id != client_id.strip()):
        raise ValueError(
            "client_id must be a non-empty string without surrounding whitespace"
        )
    return client_id


def _publish_client_id(
    scheme: Any, flow_name: str, client_id: str | None, *, pkce: bool
) -> None:
    """Record the docs UI's client on an OpenAPI flow, as RapiDoc and Scalar read it."""
    if client_id is None:
        return
    flow: OAuthFlow = getattr(cast(OAuth2, scheme.model).flows, flow_name)
    setattr(flow, "x-client-id", client_id)
    setattr(flow, "x-scalar-client-id", client_id)
    if pkce:
        setattr(flow, "x-pkce-only", True)
        setattr(flow, "x-usePkce", "SHA-256")


class _DocsClientSource(_BearerSource):
    """A bearer source whose interactive docs can log in as a known client."""

    _client_id: str | None = None

    def swagger_ui_init_oauth(self) -> dict[str, Any]:
        """Return the Swagger UI settings that log `/docs` in as `client_id`.

        Pass them to `FastAPI(swagger_ui_init_oauth=...)`. They prefill the
        client id in the Authorize dialog and turn on PKCE, so the docs work
        with a public client and never hold a client secret. Swagger UI takes
        one client per app, whichever source it comes from.

        Raises:
            ValueError: If the source was built without `client_id`.
        """
        if self._client_id is None:
            raise ValueError(
                f"{type(self).__name__} has no client_id: pass client_id= to "
                "let /docs log in"
            )
        return {
            "clientId": self._client_id,
            "usePkceWithAuthorizationCodeGrant": True,
        }


class OAuth2PasswordBearerAuth(_DocsClientSource):
    """Authentication source for bearer tokens from a password-grant endpoint.

    The URL and scopes only describe the flow in OpenAPI.

    Args:
        validator: Sync or async callable returning the identity, or raising to refuse.
        token_url: URL of the token endpoint.
        scopes: Available scopes mapped to their descriptions. A route
            declaring a scope outside this catalogue is refused.
        allow_dpop_bound: Accept a DPoP-bound token (`cnf.jkt`) without its proof.
        client_id: Public client the interactive docs log in as. Published
            in OpenAPI, so never pair it with a secret; see
            `swagger_ui_init_oauth()`.
        scheme_name: Name of the security scheme in OpenAPI, `OAuth2PasswordBearer` by default.
        description: Description of the security scheme in OpenAPI.
        **kwargs: Keyword arguments passed to the validator on every call.
    """

    def __init__(
        self,
        validator: Callable[..., Any],
        *,
        token_url: str,
        scopes: dict[str, str] | None = None,
        allow_dpop_bound: bool = False,
        client_id: str | None = None,
        scheme_name: str | None = None,
        description: str | None = None,
        **kwargs: Any,
    ) -> None:
        self._scope_catalogue = scopes
        self._client_id = _checked_client_id(client_id)
        scheme = OAuth2PasswordBearer(
            tokenUrl=token_url,
            scopes=scopes,
            scheme_name=scheme_name,
            description=description,
            auto_error=False,
        )
        _publish_client_id(scheme, "password", client_id, pkce=False)
        super().__init__(
            validator,
            scheme,
            allow_dpop_bound=allow_dpop_bound,
            **kwargs,
        )


class OAuth2AuthorizationCodeBearerAuth(_DocsClientSource):
    """Authentication source for bearer tokens from an authorization-code flow.

    The URLs and scopes only describe the flow in OpenAPI, which gives
    `/docs` a working Authorize dialog.

    Args:
        validator: Sync or async callable returning the identity, or raising to refuse.
        authorization_url: URL of the provider's authorization endpoint.
        token_url: URL of the provider's token endpoint.
        refresh_url: URL of the provider's refresh endpoint, if any.
        scopes: Available scopes mapped to their descriptions. A route
            declaring a scope outside this catalogue is refused.
        allow_dpop_bound: Accept a DPoP-bound token (`cnf.jkt`) without its proof.
        client_id: Public client the interactive docs log in as. Published
            in OpenAPI, so never pair it with a secret; see
            `swagger_ui_init_oauth()`.
        scheme_name: Name of the security scheme in OpenAPI, `OAuth2AuthorizationCodeBearer` by default.
        description: Description of the security scheme in OpenAPI.
        **kwargs: Keyword arguments passed to the validator on every call.
    """

    def __init__(
        self,
        validator: Callable[..., Any],
        *,
        authorization_url: str,
        token_url: str,
        refresh_url: str | None = None,
        scopes: dict[str, str] | None = None,
        allow_dpop_bound: bool = False,
        client_id: str | None = None,
        scheme_name: str | None = None,
        description: str | None = None,
        **kwargs: Any,
    ) -> None:
        self._scope_catalogue = scopes
        self._client_id = _checked_client_id(client_id)
        scheme = OAuth2AuthorizationCodeBearer(
            authorizationUrl=authorization_url,
            tokenUrl=token_url,
            refreshUrl=refresh_url,
            scopes=scopes,
            scheme_name=scheme_name,
            description=description,
            auto_error=False,
        )
        _publish_client_id(scheme, "authorizationCode", client_id, pkce=True)
        super().__init__(
            validator,
            scheme,
            allow_dpop_bound=allow_dpop_bound,
            **kwargs,
        )


class OpenIdConnectAuth(_DocsClientSource):
    """Authentication source for bearer tokens from an OpenID Connect provider.

    `/docs` reads the flow from the provider's discovery document.

    Args:
        validator: Sync or async callable returning the identity, or raising to refuse.
        openid_connect_url: URL of the provider's discovery document.
        allow_dpop_bound: Accept a DPoP-bound token (`cnf.jkt`) without its proof.
        client_id: Public client Swagger UI logs in as; see
            `swagger_ui_init_oauth()`. Never pair it with a secret.
        scheme_name: Name of the security scheme in OpenAPI, `OpenIdConnect` by default.
        description: Description of the security scheme in OpenAPI.
        **kwargs: Keyword arguments passed to the validator on every call.
    """

    def __init__(
        self,
        validator: Callable[..., Any],
        *,
        openid_connect_url: str,
        allow_dpop_bound: bool = False,
        client_id: str | None = None,
        scheme_name: str | None = None,
        description: str | None = None,
        **kwargs: Any,
    ) -> None:
        self._client_id = _checked_client_id(client_id)
        super().__init__(
            validator,
            OpenIdConnect(
                openIdConnectUrl=openid_connect_url,
                scheme_name=scheme_name,
                description=description,
                auto_error=False,
            ),
            allow_dpop_bound=allow_dpop_bound,
            **kwargs,
        )
