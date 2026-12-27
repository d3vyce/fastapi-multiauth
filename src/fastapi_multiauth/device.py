"""Device cookies: recognise a browser that already signed in to an account."""

import hashlib
import json
import secrets
from collections.abc import Sequence

from fastapi import Response
from fastapi.requests import HTTPConnection
from itsdangerous import BadSignature

from .sources.cookie import (
    _MIN_SECRET_KEY_BYTES,
    SameSite,
    _check_attributes,
    _precomputed_signer,
)
from .utils import normalize_secret_keys, require_positive_seconds

_SALT_PREFIX = "fastapi-multiauth.device-v1."


def _payload(subject: str, binding: str, device_id: str) -> str:
    """What the signature covers: only `device_id` is sent."""
    for label, value in (("subject", subject), ("binding", binding)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{label} must be a non-empty string")
    return json.dumps([subject, binding, device_id])


class DeviceCookie:
    """Signed cookie marking a browser that already signed in to an account.

    Count the wrong passwords of a known browser apart from everyone else's,
    so that locking an account against guessing does not lock its owner out.
    The cookie grants no access: it is not a source, and never signs anyone in.

    Args:
        name: Prefix of the cookie names, one cookie per account. Prefer a
            `__Host-` name, which a subdomain cannot overwrite.
        secret_key: Signing key of at least 32 bytes, or a list to rotate
            keys (the first signs, all verify). Can be the one of your sessions.
        ttl: Lifetime in seconds, also checked server-side.
        secure: Send the cookie over HTTPS only. Turn off for local HTTP only.
        samesite: The `SameSite` attribute: `"lax"`, `"strict"` or `"none"`.
        domain: The `Domain` attribute. Leave unset for a `__Host-` cookie.
        path: The `Path` attribute.

    Raises:
        ValueError: On an invalid configuration, such as a short key, or a
            `__Host-` name with settings a browser would refuse.
    """

    def __init__(
        self,
        name: str,
        *,
        secret_key: str | Sequence[str],
        ttl: int = 180 * 86400,
        secure: bool = True,
        samesite: SameSite = "strict",
        domain: str | None = None,
        path: str = "/",
    ) -> None:
        require_positive_seconds(ttl, "ttl")
        _check_attributes(
            name, secure=secure, samesite=samesite, domain=domain, path=path
        )
        keys = normalize_secret_keys(secret_key, min_bytes=_MIN_SECRET_KEY_BYTES)
        self._name = name
        self._signer = _precomputed_signer(keys, f"{_SALT_PREFIX}{name}")
        self._ttl = ttl
        self._secure = secure
        self._samesite: SameSite = samesite
        self._domain = domain
        self._path = path

    def _cookie_name(self, subject: str) -> str:
        """The cookie of `subject`, hashed so that any string makes a valid name."""
        digest = hashlib.sha256(json.dumps(subject).encode()).hexdigest()
        return f"{self._name}-{digest[:32]}"

    def set_cookie(self, response: Response, subject: str, *, binding: str) -> None:
        """Mark this browser as known to `subject`, with a new device id.

        Call it only once the user proved who they are: at the end of a
        sign-in, or of a password reset.

        Args:
            response: The response to set the cookie on.
            subject: The account, typically a user id.
            binding: What the cookie stops working with once it changes, such
                as the password hash or a session version. Signed, never sent.

        Raises:
            ValueError: If `subject` or `binding` is not a non-empty string.
        """
        device_id = secrets.token_urlsafe(16)
        payload = _payload(subject, binding, device_id)
        signed = self._signer.sign(payload).decode()
        response.set_cookie(
            self._cookie_name(subject),
            f"{device_id}{signed.removeprefix(payload)}",
            httponly=True,
            samesite=self._samesite,
            secure=self._secure,
            max_age=self._ttl,
            domain=self._domain,
            path=self._path,
        )

    def device_id(
        self, request: HTTPConnection, subject: str, *, binding: str
    ) -> str | None:
        """Return the id of this browser when it is known to `subject`.

        Args:
            request: The current request.
            subject: The account the request tries to sign in to.
            binding: The current value of what `set_cookie()` was given.

        Returns:
            The device id, to count this browser's failures under, or `None`
            without a valid cookie for `subject`.

        Raises:
            ValueError: If `subject` or `binding` is not a non-empty string.
        """
        cookie = request.cookies.get(self._cookie_name(subject), "")
        device_id, dot, signature = cookie.partition(".")
        payload = _payload(subject, binding, device_id)
        try:
            self._signer.unsign(f"{payload}{dot}{signature}", max_age=self._ttl)
        except BadSignature:
            return None
        return device_id
