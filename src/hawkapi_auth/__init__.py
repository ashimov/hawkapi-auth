"""hawkapi-auth — JWT auth (access + refresh) + password hashing for HawkAPI."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

from hawkapi_auth._deps import requires_claims, requires_scopes, requires_user
from hawkapi_auth._passwords import hash_password, needs_rehash, verify_password
from hawkapi_auth._plugin import init_auth
from hawkapi_auth._tokens import (
    JWTConfig,
    RevocationList,
    TokenError,
    TokenIssuer,
    random_secret,
)

try:
    __version__ = version("hawkapi-auth")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0"

__all__ = [
    "JWTConfig",
    "RevocationList",
    "TokenError",
    "TokenIssuer",
    "__version__",
    "hash_password",
    "init_auth",
    "needs_rehash",
    "random_secret",
    "requires_claims",
    "requires_scopes",
    "requires_user",
    "verify_password",
]
