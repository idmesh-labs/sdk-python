"""idmesh SDK for Python systems."""

from .client import Client, LoginRequest, NodeMetadata, TokenSet, UserInfo
from .config import Config
from .errors import ApiError
from .federation import Event, EventPage, FederationClient, FederationConfig, Link, NodeKeys
from .jwks import Jwk, Jwks
from .jwt import (
    DecodedJwt,
    JwtHeader,
    TokenClaims,
    authorization_bearer,
    decode_jwt,
    validate_claims,
    verify_jwt,
)
from .pkce import Pkce, challenge_for, new_pkce
from .transport import HttpResponse, Transport, UrllibTransport, check_response, encode_query

__version__ = "0.1.0"

__all__ = [
    "ApiError",
    "Client",
    "Config",
    "DecodedJwt",
    "Event",
    "EventPage",
    "FederationClient",
    "FederationConfig",
    "HttpResponse",
    "Jwk",
    "Jwks",
    "JwtHeader",
    "Link",
    "LoginRequest",
    "NodeKeys",
    "NodeMetadata",
    "Pkce",
    "TokenClaims",
    "TokenSet",
    "Transport",
    "UrllibTransport",
    "UserInfo",
    "authorization_bearer",
    "challenge_for",
    "check_response",
    "decode_jwt",
    "encode_query",
    "new_pkce",
    "validate_claims",
    "verify_jwt",
    "__version__",
]
