"""JWT decoding, Ed25519 verification and claim validation."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

from ._ed25519 import verify as ed25519_verify
from .jwks import Jwks, b64url_decode

EDDSA = "EdDSA"


@dataclass(frozen=True)
class JwtHeader:
    alg: str = ""
    typ: str = ""
    kid: str = ""


@dataclass(frozen=True)
class TokenClaims:
    """Claims issued by idmesh authorities. `aud` is a single string."""

    iss: str = ""
    sub: str = ""
    aud: str = ""
    exp: int = 0
    iat: int = 0
    nbf: int = 0
    jti: str = ""
    nonce: str = ""
    acr: str = ""
    amr: tuple[str, ...] = ()
    link: tuple[str, ...] = ()


@dataclass(frozen=True)
class DecodedJwt:
    """Parsed but not verified. Never trust it before verify_jwt."""

    header: JwtHeader
    claims: TokenClaims
    signing_input: str
    signature: bytes


def _text(raw: dict, name: str) -> str:
    value = raw.get(name, "")
    return value if isinstance(value, str) else ""


def _number(raw: dict, name: str) -> int:
    value = raw.get(name, 0)
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _text_tuple(raw: dict, name: str) -> tuple[str, ...]:
    value = raw.get(name, [])
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, str))


def decode_jwt(token: str) -> DecodedJwt:
    """Splits and decodes a compact JWS without verifying it."""
    parts = token.split(".")
    if len(parts) != 3 or any(part == "" for part in parts):
        raise ValueError("idmesh: malformed JWT")
    try:
        header_raw = json.loads(b64url_decode(parts[0]))
        claims_raw = json.loads(b64url_decode(parts[1]))
    except (json.JSONDecodeError, ValueError) as error:
        raise ValueError("idmesh: malformed JWT") from error
    if not isinstance(header_raw, dict) or not isinstance(claims_raw, dict):
        raise ValueError("idmesh: malformed JWT")
    return DecodedJwt(
        header=JwtHeader(
            alg=_text(header_raw, "alg"),
            typ=_text(header_raw, "typ"),
            kid=_text(header_raw, "kid"),
        ),
        claims=TokenClaims(
            iss=_text(claims_raw, "iss"),
            sub=_text(claims_raw, "sub"),
            # An array audience is not an idmesh token; it becomes empty and
            # is rejected by validation when an audience is expected.
            aud=_text(claims_raw, "aud"),
            exp=_number(claims_raw, "exp"),
            iat=_number(claims_raw, "iat"),
            nbf=_number(claims_raw, "nbf"),
            jti=_text(claims_raw, "jti"),
            nonce=_text(claims_raw, "nonce"),
            acr=_text(claims_raw, "acr"),
            amr=_text_tuple(claims_raw, "amr"),
            link=_text_tuple(claims_raw, "link"),
        ),
        signing_input=f"{parts[0]}.{parts[1]}",
        signature=b64url_decode(parts[2]),
    )


def validate_claims(
    claims: TokenClaims,
    *,
    issuer: str = "",
    audience: str = "",
    now: int | None = None,
    clock_skew_seconds: int = 300,
    require_exp: bool = True,
    nonce: str = "",
) -> None:
    """Checks issuer, audience, expiry, not-before, issued-at and nonce."""
    current = int(time.time()) if now is None else now
    skew = clock_skew_seconds
    if issuer and claims.iss != issuer:
        raise ValueError(f'idmesh: invalid issuer "{claims.iss}"')
    if audience and claims.aud != audience:
        raise ValueError(f'idmesh: invalid audience "{claims.aud}"')
    if require_exp and claims.exp == 0:
        raise ValueError("idmesh: missing exp claim")
    if claims.exp != 0 and current > claims.exp + skew:
        raise ValueError("idmesh: token expired")
    if claims.nbf != 0 and current + skew < claims.nbf:
        raise ValueError("idmesh: token not yet valid")
    if claims.iat != 0 and claims.iat > current + skew:
        raise ValueError("idmesh: token issued in the future")
    if nonce and claims.nonce != nonce:
        raise ValueError("idmesh: invalid nonce")


def verify_jwt(
    token: str,
    jwks: Jwks,
    *,
    issuer: str = "",
    audience: str = "",
    now: int | None = None,
    clock_skew_seconds: int = 300,
    require_exp: bool = True,
    nonce: str = "",
) -> TokenClaims:
    """Verifies the EdDSA signature against the JWKS and validates claims."""
    decoded = decode_jwt(token)
    if decoded.header.alg != EDDSA:
        raise ValueError(f'idmesh: unsupported JWT algorithm "{decoded.header.alg}"')
    key = jwks.signing_key(decoded.header.kid)
    if not ed25519_verify(key, decoded.signing_input.encode(), decoded.signature):
        raise ValueError("idmesh: invalid JWT signature")
    validate_claims(
        decoded.claims,
        issuer=issuer,
        audience=audience,
        now=now,
        clock_skew_seconds=clock_skew_seconds,
        require_exp=require_exp,
        nonce=nonce,
    )
    return decoded.claims


def authorization_bearer(header: str) -> str | None:
    """Extracts a bearer token from an Authorization header."""
    value = header.strip()
    if len(value) < 8 or not value[:7].lower().startswith("bearer "):
        return None
    token = value[7:].strip()
    return token or None
