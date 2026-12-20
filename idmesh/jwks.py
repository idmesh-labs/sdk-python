"""JWK/JWKS parsing and Ed25519 key selection."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@dataclass(frozen=True)
class Jwk:
    """One JSON Web Key. idmesh uses OKP/Ed25519 for signing."""

    kty: str = ""
    crv: str = ""
    x: str = ""
    kid: str = ""
    alg: str = ""
    use: str = ""

    @classmethod
    def from_dict(cls, raw: dict) -> "Jwk":
        def text(name: str) -> str:
            value = raw.get(name, "")
            return value if isinstance(value, str) else ""

        return cls(
            kty=text("kty"),
            crv=text("crv"),
            x=text("x"),
            kid=text("kid"),
            alg=text("alg"),
            use=text("use"),
        )


@dataclass(frozen=True)
class Jwks:
    """A JSON Web Key Set as served at /oauth/jwks.json."""

    keys: tuple[Jwk, ...] = ()

    @classmethod
    def parse(cls, body: str) -> "Jwks":
        payload = json.loads(body)
        raw_keys = payload.get("keys", []) if isinstance(payload, dict) else []
        keys = tuple(Jwk.from_dict(item) for item in raw_keys if isinstance(item, dict))
        return cls(keys=keys)

    def signing_key(self, kid: str = "") -> bytes:
        """Returns the raw Ed25519 public key for a key id (or the first one)."""
        for key in self.keys:
            if key.kty != "OKP" or key.crv != "Ed25519":
                continue
            if key.use and key.use != "sig":
                continue
            if kid and key.kid != kid:
                continue
            if not key.x:
                raise ValueError("idmesh: JWK is missing x")
            raw = b64url_decode(key.x)
            if len(raw) != 32:
                raise ValueError(f"idmesh: invalid Ed25519 key length {len(raw)}")
            return raw
        if kid:
            raise ValueError(f'idmesh: no signing key for kid "{kid}"')
        raise ValueError("idmesh: no Ed25519 signing key in JWKS")
