"""PKCE (RFC 7636) helpers."""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class Pkce:
    """A proof key pair. The verifier stays in the caller's session."""

    verifier: str
    challenge: str


def challenge_for(verifier: str) -> str:
    """S256 challenge: BASE64URL(SHA256(ASCII(verifier))) without padding."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def new_pkce() -> Pkce:
    """Generates a random 256-bit verifier and its challenge."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    return Pkce(verifier=verifier, challenge=challenge_for(verifier))
