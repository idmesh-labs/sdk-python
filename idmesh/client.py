"""Client for an idmesh authority.

Phase 1 skeleton: configuration and URL helpers only. Token verification,
framework middleware and federation helpers arrive in later phases.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlencode


@dataclass
class Config:
    """Settings a host system needs to talk to its authority."""

    authority_url: str
    client_id: str
    redirect_uri: str
    client_secret: str | None = None
    scopes: list[str] = field(default_factory=lambda: ["openid", "profile"])
    timeout_seconds: float = 15.0


class Client:
    """Entry point of the SDK."""

    def __init__(self, config: Config) -> None:
        self.config = config

    @property
    def discovery_url(self) -> str:
        """Node metadata endpoint of the authority."""
        return f"{self.config.authority_url.rstrip('/')}/.well-known/identity-node.json"

    def authorize_url(self, state: str) -> str:
        """Browser login URL. PKCE is added when the authorization flow lands."""
        params = {
            "response_type": "code",
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "state": state,
            "scope": " ".join(self.config.scopes),
        }
        base = self.config.authority_url.rstrip("/")
        return f"{base}/oauth/authorize?{urlencode(params)}"
