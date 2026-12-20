"""Configuration for the idmesh Python SDK."""

from __future__ import annotations

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Config:
    """Settings a host system needs to talk to its authority."""

    authority_url: str
    client_id: str
    redirect_uri: str = ""
    client_secret: str = ""
    scopes: tuple[str, ...] = ("openid", "profile")
    timeout_seconds: float = 15.0
    clock_skew_seconds: int = 300

    def resolved(self) -> "Config":
        """Returns a copy with the URL normalized and defaults applied."""
        return replace(self, authority_url=self.authority_url.rstrip("/"))

    def validate(self) -> None:
        if not self.authority_url:
            raise ValueError("idmesh: authority_url is required")
        if not self.authority_url.startswith(("http://", "https://")):
            raise ValueError("idmesh: authority_url must start with http:// or https://")
        if not self.client_id:
            raise ValueError("idmesh: client_id is required")
        if not self.redirect_uri:
            raise ValueError("idmesh: redirect_uri is required")
        if self.timeout_seconds <= 0:
            raise ValueError("idmesh: timeout_seconds must be positive")
        if self.clock_skew_seconds < 0:
            raise ValueError("idmesh: clock_skew_seconds cannot be negative")
