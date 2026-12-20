"""Canned HTTP transport for SDK tests."""

from __future__ import annotations

from ..transport import HttpResponse


class MockTransport:
    """Implements the transport protocol without touching the network.

    Responses are keyed by "METHOD url", for example:
    "GET http://auth.local/oauth/jwks.json".
    """

    def __init__(self, responses: dict[str, HttpResponse] | None = None) -> None:
        self.responses = responses or {}

    def get(self, url: str, headers: dict[str, str]) -> HttpResponse:
        return self._lookup("GET", url)

    def post(self, url: str, headers: dict[str, str], body: str) -> HttpResponse:
        return self._lookup("POST", url)

    def _lookup(self, method: str, url: str) -> HttpResponse:
        key = f"{method} {url}"
        if key not in self.responses:
            raise RuntimeError(f"mock: no response for {key}")
        return self.responses[key]
