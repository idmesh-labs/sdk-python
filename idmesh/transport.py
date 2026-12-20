"""HTTP transport seam for the idmesh SDK."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlencode

from .errors import ApiError


@dataclass(frozen=True)
class HttpResponse:
    """Transport-neutral HTTP response."""

    status: int
    body: str


class Transport(Protocol):
    """The HTTP seam. Tests inject a mock."""

    def get(self, url: str, headers: dict[str, str]) -> HttpResponse: ...

    def post(self, url: str, headers: dict[str, str], body: str) -> HttpResponse: ...


class UrllibTransport:
    """Standard-library transport with a timeout."""

    def __init__(self, timeout_seconds: float = 15.0) -> None:
        self.timeout_seconds = timeout_seconds

    def get(self, url: str, headers: dict[str, str]) -> HttpResponse:
        return self._request("GET", url, headers, None)

    def post(self, url: str, headers: dict[str, str], body: str) -> HttpResponse:
        return self._request("POST", url, headers, body)

    def _request(
        self, method: str, url: str, headers: dict[str, str], body: str | None
    ) -> HttpResponse:
        data = body.encode() if body is not None else None
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                return HttpResponse(status=response.status, body=response.read().decode())
        except urllib.error.HTTPError as error:
            return HttpResponse(status=error.code, body=error.read().decode())


def encode_query(params: dict[str, str]) -> str:
    """Builds a URL query in sorted key order (deterministic)."""
    return urlencode(sorted(params.items()))


def check_response(response: HttpResponse) -> str:
    """Returns a 2xx body or raises ApiError with the OAuth details."""
    if 200 <= response.status < 300:
        return response.body
    code = ""
    description = ""
    try:
        payload = json.loads(response.body)
        if isinstance(payload, dict):
            code = payload.get("error", "") if isinstance(payload.get("error"), str) else ""
            raw = payload.get("error_description", "")
            description = raw if isinstance(raw, str) else ""
    except json.JSONDecodeError:
        description = response.body
    raise ApiError(response.status, code, description)
