"""Errors returned by the idmesh SDK."""

from __future__ import annotations


class ApiError(Exception):
    """A non-2xx answer of an authority, with OAuth error details."""

    def __init__(self, status: int, code: str, description: str) -> None:
        self.status = status
        self.code = code
        self.description = description
        if description:
            message = f"idmesh: {code}: {description}"
        elif code:
            message = f"idmesh: {code} (HTTP {status})"
        else:
            message = f"idmesh: HTTP {status}"
        super().__init__(message)
