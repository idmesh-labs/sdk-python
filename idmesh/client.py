"""OAuth2/OIDC client for an idmesh authority."""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlencode

from .config import Config
from .jwks import Jwk, Jwks
from .jwt import TokenClaims, verify_jwt
from .pkce import new_pkce
from .transport import Transport, UrllibTransport, check_response, encode_query


@dataclass(frozen=True)
class NodeMetadata:
    node_id: str = ""
    display_name: str = ""
    keys: tuple[Jwk, ...] = ()
    endpoints: dict[str, str] = field(default_factory=dict)
    max_staleness_seconds: int = 0

    @classmethod
    def from_dict(cls, raw: dict) -> "NodeMetadata":
        endpoints = raw.get("endpoints", {})
        keys = raw.get("keys", [])
        return cls(
            node_id=raw.get("node_id", "") if isinstance(raw.get("node_id"), str) else "",
            display_name=raw.get("display_name", "")
            if isinstance(raw.get("display_name"), str)
            else "",
            keys=tuple(Jwk.from_dict(k) for k in keys if isinstance(k, dict))
            if isinstance(keys, list)
            else (),
            endpoints={k: v for k, v in endpoints.items() if isinstance(v, str)}
            if isinstance(endpoints, dict)
            else {},
            max_staleness_seconds=raw.get("max_staleness_seconds", 0)
            if isinstance(raw.get("max_staleness_seconds"), int)
            else 0,
        )


@dataclass(frozen=True)
class TokenSet:
    access_token: str = ""
    token_type: str = ""
    expires_in: int = 0
    refresh_token: str = ""
    id_token: str = ""
    scope: str = ""

    @classmethod
    def from_dict(cls, raw: dict) -> "TokenSet":
        def text(name: str) -> str:
            value = raw.get(name, "")
            return value if isinstance(value, str) else ""

        expires = raw.get("expires_in", 0)
        return cls(
            access_token=text("access_token"),
            token_type=text("token_type"),
            expires_in=expires if isinstance(expires, int) else 0,
            refresh_token=text("refresh_token"),
            id_token=text("id_token"),
            scope=text("scope"),
        )


@dataclass(frozen=True)
class UserInfo:
    sub: str = ""
    name: str = ""
    email: str = ""
    email_verified: bool = False
    preferred_username: str = ""

    @classmethod
    def from_dict(cls, raw: dict) -> "UserInfo":
        def text(name: str) -> str:
            value = raw.get(name, "")
            return value if isinstance(value, str) else ""

        verified = raw.get("email_verified", False)
        return cls(
            sub=text("sub"),
            name=text("name"),
            email=text("email"),
            email_verified=verified if isinstance(verified, bool) else False,
            preferred_username=text("preferred_username"),
        )


@dataclass(frozen=True)
class LoginRequest:
    """What a caller keeps between redirect and callback."""

    url: str
    state: str
    verifier: str
    challenge: str


class Client:
    """Talks to an idmesh authority on behalf of one relying system."""

    def __init__(self, config: Config, transport: Transport | None = None) -> None:
        self.config = config.resolved()
        self.config.validate()
        self.transport: Transport = transport or UrllibTransport(self.config.timeout_seconds)

    def endpoint(self, path: str) -> str:
        return f"{self.config.authority_url}{path}"

    def discovery_url(self) -> str:
        return self.endpoint("/.well-known/identity-node.json")

    def discovery(self) -> NodeMetadata:
        response = self.transport.get(self.discovery_url(), {"Accept": "application/json"})
        return NodeMetadata.from_dict(json.loads(check_response(response)))

    def begin_login(self) -> LoginRequest:
        """Starts an authorization code flow with PKCE.

        Keep `verifier` and `state` in the session, then redirect to `url`.
        """
        pkce = new_pkce()
        state = base64.urlsafe_b64encode(secrets.token_bytes(16)).rstrip(b"=").decode()
        params = {
            "response_type": "code",
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "state": state,
            "scope": " ".join(self.config.scopes),
            "code_challenge": pkce.challenge,
            "code_challenge_method": "S256",
        }
        return LoginRequest(
            url=f"{self.endpoint('/oauth/authorize')}?{encode_query(params)}",
            state=state,
            verifier=pkce.verifier,
            challenge=pkce.challenge,
        )

    def exchange_code(self, code: str, verifier: str) -> TokenSet:
        return self._token_request(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.config.redirect_uri,
                "client_id": self.config.client_id,
                "code_verifier": verifier,
            }
        )

    def refresh(self, refresh_token: str) -> TokenSet:
        return self._token_request(
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": self.config.client_id,
            }
        )

    def _token_request(self, form: dict[str, str]) -> TokenSet:
        data = dict(form)
        if self.config.client_secret:
            data["client_secret"] = self.config.client_secret
        response = self.transport.post(
            self.endpoint("/oauth/token"),
            {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            urlencode(data),
        )
        return TokenSet.from_dict(json.loads(check_response(response)))

    def revoke(self, token: str) -> None:
        form = {"token": token, "client_id": self.config.client_id}
        if self.config.client_secret:
            form["client_secret"] = self.config.client_secret
        response = self.transport.post(
            self.endpoint("/oauth/revoke"),
            {"Content-Type": "application/x-www-form-urlencoded"},
            urlencode(form),
        )
        check_response(response)

    def userinfo(self, access_token: str) -> UserInfo:
        response = self.transport.get(
            self.endpoint("/userinfo"),
            {"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        return UserInfo.from_dict(json.loads(check_response(response)))

    def fetch_jwks(self) -> Jwks:
        response = self.transport.get(
            self.endpoint("/oauth/jwks.json"), {"Accept": "application/json"}
        )
        return Jwks.parse(check_response(response))

    def verify_token(
        self,
        token: str,
        *,
        audience: str = "",
        issuer: str = "",
        now: int | None = None,
        clock_skew_seconds: int = 300,
        nonce: str = "",
    ) -> TokenClaims:
        """Verifies a token; the issuer defaults to the discovered node id."""
        expected_issuer = issuer or self.discovery().node_id
        return verify_jwt(
            token,
            self.fetch_jwks(),
            issuer=expected_issuer,
            audience=audience,
            now=now,
            clock_skew_seconds=clock_skew_seconds,
            nonce=nonce,
        )
