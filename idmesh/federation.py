"""Peer-authenticated federation client."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .jwks import Jwk
from .transport import Transport, UrllibTransport, check_response, encode_query


@dataclass(frozen=True)
class FederationConfig:
    """Authenticates a host system against a peer authority."""

    authority_url: str
    node_id: str
    peer_token: str
    timeout_seconds: float = 15.0


@dataclass(frozen=True)
class Event:
    """One signed entry of an authority's hash-chained log."""

    seq: int = 0
    prev: str = ""
    type: str = ""
    issuer: str = ""
    iat: str = ""
    payload: object = None
    sig: str = ""


@dataclass(frozen=True)
class EventPage:
    events: tuple[Event, ...] = ()
    next: int = 0
    has_more: bool = False


@dataclass(frozen=True)
class Link:
    """A mutually signed account association."""

    a: str = ""
    b: str = ""
    iat: str = ""
    sig_a: str = ""
    sig_b: str = ""
    status: str = ""


@dataclass(frozen=True)
class NodeKeys:
    node_id: str = ""
    signing: tuple[Jwk, ...] = ()
    encryption: tuple[Jwk, ...] = ()


class FederationClient:
    """Talks to peer authorities with a peer token."""

    def __init__(self, config: FederationConfig, transport: Transport | None = None) -> None:
        self.config = config
        self.base_url = config.authority_url.rstrip("/")
        self.headers = {
            "Authorization": f"Bearer {config.peer_token}",
            "Accept": "application/json",
            "X-IdMesh-Node": config.node_id,
        }
        self.transport: Transport = transport or UrllibTransport(config.timeout_seconds)

    def _endpoint(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def pull_events(self, since: int = 0, limit: int = 100) -> EventPage:
        query = encode_query({"since": str(since), "limit": str(limit)})
        response = self.transport.get(
            f"{self._endpoint('/federation/v1/events')}?{query}", self.headers
        )
        raw = json.loads(check_response(response))
        events = raw.get("events", []) if isinstance(raw, dict) else []
        return EventPage(
            events=tuple(
                Event(
                    seq=item.get("seq", 0),
                    prev=item.get("prev", ""),
                    type=item.get("type", ""),
                    issuer=item.get("issuer", ""),
                    iat=item.get("iat", ""),
                    payload=item.get("payload"),
                    sig=item.get("sig", ""),
                )
                for item in events
                if isinstance(item, dict)
            ),
            next=raw.get("next", 0) if isinstance(raw, dict) else 0,
            has_more=bool(raw.get("has_more", False)) if isinstance(raw, dict) else False,
        )

    def pull_revocations(self) -> str:
        response = self.transport.get(self._endpoint("/federation/v1/revocations"), self.headers)
        return check_response(response)

    def fetch_keys(self) -> NodeKeys:
        response = self.transport.get(self._endpoint("/federation/v1/keys"), self.headers)
        raw = json.loads(check_response(response))
        signing = raw.get("signing", []) if isinstance(raw, dict) else []
        encryption = raw.get("encryption", []) if isinstance(raw, dict) else []
        return NodeKeys(
            node_id=raw.get("node_id", "") if isinstance(raw, dict) else "",
            signing=tuple(Jwk.from_dict(k) for k in signing if isinstance(k, dict)),
            encryption=tuple(Jwk.from_dict(k) for k in encryption if isinstance(k, dict)),
        )

    def list_links(self, fqid: str) -> tuple[Link, ...]:
        query = encode_query({"fqid": fqid})
        response = self.transport.get(
            f"{self._endpoint('/federation/v1/links')}?{query}", self.headers
        )
        raw = json.loads(check_response(response))
        if not isinstance(raw, list):
            return ()
        return tuple(
            Link(
                a=item.get("a", ""),
                b=item.get("b", ""),
                iat=item.get("iat", ""),
                sig_a=item.get("sig_a", ""),
                sig_b=item.get("sig_b", ""),
                status=item.get("status", ""),
            )
            for item in raw
            if isinstance(item, dict)
        )
