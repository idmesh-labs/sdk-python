# API reference

Everything is exported from `idmesh`; test helpers live in
`idmesh.testing`.

## Configuration and client

```python
@dataclass(frozen=True)
class Config:
    authority_url: str
    client_id: str
    redirect_uri: str = ""
    client_secret: str = ""
    scopes: tuple[str, ...] = ("openid", "profile")
    timeout_seconds: float = 15.0
    clock_skew_seconds: int = 300
```

| Member | Returns |
| --- | --- |
| `Config.resolved()` | Copy with the URL normalized |
| `Config.validate()` | `None` or `ValueError` |
| `Client(config, transport=None)` | Default transport `UrllibTransport` |
| `client.endpoint(path)` | Base URL + path |
| `client.discovery_url()` / `discovery()` | Metadata endpoint / `NodeMetadata` |
| `client.begin_login()` | `LoginRequest(url, state, verifier, challenge)` |
| `client.exchange_code(code, verifier)` | `TokenSet` |
| `client.refresh(refresh_token)` | `TokenSet` |
| `client.revoke(token)` | `None` |
| `client.userinfo(access_token)` | `UserInfo` |
| `client.fetch_jwks()` | `Jwks` |
| `client.verify_token(token, audience=...)` | `TokenClaims` (issuer auto-detected) |

Types: `NodeMetadata`, `TokenSet`, `UserInfo`, `LoginRequest`.

## Transport

```python
class Transport(Protocol):
    def get(self, url: str, headers: dict[str, str]) -> HttpResponse: ...
    def post(self, url: str, headers: dict[str, str], body: str) -> HttpResponse: ...
```

`HttpResponse(status, body)` · `UrllibTransport(timeout_seconds)` ·
`encode_query(params)` · `check_response(response)` (raises `ApiError`) ·
`idmesh.testing.MockTransport(responses)` (keys `"METHOD url"`).

## PKCE and JWT

| Function | Returns |
| --- | --- |
| `new_pkce()` | `Pkce(verifier, challenge)` |
| `challenge_for(verifier)` | S256 challenge |
| `decode_jwt(token)` | `DecodedJwt` (unverified) |
| `verify_jwt(token, jwks, ...)` | `TokenClaims` |
| `validate_claims(claims, ...)` | `None` or `ValueError` |
| `authorization_bearer(header)` | `str \| None` |

Keyword options: `issuer`, `audience`, `now`, `clock_skew_seconds`,
`require_exp`, `nonce`. `TokenClaims{iss, sub, aud, exp, iat, nbf, jti, nonce,
acr, amr, link}`.

## JWKS

```python
Jwks.parse(body: str) -> Jwks
jwks.signing_key(kid: str = "") -> bytes
```

`Jwk{kty, crv, x, kid, alg, use}`.

## Federation

```python
FederationClient(FederationConfig(authority_url, node_id, peer_token, timeout_seconds))
```

| Method | Returns |
| --- | --- |
| `pull_events(since=0, limit=100)` | `EventPage` |
| `pull_revocations()` | Raw signed bundle |
| `fetch_keys()` | `NodeKeys` |
| `list_links(fqid)` | `tuple[Link, ...]` |

`Event{seq, prev, type, issuer, iat, payload, sig}`.

## Errors

`ApiError(status, code, description)` with `status`, `code`, `description`.
