# idmesh-sdk-python

The Python SDK for integrating Django, Flask or FastAPI systems with an idmesh
authority: login, token verification, federation helpers and a test transport.

No runtime dependencies: HTTP uses `urllib`, and Ed25519 verification is a small
pure-Python implementation checked against the RFC 8032 vector.

## Layout

```
idmesh/
  client.py       Client: discovery, PKCE login, token calls, userinfo, verify
  config.py       Config, defaults, validation
  transport.py    Transport protocol, urllib transport, query/error helpers
  pkce.py         RFC 7636 verifier and S256 challenge
  jwt.py          JWT decode, EdDSA verification, claim validation
  _ed25519.py     pure-Python Ed25519 verification (RFC 8032)
  jwks.py         JWK/JWKS parsing and key selection
  federation.py   peer-authenticated federation client
  errors.py       ApiError
  testing/mock.py MockTransport
tests/            unittest suites
```

## Install

```sh
python -m venv .venv
.venv/Scripts/activate      # Windows
pip install -e .
```

## Quick start

```python
from idmesh import Client, Config

idmesh = Client(Config(
    authority_url="http://10.20.30.40:8080",
    client_id="shop",
    redirect_uri="http://shop.corp/callback",
))

# 1. Redirect the browser; keep state + verifier in the session.
login = idmesh.begin_login()
print(login.url, login.state, login.verifier)

# 2. In the callback:
tokens = idmesh.exchange_code(code, verifier)

# 3. Verify against the authority JWKS.
claims = idmesh.verify_token(tokens.access_token, audience="shop")
print(claims.sub)
```

## API

### `Config`

| Field | Default | Meaning |
| --- | --- | --- |
| `authority_url` | required | Base URL, trailing slashes stripped |
| `client_id` | required | Registered relying system |
| `client_secret` | `""` | Optional for confidential clients |
| `redirect_uri` | required | Exact registered callback |
| `scopes` | `("openid", "profile")` | Requested scopes |
| `timeout_seconds` | `15.0` | HTTP timeout |
| `clock_skew_seconds` | `300` | Claim validation skew |

### `Client`

| Method | Description |
| --- | --- |
| `Client(config, transport=None)` | Default transport: `UrllibTransport` |
| `discovery_url()` / `discovery()` | Node metadata |
| `begin_login()` | PKCE authorization request (`url`, `state`, `verifier`) |
| `exchange_code(code, verifier)` | Redeem the code |
| `refresh(refresh_token)` | Rotate a token set |
| `revoke(token)` | RFC 7009 revocation |
| `userinfo(access_token)` | UserInfo claims |
| `fetch_jwks()` | Download public keys |
| `verify_token(token, audience=...)` | Verify signature and claims (issuer auto-detected) |

### Token verification

`decode_jwt` parses without verifying. `verify_jwt` requires an `EdDSA` header,
checks the signature against the JWKS key selected by `kid`, then validates
issuer, audience, expiry, not-before, issued-at and nonce. `alg: none`, HS256 and
unknown `kid` values are rejected.

### Federation

```python
from idmesh import FederationClient, FederationConfig

fed = FederationClient(FederationConfig(
    authority_url="http://10.20.30.41:8080",
    node_id="idm:s2.corp",
    peer_token="idmp_...",
))
page = fed.pull_events(0, 100)
links = fed.list_links("alice@s1.corp")
keys = fed.fetch_keys()
bundle = fed.pull_revocations()
```

Push signing lives in the authority, which owns the node key; the SDK provides
the authenticated pull side and the types.

### Errors

Non-2xx responses raise `idmesh.ApiError` with `status`, `code` and
`description`.

## Testing

`idmesh.testing.MockTransport` serves canned responses keyed by
`"METHOD url"`, so tests never touch the network:

```python
from idmesh.testing.mock import MockTransport
from idmesh.transport import HttpResponse

transport = MockTransport({
    "GET http://auth.local/oauth/jwks.json": HttpResponse(200, '{"keys":[]}'),
})
```

Run all tests:

```sh
python -m unittest discover -s tests -v
```

## Security notes

- Keep `state` and the PKCE verifier server-side per login attempt.
- Always verify tokens (never trust `decode_jwt` alone) before using claims.
- Compare `aud` with your own client id and check `acr`/`amr` for MFA policy.
- Use TLS or a trusted VPN between the host system and the authority.

## Documentation

- [SDK integration](../docs/sdk-integration.md)
- [Protocol](../docs/protocol.md)
- OpenAPI contract: [idmesh-spec](../idmesh-spec/openapi)
