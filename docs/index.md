# sdk-python documentation

The Python SDK for Django, Flask and FastAPI systems integrating with an
idmesh authority. No runtime dependencies: `urllib` for HTTP and a small
pure-Python Ed25519 verification checked against RFC 8032.

- [API reference](api.md) - every public type and function
- [Repository README](https://github.com/idmesh-labs/sdk-python/blob/main/README.md) -
  install, quick start, API table
- [`idmesh/client.py`](https://github.com/idmesh-labs/sdk-python/blob/main/idmesh/client.py) -
  `Client`: discovery, PKCE login, token calls, userinfo, `verify_token`
- [`idmesh/jwt.py`](https://github.com/idmesh-labs/sdk-python/blob/main/idmesh/jwt.py) -
  decode, EdDSA verification, claims
- [`idmesh/_ed25519.py`](https://github.com/idmesh-labs/sdk-python/blob/main/idmesh/_ed25519.py) -
  verification arithmetic
- [`idmesh/jwks.py`](https://github.com/idmesh-labs/sdk-python/blob/main/idmesh/jwks.py) -
  JWK/JWKS parsing and key selection
- [`idmesh/pkce.py`](https://github.com/idmesh-labs/sdk-python/blob/main/idmesh/pkce.py) -
  verifier and S256 challenge
- [`idmesh/federation.py`](https://github.com/idmesh-labs/sdk-python/blob/main/idmesh/federation.py) -
  federation client
- [`idmesh/testing/mock.py`](https://github.com/idmesh-labs/sdk-python/blob/main/idmesh/testing/mock.py) -
  `MockTransport`

## Tests

`python -m unittest discover -s tests -v` - the Ed25519 RFC vector, PKCE, JWT
cases, client calls, federation and the shared conformance corpus in
[`tests/vectors`](https://github.com/idmesh-labs/sdk-python/tree/main/tests/vectors).

## Family

[spec](https://idmesh-labs.github.io/spec/) ·
[authority](https://idmesh-labs.github.io/authority/) ·
Docs: [idmesh](https://idmesh-labs.github.io/idmesh/).
