# sdk-python documentation

The Python SDK for Django, Flask and FastAPI systems integrating with an idmesh
authority. No runtime dependencies: `urllib` for HTTP and a small pure-Python
Ed25519 verification checked against RFC 8032.

## Start here

- [README](../README.md) - install, quick start, API table
- [`idmesh/client.py`](../idmesh/client.py) - `Client`: discovery, PKCE login,
  token calls, userinfo, `verify_token`
- [`idmesh/jwt.py`](../idmesh/jwt.py) - decode, EdDSA verification, claims
- [`idmesh/_ed25519.py`](../idmesh/_ed25519.py) - verification arithmetic
- [`idmesh/jwks.py`](../idmesh/jwks.py) - JWK/JWKS parsing and key selection
- [`idmesh/pkce.py`](../idmesh/pkce.py) - verifier and S256 challenge
- [`idmesh/federation.py`](../idmesh/federation.py) - federation client
- [`idmesh/testing/mock.py`](../idmesh/testing/mock.py) - `MockTransport`

## Tests

`python -m unittest discover -s tests -v` - the Ed25519 RFC vector, PKCE, JWT
cases, client calls, federation and the shared conformance corpus in
[`tests/vectors`](../tests/vectors).

## Family

[spec](https://github.com/idmesh-labs/spec) ·
[authority](https://github.com/idmesh-labs/authority) ·
Docs: [idmesh](https://github.com/idmesh-labs/idmesh).
