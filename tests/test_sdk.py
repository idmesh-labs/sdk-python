"""PKCE, JWT, client and federation tests."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest

import idmesh._ed25519 as ed
from idmesh import (
    ApiError,
    Client,
    Config,
    FederationClient,
    FederationConfig,
    Jwks,
    challenge_for,
    decode_jwt,
    encode_query,
    new_pkce,
    validate_claims,
    verify_jwt,
)
from idmesh.jwt import TokenClaims
from idmesh.testing.mock import MockTransport
from idmesh.transport import HttpResponse

AUTH = "http://auth.local"
PEER = "http://peer.local"
SEED = bytes(range(32))


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def public_key(seed: bytes = SEED) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return ed.point_compress(ed.point_mul(scalar, ed.G))


def sign(seed: bytes, message: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]
    nonce = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % ed.q
    big_r = ed.point_compress(ed.point_mul(nonce, ed.G))
    challenge = int.from_bytes(
        hashlib.sha512(big_r + public_key(seed) + message).digest(), "little"
    ) % ed.q
    s = (nonce + challenge * scalar) % ed.q
    return big_r + s.to_bytes(32, "little")


def sign_token(kid: str, claims: str) -> str:
    header = b64(json.dumps({"alg": "EdDSA", "typ": "JWT", "kid": kid}).encode())
    payload = b64(claims.encode())
    signing_input = f"{header}.{payload}"
    return f"{signing_input}.{b64(sign(SEED, signing_input.encode()))}"


def test_jwks(kid: str = "k1") -> Jwks:
    return Jwks.parse(
        json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig", "x": b64(public_key())}]})
    )


class PkceTest(unittest.TestCase):
    def test_rfc7636_vector(self) -> None:
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        self.assertEqual(challenge_for(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

    def test_new_pkce(self) -> None:
        pair = new_pkce()
        self.assertEqual(len(pair.verifier), 43)
        self.assertEqual(pair.challenge, challenge_for(pair.verifier))
        self.assertNotEqual(pair.verifier, new_pkce().verifier)


class JwtTest(unittest.TestCase):
    def test_verify_valid_token(self) -> None:
        token = sign_token("k1", '{"iss":"idm:s1.corp","sub":"alice@s1.corp","aud":"s2.corp","exp":2000,"amr":["pwd","otp"]}')
        claims = verify_jwt(token, test_jwks(), issuer="idm:s1.corp", audience="s2.corp", now=1500)
        self.assertEqual(claims.sub, "alice@s1.corp")
        self.assertEqual(claims.amr, ("pwd", "otp"))

    def test_decode(self) -> None:
        decoded = decode_jwt(sign_token("k1", '{"sub":"x"}'))
        self.assertEqual(decoded.header.alg, "EdDSA")
        self.assertEqual(decoded.header.kid, "k1")
        self.assertEqual(decoded.claims.sub, "x")

    def test_reject_expired(self) -> None:
        token = sign_token("k1", '{"exp":1000}')
        with self.assertRaisesRegex(ValueError, "expired"):
            verify_jwt(token, test_jwks(), now=2000, clock_skew_seconds=0)

    def test_reject_wrong_audience(self) -> None:
        token = sign_token("k1", '{"aud":"other","exp":2000}')
        with self.assertRaisesRegex(ValueError, "audience"):
            verify_jwt(token, test_jwks(), audience="s2.corp", now=1500)

    def test_reject_wrong_issuer(self) -> None:
        token = sign_token("k1", '{"iss":"idm:evil","exp":2000}')
        with self.assertRaisesRegex(ValueError, "issuer"):
            verify_jwt(token, test_jwks(), issuer="idm:s1.corp", now=1500)

    def test_reject_tampered_payload(self) -> None:
        token = sign_token("k1", '{"sub":"alice","exp":2000}')
        header, _, signature = token.split(".")
        other = b64(b'{"sub":"mallory","exp":2000}')
        with self.assertRaisesRegex(ValueError, "signature"):
            verify_jwt(f"{header}.{other}.{signature}", test_jwks(), now=1500)

    def test_reject_unknown_kid(self) -> None:
        with self.assertRaisesRegex(ValueError, "no signing key"):
            verify_jwt(sign_token("other", '{"exp":2000}'), test_jwks(), now=1500)

    def test_reject_unsupported_alg(self) -> None:
        header = b64(b'{"alg":"HS256"}')
        payload = b64(b'{"exp":2000}')
        with self.assertRaisesRegex(ValueError, "unsupported"):
            verify_jwt(f"{header}.{payload}.c2ln", Jwks(), now=1500)

    def test_reject_malformed(self) -> None:
        with self.assertRaisesRegex(ValueError, "malformed"):
            decode_jwt("not-a-jwt")

    def test_validate_nbf_and_nonce(self) -> None:
        claims = TokenClaims(exp=2000, nbf=1800, nonce="n-1")
        with self.assertRaisesRegex(ValueError, "not yet valid"):
            validate_claims(claims, now=1400)
        with self.assertRaisesRegex(ValueError, "nonce"):
            validate_claims(claims, now=1900, nonce="wrong")
        validate_claims(claims, now=1900, nonce="n-1")


class ClientTest(unittest.TestCase):
    def config(self) -> Config:
        return Config(authority_url=AUTH, client_id="shop", redirect_uri="http://shop/cb")

    def test_validation(self) -> None:
        with self.assertRaisesRegex(ValueError, "authority_url"):
            Client(Config(authority_url="", client_id="x", redirect_uri="y"))
        with self.assertRaisesRegex(ValueError, "http"):
            Client(Config(authority_url="ftp://x", client_id="x", redirect_uri="y"))
        with self.assertRaisesRegex(ValueError, "client_id"):
            Client(Config(authority_url=AUTH, client_id="", redirect_uri="y"))

    def test_begin_login(self) -> None:
        login = Client(self.config()).begin_login()
        self.assertTrue(login.url.startswith(f"{AUTH}/oauth/authorize?"))
        self.assertIn("code_challenge_method=S256", login.url)
        self.assertIn(f"code_challenge={login.challenge}", login.url)
        self.assertIn(f"state={login.state}", login.url)
        self.assertEqual(len(login.verifier), 43)

    def test_discovery(self) -> None:
        transport = MockTransport(
            {
                f"GET {AUTH}/.well-known/identity-node.json": HttpResponse(
                    200,
                    json.dumps(
                        {
                            "node_id": "idm:s1.corp",
                            "display_name": "S1",
                            "keys": [],
                            "endpoints": {"token": f"{AUTH}/oauth/token"},
                        }
                    ),
                )
            }
        )
        metadata = Client(self.config(), transport).discovery()
        self.assertEqual(metadata.node_id, "idm:s1.corp")
        self.assertEqual(metadata.endpoints["token"], f"{AUTH}/oauth/token")

    def test_exchange_code(self) -> None:
        transport = MockTransport(
            {
                f"POST {AUTH}/oauth/token": HttpResponse(
                    200,
                    json.dumps(
                        {
                            "access_token": "at-1",
                            "token_type": "Bearer",
                            "expires_in": 600,
                            "refresh_token": "rt-1",
                        }
                    ),
                )
            }
        )
        tokens = Client(self.config(), transport).exchange_code("code-1", "verifier-1")
        self.assertEqual(tokens.access_token, "at-1")
        self.assertEqual(tokens.expires_in, 600)
        self.assertEqual(tokens.refresh_token, "rt-1")

    def test_token_error(self) -> None:
        transport = MockTransport(
            {
                f"POST {AUTH}/oauth/token": HttpResponse(
                    400, json.dumps({"error": "invalid_grant", "error_description": "code expired"})
                )
            }
        )
        with self.assertRaises(ApiError) as raised:
            Client(self.config(), transport).exchange_code("c", "v")
        self.assertEqual(raised.exception.status, 400)
        self.assertEqual(raised.exception.code, "invalid_grant")
        self.assertIn("code expired", str(raised.exception))

    def test_userinfo(self) -> None:
        transport = MockTransport(
            {
                f"GET {AUTH}/userinfo": HttpResponse(
                    200, json.dumps({"sub": "alice@s1.corp", "email_verified": True})
                )
            }
        )
        info = Client(self.config(), transport).userinfo("at-1")
        self.assertEqual(info.sub, "alice@s1.corp")
        self.assertTrue(info.email_verified)

    def test_revoke(self) -> None:
        transport = MockTransport({f"POST {AUTH}/oauth/revoke": HttpResponse(200, "")})
        Client(self.config(), transport).revoke("rt-1")

    def test_verify_token_end_to_end(self) -> None:
        transport = MockTransport(
            {
                f"GET {AUTH}/.well-known/identity-node.json": HttpResponse(
                    200,
                    json.dumps(
                        {"node_id": "idm:s1.corp", "display_name": "S1", "keys": [], "endpoints": {}}
                    ),
                ),
                f"GET {AUTH}/oauth/jwks.json": HttpResponse(
                    200,
                    json.dumps(
                        {
                            "keys": [
                                {
                                    "kty": "OKP",
                                    "crv": "Ed25519",
                                    "kid": "k1",
                                    "use": "sig",
                                    "x": b64(public_key()),
                                }
                            ]
                        }
                    ),
                ),
            }
        )
        token = sign_token("k1", '{"iss":"idm:s1.corp","aud":"shop","sub":"alice@s1.corp","exp":2000}')
        claims = Client(self.config(), transport).verify_token(token, audience="shop", now=1500)
        self.assertEqual(claims.sub, "alice@s1.corp")
        self.assertEqual(claims.iss, "idm:s1.corp")


class FederationTest(unittest.TestCase):
    def config(self) -> FederationConfig:
        return FederationConfig(authority_url=PEER, node_id="idm:s2.corp", peer_token="tok")

    def test_pull_events(self) -> None:
        query = encode_query({"since": "0", "limit": "2"})
        transport = MockTransport(
            {
                f"GET {PEER}/federation/v1/events?{query}": HttpResponse(
                    200,
                    json.dumps(
                        {
                            "events": [
                                {
                                    "seq": 1,
                                    "prev": "",
                                    "type": "account.link",
                                    "issuer": "idm:s1.corp",
                                    "iat": "2026-01-01T00:00:00Z",
                                    "payload": {"a": "alice@s1.corp"},
                                    "sig": "sig-1",
                                }
                            ],
                            "next": 2,
                            "has_more": False,
                        }
                    ),
                )
            }
        )
        page = FederationClient(self.config(), transport).pull_events(0, 2)
        self.assertEqual(len(page.events), 1)
        self.assertEqual(page.events[0].type, "account.link")
        self.assertEqual(page.events[0].seq, 1)
        self.assertEqual(page.next, 2)
        self.assertFalse(page.has_more)

    def test_pull_events_error(self) -> None:
        query = encode_query({"since": "0", "limit": "10"})
        transport = MockTransport(
            {
                f"GET {PEER}/federation/v1/events?{query}": HttpResponse(
                    401, json.dumps({"error": "unauthorized"})
                )
            }
        )
        with self.assertRaisesRegex(ApiError, "unauthorized"):
            FederationClient(self.config(), transport).pull_events(0, 10)

    def test_list_links(self) -> None:
        query = encode_query({"fqid": "alice@s1.corp"})
        transport = MockTransport(
            {
                f"GET {PEER}/federation/v1/links?{query}": HttpResponse(
                    200,
                    json.dumps(
                        [
                            {
                                "a": "alice@s1.corp",
                                "b": "alice@s2.corp",
                                "iat": "x",
                                "sig_a": "s1",
                                "sig_b": "s2",
                                "status": "active",
                            }
                        ]
                    ),
                )
            }
        )
        links = FederationClient(self.config(), transport).list_links("alice@s1.corp")
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0].b, "alice@s2.corp")
        self.assertEqual(links[0].status, "active")

    def test_fetch_keys(self) -> None:
        transport = MockTransport(
            {
                f"GET {PEER}/federation/v1/keys": HttpResponse(
                    200,
                    json.dumps(
                        {
                            "node_id": "idm:s1.corp",
                            "signing": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "AAAA"}],
                            "encryption": [],
                        }
                    ),
                )
            }
        )
        keys = FederationClient(self.config(), transport).fetch_keys()
        self.assertEqual(keys.node_id, "idm:s1.corp")
        self.assertEqual(keys.signing[0].kid, "k1")
        self.assertEqual(len(keys.encryption), 0)

    def test_pull_revocations(self) -> None:
        transport = MockTransport(
            {
                f"GET {PEER}/federation/v1/revocations": HttpResponse(
                    200, json.dumps({"issued_at": "2026-01-01T00:00:00Z", "entries": [], "sig": "x"})
                )
            }
        )
        bundle = FederationClient(self.config(), transport).pull_revocations()
        self.assertIn("issued_at", bundle)


if __name__ == "__main__":
    unittest.main()
