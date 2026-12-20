"""Shared token-validation conformance vectors."""

from __future__ import annotations

import json
import pathlib
import unittest

from idmesh import Jwks, verify_jwt

CORPUS = pathlib.Path(__file__).parent / "vectors" / "token-validation.json"


class ConformanceTest(unittest.TestCase):
    def test_vectors(self) -> None:
        document = json.loads(CORPUS.read_text())
        jwks = Jwks.parse(json.dumps(document["jwks"]))
        for vector in document["vectors"]:
            with self.subTest(vector["name"]):
                options = {
                    "issuer": document["issuer"],
                    "audience": document["audience"],
                    "now": document["now"],
                }
                if vector["expect"]["valid"]:
                    claims = verify_jwt(vector["token"], jwks, **options)
                    self.assertEqual(claims.iss, document["issuer"])
                else:
                    with self.assertRaisesRegex(ValueError, vector["expect"]["error"]):
                        verify_jwt(vector["token"], jwks, **options)


if __name__ == "__main__":
    unittest.main()
