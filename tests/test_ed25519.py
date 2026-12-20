"""Ed25519 verification against the RFC 8032 test vector."""

import unittest

from idmesh._ed25519 import verify

PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
SIGNATURE = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


class Ed25519Test(unittest.TestCase):
    def test_rfc8032_vector(self) -> None:
        self.assertTrue(verify(PUBLIC, b"", SIGNATURE))

    def test_rejects_tampered_message(self) -> None:
        self.assertFalse(verify(PUBLIC, b"x", SIGNATURE))

    def test_rejects_tampered_signature(self) -> None:
        bad = bytearray(SIGNATURE)
        bad[0] ^= 1
        self.assertFalse(verify(PUBLIC, b"", bytes(bad)))

    def test_rejects_bad_lengths(self) -> None:
        self.assertFalse(verify(b"", b"", b""))
        self.assertFalse(verify(PUBLIC, b"", SIGNATURE[:63]))


if __name__ == "__main__":
    unittest.main()
