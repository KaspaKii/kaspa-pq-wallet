#!/usr/bin/env python3
"""Verify our Kaspa address codec against the CANONICAL rusty-kaspa vectors
(crypto/addresses/src/lib.rs). If these pass, the codec matches the network's
own implementation.

    python3 -m unittest wallet.test_kaspa_address -v
"""
import unittest

from wallet import kaspa_address as ka


class TestCanonicalVectors(unittest.TestCase):
    # (version, payload_hex, network, expected address) from rusty-kaspa tests.
    VECTORS = [
        (ka.VERSION_P2PK, "00" * 32, "testnet",
         "kaspatest:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhqrxplya"),
        (ka.VERSION_P2PK, "00" * 32, "mainnet",
         "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
        (ka.VERSION_P2PK,
         "5fff3c4da18f45adcdd499e44611e9fff148ba69db3c4ea2ddd955fc46a59522",
         "mainnet",
         "kaspa:qp0l70zd5x85ttwd6jv7g3s3a8llzj96d8dncn4zmhv4tlzx5k2jyqh70xmfj"),
    ]

    def test_encode_matches_canonical(self):
        for version, payload_hex, net, want in self.VECTORS:
            got = ka.encode_address(bytes.fromhex(payload_hex), version, net)
            self.assertEqual(got, want, "%s/%s" % (net, payload_hex[:8]))

    def test_roundtrip(self):
        for version, payload_hex, net, want in self.VECTORS:
            v, p = ka.decode_address(want)
            self.assertEqual(v, version)
            self.assertEqual(p, bytes.fromhex(payload_hex))

    def test_p2sh_roundtrip(self):
        # No canonical P2SH vector in the grep, but the codec is identical
        # save the version byte; round-trip proves internal consistency.
        h = bytes(range(32))
        for net in ("testnet", "mainnet"):
            addr = ka.encode_p2sh_address(h, net)
            self.assertTrue(addr.startswith(ka.PREFIXES[net] + ":"))
            v, p = ka.decode_address(addr)
            self.assertEqual(v, ka.VERSION_P2SH)
            self.assertEqual(p, h)

    def test_checksum_rejects_tamper(self):
        good = self.VECTORS[0][3]
        bad = good[:-1] + ("q" if good[-1] != "q" else "p")
        with self.assertRaises(ValueError):
            ka.decode_address(bad)


if __name__ == "__main__":
    unittest.main()
