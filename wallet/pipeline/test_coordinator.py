#!/usr/bin/env python3
"""Tests for the coordinator's routing + quorum verification (no ML-DSA math).

    python3 -m unittest wallet.pipeline.test_coordinator -v
"""
import hashlib
import unittest

from wallet.pipeline import proposal as P, coordinator as C
from wallet.pipeline.test_proposal import sample_prop


def fake_sig_for_index(prop, idx):
    """A structurally-valid collected signature: pk matching policy entry idx,
    plus a 2420-byte placeholder signature (ML-DSA math is verified elsewhere)."""
    policy_hashes = sorted(bytes.fromhex(h) for h in prop["policy"]["pk_hashes"])
    # Find a pk whose sha256 equals policy_hashes[idx]. We don't have the pks,
    # so this test injects the pk directly by searching the sample construction.
    # sample_prop policy uses sha256(bytes([i])) as pk_hashes; invert by scanning.
    for cand in range(256):
        pk = bytes([cand])
        if hashlib.sha256(pk).digest() == policy_hashes[idx]:
            return {"index": idx, "pk_hex": pk.hex(), "sig_hex": "00" * 2420}
    raise AssertionError("no preimage pk found (test fixture assumption)")


class TestCoordinator(unittest.TestCase):
    def setUp(self):
        # Rebuild sample policy so pk_hashes = sha256(bytes([i])) are invertible.
        self.prop = sample_prop()
        hs = sorted(hashlib.sha256(bytes([i])).digest() for i in range(3))
        self.prop["policy"] = {"k": 2, "n": 3, "pk_hashes": [h.hex() for h in hs]}
        P.validate(self.prop)

    def test_sign_request_contains_preimage_and_review(self):
        req = C.sign_request(self.prop, 0)
        self.assertEqual(req["preimage_hex"], P.preimage_of(self.prop).hex())
        self.assertIn("AUTHORIZATION", req["review"])

    def test_verify_collected_ok(self):
        sigs = [fake_sig_for_index(self.prop, 0), fake_sig_for_index(self.prop, 1)]
        C.verify_collected(self.prop, sigs)  # must not raise

    def test_rejects_wrong_count(self):
        sigs = [fake_sig_for_index(self.prop, 0)]  # only 1, need K=2
        with self.assertRaises(ValueError):
            C.verify_collected(self.prop, sigs)

    def test_rejects_duplicate_index(self):
        sigs = [fake_sig_for_index(self.prop, 0), fake_sig_for_index(self.prop, 0)]
        with self.assertRaises(ValueError):
            C.verify_collected(self.prop, sigs)

    def test_rejects_pk_not_in_policy(self):
        sigs = [fake_sig_for_index(self.prop, 0), fake_sig_for_index(self.prop, 1)]
        sigs[1]["pk_hex"] = (b"\xff" * 5).hex()  # not a policy key
        with self.assertRaises(ValueError):
            C.verify_collected(self.prop, sigs)

    def test_rejects_bad_sig_length(self):
        sigs = [fake_sig_for_index(self.prop, 0), fake_sig_for_index(self.prop, 1)]
        sigs[0]["sig_hex"] = "00" * 100
        with self.assertRaises(ValueError):
            C.verify_collected(self.prop, sigs)

    def test_witness_ordered(self):
        sigs = [fake_sig_for_index(self.prop, 1), fake_sig_for_index(self.prop, 0)]
        w = C.build_quorum_witness(self.prop, sigs)
        self.assertEqual([s["index"] for s in w["signers"]], [0, 1])


if __name__ == "__main__":
    unittest.main()
