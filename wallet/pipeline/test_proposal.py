#!/usr/bin/env python3
"""Tests for the SpendProposal source-of-truth artifact.

    python3 -m unittest wallet.pipeline.test_proposal -v
"""
import binascii
import hashlib
import unittest

from wallet import pqvault as pv
from wallet.pipeline import proposal as P


def sample_policy(n=3, k=2):
    hs = sorted(hashlib.sha256(bytes([i])).digest() for i in range(n))
    return {"k": k, "n": n, "pk_hashes": [h.hex() for h in hs]}


def sample_prop():
    return {
        "version": 1, "scheme": pv.SCHEME_MLDSA44,
        "policy": sample_policy(),
        "vault": {"image_id": ("33" * 32), "control_id": ("44" * 32),
                  "recovery_hash": ("55" * 32), "recovery_lock_daa": 470_000_000},
        "spend": {"outpoint": {"txid": ("aa" * 32), "index": 7},
                  "input_amount": 500_000_000,
                  "outputs": [
                      {"spk_version": 0, "spk_hex": binascii.hexlify(b"\x11" * 35).decode(), "amount": 200_000_000},
                      {"spk_version": 0, "spk_hex": binascii.hexlify(b"\x22" * 35).decode(), "amount": 250_000_000},
                  ]},
    }


class TestProposal(unittest.TestCase):
    def test_validate_ok(self):
        P.validate(sample_prop())

    def test_preimage_equals_pqvault_direct(self):
        prop = sample_prop()
        # The proposal's preimage must equal a direct pqvault construction.
        ph = P.policy_hash_of(prop)
        outs = [(pv.spk_to_bytes(0, b"\x11" * 35), 200_000_000),
                (pv.spk_to_bytes(0, b"\x22" * 35), 250_000_000)]
        want = pv.journal_preimage(pv.SCHEME_MLDSA44, ph,
                                   binascii.unhexlify("aa" * 32), 7, 500_000_000, outs)
        self.assertEqual(P.preimage_of(prop), want)
        self.assertEqual(len(P.preimage_of(prop)), pv.JOURNAL_LEN)

    def test_address_matches_params(self):
        prop = sample_prop()
        self.assertEqual(P.vault_address(prop, "testnet"),
                         pv.vault_address(P.to_params(prop), "testnet"))

    def test_render_shows_amounts_and_fee(self):
        r = P.render_human(sample_prop())
        self.assertIn("200000000 sompi", r)
        self.assertIn("fee:", r)
        self.assertIn("journal digest:", r)

    def test_rejects_unsorted_policy(self):
        prop = sample_prop()
        prop["policy"]["pk_hashes"].reverse()
        with self.assertRaises(ValueError):
            P.validate(prop)

    def test_rejects_three_outputs(self):
        prop = sample_prop()
        prop["spend"]["outputs"].append(prop["spend"]["outputs"][0])
        with self.assertRaises(ValueError):
            P.validate(prop)

    def test_rejects_non_positive_fee(self):
        prop = sample_prop()
        prop["spend"]["outputs"][0]["amount"] = 500_000_000
        with self.assertRaises(ValueError):
            P.validate(prop)

    def test_tamper_changes_digest(self):
        prop = sample_prop()
        d0 = P.journal_digest_of(prop)
        prop["spend"]["outputs"][1]["amount"] += 1
        self.assertNotEqual(P.journal_digest_of(prop), d0)


def sample_roll_prop():
    """A rolling spend whose change output is a real bound vault, so the
    roll_target re-derivation has something true to match against."""
    prop = sample_prop()
    roll = {
        "image_id": ("33" * 32), "control_id": ("44" * 32),
        "recovery_hash": ("55" * 32), "recovery_lock_daa": 470_000_000,
        # version-prefixed P2SH destination for the recovery
        "recovery_spk": binascii.hexlify(
            b"\x00\x00\xaa\x20" + b"\x99" * 32 + b"\x87").decode(),
        "recovery_max_fee": 100_000_000,
    }
    prop["roll_target"] = roll
    # Make output 1 the address the roll target actually derives.
    spk = P.roll_change_spk(prop)
    prop["spend"]["outputs"][1]["spk_version"] = 0
    prop["spend"]["outputs"][1]["spk_hex"] = spk[2:].hex()
    return prop


class TestRollTarget(unittest.TestCase):
    """WC-RT-68. A roll's change output is a vault, and signers used to see
    only its P2SH: nothing let them tell a roll into their own next vault from
    a roll into an unbound one, or one whose recovery belongs to the
    coordinator. The proposal now carries the roll target's params, and review
    re-derives the change address from them."""

    def test_roll_target_round_trips(self):
        P.validate(sample_roll_prop())

    def test_render_shows_the_roll_targets_recovery(self):
        r = P.render_human(sample_roll_prop())
        self.assertIn("ROLL TARGET", r)
        self.assertIn("Path B to:", r)
        self.assertIn("Path B fee cap:  100000000 sompi", r)
        self.assertIn("Path B horizon:  DAA 470000000", r)

    def test_roll_target_vault_matches_change_output(self):
        prop = sample_roll_prop()
        spk = P.roll_change_spk(prop)
        out = prop["spend"]["outputs"][1]
        self.assertEqual(spk, pv.spk_to_bytes(out["spk_version"],
                                              binascii.unhexlify(out["spk_hex"])))

    def test_rejects_a_roll_target_that_is_not_the_change_output(self):
        """The whole control: a coordinator cannot name one vault and pay a
        different one. The re-derived address must be the change output."""
        prop = sample_roll_prop()
        prop["roll_target"]["recovery_hash"] = "77" * 32
        with self.assertRaises(ValueError) as cm:
            P.validate(prop)
        self.assertIn("roll_target does not describe the change output",
                      str(cm.exception))

    def test_rejects_a_roll_target_rebound_to_another_destination(self):
        """A coordinator rolling into a vault bound to its OWN recovery must
        not be able to pass the change off as the vault the signers approved."""
        prop = sample_roll_prop()
        prop["roll_target"]["recovery_spk"] = binascii.hexlify(
            b"\x00\x00\xaa\x20" + b"\x42" * 32 + b"\x87").decode()
        with self.assertRaises(ValueError) as cm:
            P.validate(prop)
        self.assertIn("roll_target does not describe the change output",
                      str(cm.exception))

    def test_unbound_roll_target_is_visible(self):
        """A roll into an unbound vault must say so, not hide behind a P2SH."""
        prop = sample_roll_prop()
        del prop["roll_target"]["recovery_spk"]
        del prop["roll_target"]["recovery_max_fee"]
        spk = P.roll_change_spk(prop)
        prop["spend"]["outputs"][1]["spk_hex"] = spk[2:].hex()
        P.validate(prop)
        r = P.render_human(prop)
        self.assertIn("UNBOUND", r)

    def test_absent_roll_target_is_stated(self):
        r = P.render_human(sample_prop())
        self.assertIn("not described as a roll target", r)


if __name__ == "__main__":
    unittest.main()
