#!/usr/bin/env python3
"""Tests: UTXO compounding, pending journals, Final SPK reconstruction (AUD-08)."""
from __future__ import annotations

import hashlib
import os
import tempfile
import unittest

from wallet.compound import CompoundRefuse, build_compound, select_compoundable
from wallet.kcc20 import OWNER_P2SH, TokenTemplate, encode_final_state
from wallet.pending import PendingError, PendingJournal
from wallet.token_spend import script_hash_owner_from_params
from wallet.pqvault import VaultParams


def params():
    return VaultParams(
        scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
        control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
        recovery_lock_time=500_000_000)


class TestCompound(unittest.TestCase):
    def test_select_largest_first(self):
        utxos = [
            {"amount": 1, "transactionId": "00" * 32, "index": 0},
            {"amount": 50, "transactionId": "11" * 32, "index": 1},
            {"amount": 10, "transactionId": "22" * 32, "index": 0},
        ]
        got = select_compoundable(utxos)
        self.assertEqual([u["amount"] for u in got], [50, 10, 1])

    def test_build_compound(self):
        utxos = [
            {"amount": 200_000_000, "transactionId": "00" * 32, "index": 0},
            {"amount": 150_000_000, "transactionId": "11" * 32, "index": 1},
        ]
        dest = b"\x01" * 32
        tx, meta = build_compound(utxos, dest, fee_sompi=1_000_000)
        self.assertEqual(len(tx["inputs"]), 2)
        self.assertEqual(meta["out"], 349_000_000)
        self.assertTrue(meta["message_to_sign"])

    def test_below_floor_refused(self):
        utxos = [
            {"amount": 2_000_000, "transactionId": "00" * 32, "index": 0},
            {"amount": 1_000_000, "transactionId": "11" * 32, "index": 0},
        ]
        with self.assertRaises(CompoundRefuse):
            build_compound(utxos, b"\x01" * 32, fee_sompi=100_000)


class TestPending(unittest.TestCase):
    def test_chain_and_open_items(self):
        td = tempfile.mkdtemp()
        j = PendingJournal(os.path.join(td, "pending.jsonl"))
        j.append("commit", {"op_id": "op1", "stage": "commit"})
        j.append("reveal", {"op_id": "op1", "stage": "reveal"})
        self.assertEqual(len(j.open_items()), 2)
        j.mark_done("op1", {"txid": "ab"})
        self.assertEqual(len(j.open_items()), 0)

    def test_tamper_detected(self):
        td = tempfile.mkdtemp()
        path = os.path.join(td, "p.jsonl")
        j = PendingJournal(path)
        j.append("commit", {"op_id": "x"})
        with open(path) as f:
            body = f.read()
        with open(path, "w") as f:
            f.write(body.replace("commit", "hacked"))
        with self.assertRaises(PendingError):
            PendingJournal(path)


class TestFinalSpkReconstruction(unittest.TestCase):
    """Mirror of the guest's AUD-08 reconstruction."""

    def test_matches_token_spk_final(self):
        t = TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final",
                          template_hash=b"\xaa" * 32)
        owner = b"\x07" * 32
        dest = b"\x02" * 32
        amount = 5
        spk = t.token_spk_final(amount, dest, OWNER_P2SH)
        # Guest reconstruction
        state = encode_final_state(amount, dest, OWNER_P2SH, 0, b"\x00" * 32, b"\x00" * 32)
        redeem = t.prefix + state + t.suffix
        h = hashlib.blake2b(redeem, digest_size=32).digest()
        expect = bytes([0xAA, 0x20]) + h + bytes([0x87])
        self.assertEqual(spk, expect)

    def test_legacy_reconstruction(self):
        from wallet.kcc20 import encode_legacy_state
        from wallet.assets import IdentifierType
        t = TokenTemplate(b"\xaa" * 7, b"\xbb" * 5, shape="legacy")
        dest = b"\x02" * 32
        spk = t.token_spk(dest, IdentifierType.SCRIPT_HASH, 9, False)
        state = encode_legacy_state(dest, IdentifierType.SCRIPT_HASH, 9, False)
        redeem = t.prefix + state + t.suffix
        h = hashlib.blake2b(redeem, digest_size=32).digest()
        expect = bytes([0xAA, 0x20]) + h + bytes([0x87])
        self.assertEqual(spk, expect)


if __name__ == "__main__":
    unittest.main()
