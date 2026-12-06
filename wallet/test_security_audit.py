#!/usr/bin/env python3
"""Regression tests for security self-review findings AUD-01..AUD-07 (2026-10-24)."""
from __future__ import annotations

import unittest

from wallet.backup import pack_backup, unpack_backup, BackupError
from wallet.broadcast import BroadcastMismatch, verify_broadcast, tx_binding_digest
from wallet.pins import PinRefuse, TemplatePins
from wallet.review import canonical_hex, format_spend_review
from wallet.token_spend import (
    TokenRefuse,
    TokenUnpinned,
    build_final_token_spend,
    build_token_spend,
    require_ready_to_prove,
    require_vault_owned_token_in,
    script_hash_owner_from_params,
)
from wallet.pqvault import VaultParams
from wallet.assets import IdentifierType
from wallet.kcc20 import OWNER_P2SH, TokenTemplate


def params():
    return VaultParams(
        scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
        control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
        recovery_lock_time=500_000_000, token_spend=True)


def legacy_template(th=b"\xcc" * 32):
    return TokenTemplate(b"\xaa" * 7, b"\xbb" * 5, shape="legacy",
                         template_hash=th, name="legacy")


def final_template(th=b"\xaa" * 32):
    return TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final",
                         template_hash=th, name="final")


class TestAud01Broadcast(unittest.TestCase):
    def test_binding_mismatch_refused(self):
        tx = {"version": 1, "inputs": [], "outputs": [{"value": 1, "scriptPublicKey": "00"}]}
        with self.assertRaises(BroadcastMismatch):
            verify_broadcast(tx, "ab" * 32, expected_binding="00" * 32)

    def test_reported_differs_without_flag(self):
        tx = {"version": 1, "inputs": [], "outputs": []}
        with self.assertRaises(BroadcastMismatch):
            verify_broadcast(tx, "cd" * 32)

    def test_ok_when_binding_matches_and_flag(self):
        tx = {"version": 1, "inputs": [], "outputs": []}
        bind = tx_binding_digest(tx)
        self.assertEqual(
            verify_broadcast(tx, "cd" * 32, expected_binding=bind,
                             allow_divergent_consensus_id=True),
            bind)

    def test_empty_reported_refused(self):
        tx = {"version": 1, "inputs": [], "outputs": []}
        with self.assertRaises(BroadcastMismatch):
            verify_broadcast(tx, "")


class TestAud02ReviewBinding(unittest.TestCase):
    def test_message_to_sign_required(self):
        t = final_template()
        pins = TemplatePins()
        pins.pin("final", "f", t.template_hash.hex(), 6, 4)
        p = params()
        owner = script_hash_owner_from_params(p)
        tin = t.token_spk_final(5, owner, OWNER_P2SH)
        tx, meta = build_final_token_spend(
            t, p, tin, 5, b"\x01" * 32, b"\x02" * 32, 5,
            vault_utxo={"txid": "22" * 32, "index": 0, "amount": 300_000_000},
            token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
            fee_sompi=60_000_000, pins=pins)
        self.assertTrue(meta["message_to_sign"])
        require_ready_to_prove(meta)
        # Tamper review: must refuse
        bad = dict(meta)
        bad["review_text"] = meta["review_text"] + "x"
        with self.assertRaises(Exception):
            require_ready_to_prove(bad)


class TestAud03Backup(unittest.TestCase):
    def test_roundtrip_xor_path_shape(self):
        blob = pack_backup({"a": 1}, "password-a")
        self.assertTrue(blob.startswith(b"PQBAKv2"))
        self.assertEqual(unpack_backup(blob, "password-a"), {"a": 1})

    def test_wrong_password(self):
        blob = pack_backup({"a": 1}, "password-a")
        with self.assertRaises(BackupError):
            unpack_backup(blob, "password-b")


class TestAud04TokenIn(unittest.TestCase):
    def test_foreign_escrow_refused(self):
        t = legacy_template()
        p = params()
        with self.assertRaises(TokenRefuse):
            require_vault_owned_token_in(t, p, b"foreign-spk", 5)

    def test_vault_owned_ok(self):
        t = legacy_template()
        p = params()
        owner = script_hash_owner_from_params(p)
        spk = t.token_spk(owner, IdentifierType.SCRIPT_HASH, 5, False)
        require_vault_owned_token_in(t, p, spk, 5)


class TestAud05LegacyPath(unittest.TestCase):
    def test_legacy_requires_pin_when_pins_passed(self):
        t = legacy_template()
        p = params()
        owner = script_hash_owner_from_params(p)
        tin = t.token_spk(owner, IdentifierType.SCRIPT_HASH, 5, False)
        pins = TemplatePins()
        with self.assertRaises(TokenUnpinned):
            build_token_spend(
                t, p, tin, 5, b"\x01" * 32, b"\x02" * 32, 5,
                vault_utxo={"txid": "22" * 32, "index": 0, "amount": 300_000_000,
                            "token_txid": "22" * 32, "token_index": 1},
                token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
                fee_sompi=1, pins=pins)


class TestAud06Canonical(unittest.TestCase):
    def test_hex_canonical(self):
        self.assertEqual(canonical_hex("0xAaBB"), "aabb")
        self.assertEqual(canonical_hex(b"\xaa\xbb"), "aabb")
        text = format_spend_review(
            vault="v", address="0xAb", network="n", amount_sompi=1, fee_sompi=1,
            outputs=[{"amount": 1, "spk": "0xCD"}])
        self.assertIn("address: ab", text)
        self.assertIn("-> cd", text)


class TestAud07PinsChecksum(unittest.TestCase):
    def test_checksum_mismatch(self):
        import os, tempfile
        pins = TemplatePins()
        td = tempfile.mkdtemp()
        p1 = os.path.join(td, "pins.json")
        c1 = os.path.join(td, "pins.sha256")
        pins.save(p1, checksum_out=c1)
        # Tamper pins
        with open(p1) as f:
            body = f.read()
        with open(p1, "w") as f:
            f.write(body.replace("kcc20-final-v1", "evil"))
        with self.assertRaises(PinRefuse):
            pins.verify_checksum(p1, c1)


if __name__ == "__main__":
    unittest.main()
