#!/usr/bin/env python3
"""Tests: signer review surface and velocity log."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from wallet.review_cli import render
from wallet.token_spend import build_final_token_spend, require_ready_to_prove, script_hash_owner_from_params
from wallet.kcc20 import OWNER_P2SH, TokenTemplate
from wallet.pins import TemplatePins
from wallet.pqvault import VaultParams
from wallet.velocity import VelocityLog, VelocityRefuse


def params():
    return VaultParams(
        scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
        control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
        recovery_lock_time=500_000_000, token_spend=True)


def sample_meta():
    th = b"\xaa" * 32
    t = TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final", template_hash=th)
    pins = TemplatePins()
    pins.pin("final", "tok", th.hex(), 6, 4)
    p = params()
    owner = script_hash_owner_from_params(p)
    tin = t.token_spk_final(5, owner, OWNER_P2SH)
    tx, meta = build_final_token_spend(
        t, p, tin, 5, b"\x01" * 32, b"\x02" * 32, 5,
        vault_utxo={"txid": "22" * 32, "index": 0, "amount": 300_000_000},
        token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
        fee_sompi=60_000_000, pins=pins)
    return meta


class TestReviewCli(unittest.TestCase):
    def test_render_has_checklist_and_message(self):
        meta = sample_meta()
        require_ready_to_prove(meta)
        text = render(meta)
        self.assertIn("Signer checklist", text)
        self.assertIn(meta["message_to_sign"], text)
        self.assertIn("Do not sign journal_preimage alone", text)

    def test_refuse_without_binding(self):
        meta = sample_meta()
        del meta["message_to_sign"]
        with self.assertRaises(Exception):
            require_ready_to_prove(meta)


class TestVelocity(unittest.TestCase):
    def test_window_and_cap(self):
        td = tempfile.mkdtemp()
        v = VelocityLog(os.path.join(td, "v.jsonl"), window_seconds=3600,
                        max_events=2, max_value_sompi=1000)
        v.record("spend", 100)
        v.check(100)
        v.record("spend", 100)
        with self.assertRaises(VelocityRefuse):
            v.check(100)  # would be 3rd event

    def test_value_cap(self):
        td = tempfile.mkdtemp()
        v = VelocityLog(os.path.join(td, "v.jsonl"), window_seconds=3600,
                        max_events=10, max_value_sompi=250)
        v.record("spend", 200)
        with self.assertRaises(VelocityRefuse):
            v.check(100)


if __name__ == "__main__":
    unittest.main()
