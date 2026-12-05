#!/usr/bin/env python3
"""Tests: network policy and pre-broadcast gate."""
from __future__ import annotations

import unittest

from wallet.broadcast import tx_binding_digest
from wallet.gate import GateRefuse, run_gate
from wallet.kcc20 import OWNER_P2SH, TokenTemplate
from wallet.network import NetworkRefuse, Policy, ValueCapRefuse
from wallet.pins import TemplatePins
from wallet.pqvault import VaultParams
from wallet.token_spend import build_final_token_spend, script_hash_owner_from_params


def params():
    return VaultParams(
        scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
        control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
        recovery_lock_time=500_000_000)


class TestPolicy(unittest.TestCase):
    def test_mainnet_disabled(self):
        p = Policy()
        with self.assertRaises(NetworkRefuse):
            p.require_network("mainnet")

    def test_wrong_network(self):
        p = Policy({"network": "testnet-10"})
        with self.assertRaises(NetworkRefuse):
            p.require_network("mainnet")
        p.require_network("testnet-10")

    def test_value_cap(self):
        p = Policy({"max_vault_spend_sompi": 100})
        with self.assertRaises(ValueCapRefuse):
            p.require_value(101)
        p.require_value(100)

    def test_mainnet_enabled_allows(self):
        p = Policy({"network": "mainnet", "mainnet_enabled": True})
        p.require_network("mainnet")


class TestGate(unittest.TestCase):
    def test_full_gate_pass(self):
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
            fee_sompi=1_000_000, pins=pins)
        meta["tx_binding"] = tx_binding_digest(tx)
        res = run_gate(
            tx=tx, meta=meta, policy=Policy({"network": "testnet-10"}),
            network="testnet-10", pins=pins, template=t, vault_params=p,
            amount_sompi=300_000_000, kind="token")
        self.assertTrue(res["ok"])
        names = [c["check"] for c in res["checks"]]
        self.assertIn("review_hash", names)
        self.assertIn("tx_binding", names)

    def test_gate_refuses_mainnet(self):
        res_err = None
        try:
            run_gate(tx={"version": 1, "inputs": [], "outputs": []},
                     meta={}, policy=Policy(), network="mainnet")
        except GateRefuse as e:
            res_err = e
        self.assertIsNotNone(res_err)

    def test_gate_refuses_binding_drift(self):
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
            fee_sompi=1_000_000, pins=pins)
        with self.assertRaises(GateRefuse):
            run_gate(tx=tx, meta=meta, policy=Policy({"network": "testnet-10"}),
                     network="testnet-10", expected_binding="00" * 32)


if __name__ == "__main__":
    unittest.main()
