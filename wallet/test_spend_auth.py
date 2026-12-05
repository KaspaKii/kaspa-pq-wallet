#!/usr/bin/env python3
"""Tests: device auth on spend paths, velocity in gate, pins checksum auto-load."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from wallet.auth import AuthToken
from wallet.biometric import DeviceSession
from wallet.gate import GateRefuse, run_gate
from wallet.kcc20 import OWNER_P2SH, TokenTemplate
from wallet.network import Policy
from wallet.pins import PinRefuse, TemplatePins
from wallet.pqvault import VaultParams
from wallet.token_spend import build_final_token_spend, require_device_if_policy, script_hash_owner_from_params


def params():
    return VaultParams(
        scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
        control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
        recovery_lock_time=500_000_000)


def sample_build():
    th = b"\xaa" * 32
    t = TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final", template_hash=th)
    pins = TemplatePins()
    pins.pin("final", "tok", th.hex(), 6, 4)
    p = params()
    owner = script_hash_owner_from_params(p)
    tin = t.token_spk_final(5, owner, OWNER_P2SH)
    return build_final_token_spend(
        t, p, tin, 5, b"\x01" * 32, b"\x02" * 32, 5,
        vault_utxo={"txid": "22" * 32, "index": 0, "amount": 300_000_000},
        fee_sompi=1_000_000, pins=pins)


class TestV1SpendIsGated(unittest.TestCase):
    """AUD-39 (MEDIUM). `pq vault spend` was the one spend path that skipped
    the hardening the token path got: no review hash, no gate, no device
    session, no velocity cap. It proved and broadcast straight through. The
    builder now emits the bound review, so the gate can run on it, and the
    CLI runs the gate before it submits."""

    def _export(self, d):
        import struct
        from wallet import pqvault as pv
        for name, blob in [
                ("image", b"\x44" * 32),
                ("control_id", b"\x55" * 32),
                ("claim", b"\x01" * 32),
                ("control_index", struct.pack("<I", 0)),
                ("control_digests", b"\x02" * 32),
                ("seal", b"\x03" * 64),
        ]:
            with open(os.path.join(d, name + ".hex"), "w") as f:
                f.write(blob.hex())
        return d

    def test_v1_spend_meta_carries_the_bound_review(self):
        """Without these fields the gate refuses anything that is not a token
        spend, which is exactly what made the v1 path a bypass: it was not
        that the gate said yes, it was never asked."""
        from wallet.tn10 import build_spend as bs
        with tempfile.TemporaryDirectory() as td:
            self._export(td)
            p = params()
            ctx = {
                "txid_hex": "22" * 32, "outpoint_index": 0,
                "input_amount": 5_000_000_000,
                "out0_ver": 0, "out0_script_hex": "aa" + "11" * 33 + "87",
                "out0_amt": 3_000_000_000,
                "out1_ver": 0, "out1_script_hex": "aa" + "22" * 33 + "87",
                "out1_amt": 1_900_000_000,
            }
            _tx, meta = bs.build_spend_tx(
                td, p, ctx, compute_budget=10,
                vault_address="kaspatest:pqexample", network="testnet")
        for field in ("message_to_sign", "review_text", "review_digest",
                      "journal_preimage", "journal_digest"):
            self.assertIn(field, meta, "v1 spend meta must carry %s" % field)
        self.assertIn("pq spend review v1", meta["review_text"])
        self.assertIn("kaspatest:pqexample", meta["review_text"])

    def test_the_v1_meta_actually_passes_the_gate(self):
        """The binding has to be usable, not just present."""
        from wallet.tn10 import build_spend as bs
        from wallet.broadcast import tx_binding_digest
        from wallet.token_spend import require_ready_to_prove
        with tempfile.TemporaryDirectory() as td:
            self._export(td)
            p = params()
            ctx = {
                "txid_hex": "22" * 32, "outpoint_index": 0,
                "input_amount": 5_000_000_000,
                "out0_ver": 0, "out0_script_hex": "aa" + "11" * 33 + "87",
                "out0_amt": 3_000_000_000,
                "out1_ver": 0, "out1_script_hex": "aa" + "22" * 33 + "87",
                "out1_amt": 1_900_000_000,
            }
            tx, meta = bs.build_spend_tx(
                td, p, ctx, compute_budget=10,
                vault_address="kaspatest:pqexample", network="testnet")
        # The review check the gate runs must pass on this meta.
        require_ready_to_prove(meta)
        # And the gate itself must not refuse it for missing review binding.
        res = run_gate(tx=tx, meta=meta, policy=Policy({"network": "testnet-10", "max_vault_spend_sompi": 10_000_000_000}),
                       network="testnet-10", expected_binding=tx_binding_digest(tx),
                       amount_sompi=5_000_000_000, kind="vault")
        self.assertTrue(all(c["ok"] for c in res["checks"]), res["checks"])


class TestDeviceAuthOnSpend(unittest.TestCase):
    def test_policy_requires_session(self):
        pol = Policy({"require_device_auth": True, "min_auth_level": "none"})
        td = tempfile.mkdtemp()
        # no session -> refuse
        from wallet import biometric as B
        old = B.SESSION_DIR
        try:
            B.SESSION_DIR = td
            s = DeviceSession(path=os.path.join(td, "session.json"))
            # current without unlock
            with self.assertRaises(Exception):
                require_device_if_policy(pol)
            os.environ["PQ_AUTH"] = "none"
            s.unlock(level="pin", ttl_seconds=300, pin="9999")
            # DeviceSession uses default path in require_device_if_policy
            # so patch by unlocking default path too
            s2 = DeviceSession()
            s2.unlock(level="pin", ttl_seconds=300, pin="9999")
            rec = require_device_if_policy(pol)
            self.assertIsNotNone(rec)
        finally:
            B.SESSION_DIR = old
            os.environ.pop("PQ_AUTH", None)
            try:
                DeviceSession().lock()
            except Exception:
                pass

    def test_gate_refuses_without_session(self):
        pol = Policy({"require_device_auth": True, "min_auth_level": "pin",
                      "network": "testnet-10"})
        # lock any existing session
        DeviceSession().lock()
        with self.assertRaises(GateRefuse):
            run_gate(tx={"version": 1, "inputs": [], "outputs": []},
                     meta={}, policy=pol, network="testnet-10")


class TestVelocityInGate(unittest.TestCase):
    def test_velocity_blocks_third_spend(self):
        td = tempfile.mkdtemp()
        vpath = os.path.join(td, "v.jsonl")
        pol = Policy({
            "network": "testnet-10",
            "require_review_hash": False,
            "require_device_auth": False,
            "require_velocity": True,
            "velocity_log": vpath,
            "velocity_max_events": 1,
        })
        tx = {"version": 1, "inputs": [], "outputs": []}
        # first ok
        run_gate(tx=tx, meta={}, policy=pol, network="testnet-10",
                 amount_sompi=1, kind="vault")
        # second refused (window already has 1 event... check is >= max)
        # record one more via gate by passing amount; first call didn't record.
        # Velocity.check only checks; record separately:
        from wallet.velocity import VelocityLog
        VelocityLog(vpath).record("spend", 1)
        with self.assertRaises(GateRefuse):
            run_gate(tx=tx, meta={}, policy=pol, network="testnet-10",
                     amount_sompi=1, kind="vault")


class TestPinsAutoChecksum(unittest.TestCase):
    def test_mismatch_refused_on_load(self):
        td = tempfile.mkdtemp()
        pins_path = os.path.join(td, "pins.json")
        csum_path = os.path.join(td, "pins.sha256")
        pins = TemplatePins()
        pins.pin("final", "x", "ab" * 32, 1, 1)
        pins.save(pins_path, checksum_out=csum_path)
        # tamper
        with open(pins_path) as f:
            body = f.read()
        with open(pins_path, "w") as f:
            f.write(body.replace("ab" * 32, "cd" * 32))
        with self.assertRaises(PinRefuse):
            TemplatePins.load(pins_path)


class TestAuthTokenBind(unittest.TestCase):
    def test_message_binding(self):
        td = tempfile.mkdtemp()
        at = AuthToken(os.path.join(td, "a.jsonl"))
        msg = b"message_to_sign-bytes"
        rec = at.issue(msg, ttl_seconds=60)
        at.consume(rec["token"], msg)
        self.assertTrue(rec["token"])


if __name__ == "__main__":
    unittest.main()
