#!/usr/bin/env python3
"""Tests for the keyless spend builder. Validates the RpcTransaction shape,
fee math, and (critically) that the input signatureScript is byte-identical
to the pqvault Path A unlock that conformance test t5 proved the real engine
accepts. Run from the repo root:

    python3 -m unittest wallet.tn10.test_build_spend -v
"""
import binascii
import json
import os
import struct
import tempfile
import unittest

from wallet import pqvault as pv
from wallet import kaspa_address as ka
from wallet.tn10 import build_spend as bs


def _fake_export(dirpath):
    """A minimal proof-export dir with real-shaped (fake-value) fields."""
    ctx = {
        "txid_hex": "00" * 32, "outpoint_index": 3, "input_amount": 500_000_000,
        "out0_ver": 0, "out0_script_hex": binascii.hexlify(b"\xaa" * 35).decode(), "out0_amt": 200_000_000,
        "out1_ver": 0, "out1_script_hex": binascii.hexlify(b"\xbb" * 35).decode(), "out1_amt": 250_000_000,
        "policy_hash_hex": (pv.policy_hash(1, 1, [pv.sha256(b"k")])).hex(),
        "journal_digest_hex": "00" * 32, "k": 1, "n": 1,
    }
    json.dump(ctx, open(os.path.join(dirpath, "e2e_context.json"), "w"))
    fields = {"claim": b"\x01" * 32, "control_index": struct.pack("<I", 5),
              "control_digests": b"\x02" * 64, "seal": b"\x03" * 800,
              "image": b"\x33" * 32, "control_id": b"\x44" * 32}
    for n, v in fields.items():
        open(os.path.join(dirpath, n + ".hex"), "w").write(binascii.hexlify(v).decode())
    return ctx


class TestBuildSpend(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.ctx = _fake_export(self.d)
        self.params, ctx2 = bs.build_vault_params(self.d)

    def test_shape_and_fields(self):
        tx, meta = bs.build_spend_tx(self.d, self.params, self.ctx)
        self.assertEqual(tx["version"], 1)
        self.assertEqual(len(tx["inputs"]), 1)
        self.assertEqual(len(tx["outputs"]), 2)
        i0 = tx["inputs"][0]
        self.assertEqual(i0["previousOutpoint"]["transactionId"], "00" * 32)
        self.assertEqual(i0["previousOutpoint"]["index"], 3)
        self.assertEqual(i0["sequence"], 0)
        self.assertEqual(i0["computeBudget"], bs.DEFAULT_COMPUTE_BUDGET)
        self.assertEqual(tx["subnetworkId"], "00" * 20)
        # fee = 500M - (200M + 250M) = 50M
        self.assertEqual(meta["fee_sompi"], 50_000_000)

    def test_sig_script_matches_engine_proven_unlock(self):
        # The builder's signatureScript MUST equal pqvault.unlock_script_path_a
        # (the exact bytes conformance t5 executed on the real engine).
        tx, _ = bs.build_spend_tx(self.d, self.params, self.ctx)
        redeem = pv.redeem_script(self.params)
        want = pv.unlock_script_path_a_for(self.params, b"\x01" * 32, 5,
                                           b"\x02" * 64, b"\x03" * 800, redeem)
        got = binascii.unhexlify(tx["inputs"][0]["signatureScript"])
        self.assertEqual(got, want)

    def test_outputs_match_bound_journal_context(self):
        # Outputs must reproduce the bound context exactly, else Path A's
        # in-script reconstruction would fail.
        tx, _ = bs.build_spend_tx(self.d, self.params, self.ctx)
        o0 = tx["outputs"][0]
        self.assertEqual(o0["value"], self.ctx["out0_amt"])
        # wRPC JSON encodes ScriptPublicKey as one compact hex string: the u16
        # version as 4 BIG-endian hex chars, then the script. Getting the
        # version endianness wrong here is invisible while version == 0, which
        # is exactly how WC-RT-21 hid, so assert the full string.
        self.assertEqual(o0["scriptPublicKey"],
                         "%04x%s" % (self.ctx["out0_ver"], self.ctx["out0_script_hex"]))
        self.assertIsInstance(o0["scriptPublicKey"], str)

    def test_rpc_shape_has_the_fields_serde_requires(self):
        # serde only defaults a field marked #[serde(default)]; Option fields
        # without it must be present (as null) or deserialization fails.
        tx, _ = bs.build_spend_tx(self.d, self.params, self.ctx)
        self.assertIn("mass", tx)
        self.assertIn("verboseData", tx)
        self.assertIn("verboseData", tx["inputs"][0])
        for o in tx["outputs"]:
            self.assertIn("verboseData", o)
            self.assertIn("covenant", o)

    def test_spk_version_encodes_big_endian(self):
        from wallet.tn10.sighash import spk_to_rpc, spk_from_rpc
        self.assertEqual(spk_to_rpc(1, b"\xab"), "0001ab")
        self.assertEqual(spk_from_rpc("0001ab"), (1, b"\xab"))

    def test_non_positive_fee_rejected(self):
        with self.assertRaises(ValueError):
            bs.build_spend_tx(self.d, self.params, self.ctx, utxo_amount=1)

    def test_make_output_to_address_roundtrips(self):
        addr = ka.encode_p2pk_address(bytes(range(32)), "testnet")
        out = bs.make_output_to_address(addr, 123)
        self.assertEqual(out["value"], 123)
        spk = binascii.unhexlify(out["scriptPublicKey"][4:])
        self.assertEqual(spk[0], 0x20)
        self.assertEqual(spk[-1], 0xac)
        self.assertEqual(spk[1:33], bytes(range(32)))


if __name__ == "__main__":
    unittest.main()
