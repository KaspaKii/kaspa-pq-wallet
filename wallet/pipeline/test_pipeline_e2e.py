#!/usr/bin/env python3
"""End-to-end pipeline wiring test (offline): a SpendProposal drives the spend
builder, and the builder refuses a receipt that does not prove that proposal.

    python3 -m unittest wallet.pipeline.test_pipeline_e2e -v
"""
import binascii
import json
import os
import struct
import tempfile
import unittest

from wallet.pipeline import proposal as P
from wallet.tn10 import build_spend as bs
from wallet.pipeline.test_proposal import sample_prop


def _export_matching(dirpath, prop):
    """Write a proof-export dir whose journal.hex matches the proposal's
    journal digest (simulating a real receipt for this proposal), plus
    real-shaped placeholder proof fields."""
    open(os.path.join(dirpath, "journal.hex"), "w").write(P.journal_digest_of(prop).hex())
    fields = {"claim": b"\x01" * 32, "control_index": struct.pack("<I", 0),
              "control_digests": b"\x02" * 32, "seal": b"\x03" * 800,
              "image": binascii.unhexlify(prop["vault"]["image_id"]),
              "control_id": binascii.unhexlify(prop["vault"]["control_id"])}
    for n, v in fields.items():
        open(os.path.join(dirpath, n + ".hex"), "w").write(binascii.hexlify(v).decode())


class TestPipelineE2E(unittest.TestCase):
    def test_proposal_drives_builder(self):
        prop = sample_prop()
        d = tempfile.mkdtemp()
        _export_matching(d, prop)
        tx, meta = bs.build_spend_from_proposal(d, prop)
        # outputs came from the proposal
        self.assertEqual(tx["outputs"][0]["value"], prop["spend"]["outputs"][0]["amount"])
        self.assertEqual(tx["inputs"][0]["previousOutpoint"]["index"], prop["spend"]["outpoint"]["index"])
        # fee = input - outputs
        self.assertEqual(meta["fee_sompi"],
                         prop["spend"]["input_amount"]
                         - sum(o["amount"] for o in prop["spend"]["outputs"]))

    def test_builder_rejects_mismatched_receipt(self):
        prop = sample_prop()
        d = tempfile.mkdtemp()
        _export_matching(d, prop)
        # Tamper the proposal AFTER writing the matching export: the receipt no
        # longer proves it, so the builder must refuse.
        prop["spend"]["outputs"][1]["amount"] += 1
        with self.assertRaises(ValueError):
            bs.build_spend_from_proposal(d, prop)


if __name__ == "__main__":
    unittest.main()
