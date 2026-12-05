#!/usr/bin/env python3
"""Tests: audit freeze + energy policy pack."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from wallet.freeze_audit import freeze
from wallet.network import Policy
from wallet.tn10.prep_live import main as prep_main


class TestFreeze(unittest.TestCase):
    def test_freeze_manifest(self):
        td = tempfile.mkdtemp()
        rows, missing, out = freeze(out_dir=os.path.join(td, "freeze"))
        self.assertGreater(len(rows), 5)
        self.assertTrue(os.path.exists(os.path.join(out, "MANIFEST.sha256")))
        self.assertTrue(os.path.exists(os.path.join(out, "FREEZE.json")))
        meta = json.load(open(os.path.join(out, "FREEZE.json")))
        self.assertEqual(meta["brand"], "KiiLabs")
        self.assertEqual(sorted(meta), ["brand", "file_count", "frozen_at", "manifest", "missing", "note", "product"])


class TestEnergyPolicy(unittest.TestCase):
    def test_loads_and_caps(self):
        path = "policies/energy-desk-default.json"
        if not os.path.exists(path):
            self.skipTest("policy pack not in cwd")
        pol = Policy.load(path)
        self.assertEqual(pol.network, "testnet-10")
        self.assertFalse(pol.mainnet_enabled)
        self.assertTrue(pol.data.get("require_device_auth"))
        self.assertTrue(pol.data.get("require_review_hash"))
        tiers = pol.data.get("tiers") or []
        self.assertGreaterEqual(len(tiers), 3)
        self.assertIsNone(tiers[-1]["max_amount"])

    def test_prep_live(self):
        rc = prep_main(["--policy", "policies/energy-desk-default.json",
                        "--network", "testnet-10"])
        self.assertIn(rc, (0, 1))  # 1 if freeze missing files
        self.assertTrue(os.path.exists("tn10-live-prep/live-plan.json") or rc != 0)


if __name__ == "__main__":
    unittest.main()
