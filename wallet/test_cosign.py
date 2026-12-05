#!/usr/bin/env python3
"""Tests: funding-input-only co-sign requests."""
from __future__ import annotations

import unittest

from wallet.cosign import (
    CosignRefuse,
    build_kastle_signtx_request,
    refuse_unknown_covenant,
    verify_sign_result,
)
from wallet.pins import TemplatePins


def tx(scripts):
    return {
        "version": 1,
        "inputs": [{"previousOutpoint": {"transactionId": "11" * 32, "index": i},
                    "signatureScript": s, "sequence": 0}
                   for i, s in enumerate(scripts)],
        "outputs": [{"value": 1, "scriptPublicKey": "0001aa"}],
    }


class TestKastleCosign(unittest.TestCase):
    def test_all_inputs_listed_ok(self):
        t = tx(["", ""])
        req = build_kastle_signtx_request("mainnet", t, [0, 1])
        self.assertEqual(len(req["options"]), 2)
        self.assertTrue(all(o["signType"] == "All" for o in req["options"]))
        self.assertEqual(req["mode"], "bare")

    def test_unlisted_unscripted_refused(self):
        t = tx(["", ""])  # input 1 unscripted and not listed
        with self.assertRaises(CosignRefuse):
            build_kastle_signtx_request("mainnet", t, [0])

    def test_listed_already_scripted_refused(self):
        t = tx(["41aabb", ""])
        with self.assertRaises(CosignRefuse):
            build_kastle_signtx_request("mainnet", t, [0, 1])

    def test_pre_scripted_unlisted_ok(self):
        t = tx(["41aabbccdd", ""])
        req = build_kastle_signtx_request("mainnet", t, [1])
        self.assertEqual(req["options"][0]["inputIndex"], 1)

    def test_fallback_overwrite_detected(self):
        before = tx(["", "41aa"])
        after = tx(["41new", "41bb"])  # unlisted input 1 rewritten
        with self.assertRaises(CosignRefuse):
            verify_sign_result(before, after, [0])

    def test_missing_signature_detected(self):
        before = tx(["", "41aa"])
        after = tx(["", "41aa"])
        with self.assertRaises(CosignRefuse):
            verify_sign_result(before, after, [0])

    def test_good_sign_result(self):
        before = tx(["", "41aa"])
        after = tx(["41bb", "41aa"])
        res = verify_sign_result(before, after, [0])
        self.assertTrue(res["ok"])

    def test_refuse_unknown_covenant(self):
        pins = TemplatePins()
        with self.assertRaises(CosignRefuse):
            refuse_unknown_covenant("ab" * 32, pins)
        pins.pin("final", "x", "ab" * 32, 1, 1)
        refuse_unknown_covenant("ab" * 32, pins)


if __name__ == "__main__":
    unittest.main()
