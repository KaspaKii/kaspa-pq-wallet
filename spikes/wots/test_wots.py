#!/usr/bin/env python3
"""Spike tests against the reference LM-OTS and the metered engine model.

    python3 -m unittest discover -s spikes/wots -p 'test_*.py'

The engine model is a prediction; the authority is the real-engine suite in
wots_conformance.rs (run.sh), which also checks this model's script-unit
prediction to the unit.

Copyright (c) 2026 KiiLabs.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import gen_wots_fixture as g        # noqa: E402
import lmots                        # noqa: E402
import wots_script as ws            # noqa: E402


class ReferenceLmots(unittest.TestCase):

    def test_sign_verify_and_refuse_reuse(self):
        for h in lmots.HASHES:
            key = lmots.OneTimeKey(h)
            m = os.urandom(32)
            c, ys = key.sign(m)
            self.assertTrue(lmots.verify(h, key.ident, key.key, m, c, ys))
            self.assertFalse(lmots.verify(h, key.ident, key.key, os.urandom(32), c, ys))
            with self.assertRaises(lmots.KeyAlreadyUsed):
                key.sign(m)

    def test_checksum_digits_match_rfc_layout(self):
        q = bytes(32)                       # every message digit 0: max checksum
        self.assertEqual(lmots.checksum(q), lmots.u16(960 << 4))
        self.assertEqual(lmots.digits(q)[64:], [3, 12, 0])

    def test_rfc8554_test_case_2(self):
        with open(g.KAT_FILE) as f:
            kat = g.json.load(f)
        b = bytes.fromhex
        args = ["sha256", b(kat["I"]), b(kat["root"]), kat["height"], b(kat["message_pub1"]),
                kat["q"], b(kat["C"]), [b(y) for y in kat["y"]], [b(p) for p in kat["path"]]]
        self.assertTrue(lmots.lms_verify(*args))
        args[5] = kat["q"] + 1
        self.assertFalse(lmots.lms_verify(*args))

    def test_lms_tree_takes_fresh_leaves_until_spent(self):
        tree = lmots.LmsTree("sha256", 2)
        m = os.urandom(32)
        for want in range(4):
            q, c, ys, path = tree.sign(m)
            self.assertEqual(q, want)
            self.assertTrue(lmots.lms_verify("sha256", tree.ident, tree.root, 2, m, q, c, ys, path))
        with self.assertRaises(lmots.KeyAlreadyUsed):
            tree.sign(m)

    def test_two_signatures_lower_the_floor(self):
        key = lmots.OneTimeKey("sha256")
        m1, m2 = os.urandom(32), os.urandom(32)
        s1 = key.sign(m1)
        s2 = key.unsafe_sign_again(m2)
        d1 = lmots.signature_digits("sha256", key.ident, m1, s1[0])
        d2 = lmots.signature_digits("sha256", key.ident, m2, s2[0])
        p1 = lmots.reuse_success_probability(d1)
        p2 = lmots.reuse_success_probability(lmots.reuse_floor([d1, d2]))
        self.assertGreater(p2, p1)


class ScriptModel(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cases = g.build_all()

    def test_valid_spends(self):
        for c in self.cases:
            if c.expect != "Spend":
                continue
            e = ws.run_p2sh(g.ctx(), c.redeem, c.unlock)
            self.assertEqual(e.units, c.units, c.label)
            self.assertLessEqual(e.max_depth, ws.MAX_STACK, c.label)
            ws.run_p2sh(g.ctx(g.OUTS_BUMP), c.redeem, c.unlock_bump)

    def test_exact_budget_and_one_less(self):
        for c in self.cases:
            if c.expect != "Spend":
                continue
            allowed = c.budget * ws.SCRIPT_UNITS_PER_BUDGET_UNIT + ws.pv.FREE_SCRIPT_UNITS_PER_INPUT
            ws.run_p2sh(g.ctx(), c.redeem, c.unlock, limit=allowed)
            with self.assertRaises(ws.ScriptError):
                ws.run_p2sh(g.ctx(), c.redeem, c.unlock,
                            limit=allowed - ws.SCRIPT_UNITS_PER_BUDGET_UNIT)

    def test_negatives_fail(self):
        for c in self.cases:
            for name, unlock in c.negatives:
                with self.assertRaises(ws.ScriptError, msg="%s %s" % (c.label, name)):
                    ws.run_p2sh(g.ctx(), c.redeem, unlock)

    def test_context_tamper_fails(self):
        for c in self.cases:
            if c.expect != "Spend":
                continue
            outs = [(v, s, a) for v, s, a in g.OUTS]
            outs[0] = (outs[0][0], outs[0][1], outs[0][2] + 1)
            for bad in (g.ctx(outs), g.ctx(txid=g.OTHER_TXID), g.ctx(g.OUTS_BUMP)):
                with self.assertRaises(ws.ScriptError, msg=c.label):
                    ws.run_p2sh(bad, c.redeem, c.unlock)

    def test_reuse_forgery_attempt_fails(self):
        for c in self.cases:
            with self.assertRaises(ws.ScriptError, msg=c.label):
                ws.run_p2sh(g.ctx(g.ATTACK_OUTS), c.redeem, c.unlock_forged)

    def test_path_b(self):
        for c in self.cases:
            ws.run_p2sh(g.ctx(lock_time=g.RECOVERY_LOCK_TIME), c.redeem, c.path_b)
            with self.assertRaises(ws.ScriptError):
                ws.run_p2sh(g.ctx(lock_time=g.RECOVERY_LOCK_TIME - 1), c.redeem, c.path_b)

    def test_rfc8554_vector_in_script(self):
        kat = g.build_kat()
        ws.run_p2sh(g.ctx(), kat.redeem, kat.unlock)
        with self.assertRaises(ws.ScriptError):
            ws.run_p2sh(g.ctx(), kat.redeem, kat.unlock_tampered)

    def test_k4_hits_the_stack_limit(self):
        c = [c for c in self.cases if c.k == 4][0]
        self.assertEqual(c.expect, "StackLimit")


if __name__ == "__main__":
    unittest.main()
