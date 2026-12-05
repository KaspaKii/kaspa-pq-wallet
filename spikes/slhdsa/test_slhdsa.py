#!/usr/bin/env python3
"""Python tests for the SLH-DSA spike: the FIPS 205 reference against NIST's
ACVP vectors, the reference's own behaviour, and the script against the
reference inside the metered engine model.

    python3 -m unittest discover -s spikes/slhdsa -p 'test_*.py'

Keys are throwaway, generated in memory per test. Signing takes a few
seconds per signature in pure Python, so the suite signs sparingly.

Copyright (c) 2026 KiiLabs.
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, ROOT, os.path.join(ROOT, "spikes", "wots")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import slhdsa as sd                 # noqa: E402
import slh_script as ss             # noqa: E402
import gen_slh_fixture as gf        # noqa: E402
from wallet import pqvault as pv    # noqa: E402

P = sd.SHA2_128S

with open(os.path.join(HERE, "kat", "acvp-sha2-128s-sigver.json")) as _f:
    KAT = json.load(_f)


def _kat_cases():
    b = bytes.fromhex
    for g in KAT["groups"]:
        for t in g["tests"]:
            internal = g["signatureInterface"] == "internal"
            yield (t["tcId"], internal, b(t["pk"]), b(t["message"]), b(t.get("context", "")),
                   b(t["signature"]), t["testPassed"])


class Shared(object):
    """One 2-of-3 policy, signed once, shared by the script tests."""
    _done = False

    @classmethod
    def get(cls):
        if not cls._done:
            cls.keys = [sd.SigningKey() for _ in range(3)]
            cls.pol = ss.Policy(2, [k.pk for k in cls.keys], pv.sha256(b"spike recovery"),
                                gf.RECOVERY_LOCK_TIME)
            cls.redeem = ss.redeem_script(cls.pol)
            cls.m = cls.pol.message(gf.TXID, gf.OUTPOINT_INDEX, gf.INPUT_AMOUNT, gf.OUTS)
            cls.sigs = [(s, cls.keys[s].sign(cls.m)) for s in (0, 2)]
            cls._done = True
        return cls


class TestReference(unittest.TestCase):
    def test_params(self):
        self.assertEqual(P.sig_bytes, 7856)
        self.assertEqual((P.len1, P.len2, P.len), (32, 3, 35))
        self.assertEqual((P.md_bytes, P.tree_bytes, P.leaf_bytes), (21, 7, 2))
        self.assertEqual(sd.SHA2_128F.sig_bytes, 17088)

    def test_acvp_sigver(self):
        """Every stored NIST ACVP SLH-DSA-SHA2-128s sigVer case, pure and
        internal interfaces: the reference's verdict equals NIST's."""
        n = 0
        for tc, internal, pk, msg, ctx, sig, passed in _kat_cases():
            got = sd.verify_internal(P, msg, sig, pk) if internal else sd.verify(P, msg, sig, pk, ctx)
            self.assertEqual(got, passed, "tcId %d" % tc)
            n += 1
        self.assertGreaterEqual(n, 10)

    def test_sign_verify_and_resign(self):
        """Stateless: one key signs two messages and the same message twice
        (hedged), and every signature verifies; deterministic signing repeats."""
        k = sd.SigningKey()
        m1, m2 = os.urandom(32), os.urandom(32)
        a, b, c = k.sign(m1), k.sign(m2), k.sign(m1)
        for m, s in ((m1, a), (m2, b), (m1, c)):
            self.assertTrue(sd.verify(P, m, s, k.pk))
        self.assertNotEqual(a, c)
        self.assertFalse(sd.verify(P, m2, a, k.pk))
        self.assertFalse(sd.verify(P, m1, a, k.pk, b"ctx"))
        self.assertEqual(k.sign(m1, hedged=False), k.sign(m1, hedged=False))
        k.drop_secrets()
        with self.assertRaises(RuntimeError):
            k.sign(m1)


class TestScript(unittest.TestCase):
    def test_kat_in_engine_model(self):
        """The vault's signer block, over each NIST message as a constant,
        reaches NIST's verdict for every full-length vector."""
        for tc, internal, pk, msg, ctx, sig, passed in _kat_cases():
            if len(sig) != P.sig_bytes:
                continue
            mp = msg if internal else sd.pure_message(msg, ctx)
            redeem = ss.probe_redeem(pk, mp)
            unlock = ss.unlock_script(redeem, [(0, sig)], selector=None)
            try:
                ss.run_p2sh(gf.ctx(), redeem, unlock)
                got = True
            except ss.ScriptError:
                got = False
            self.assertEqual(got, passed, "tcId %d" % tc)

    def test_differential_root(self):
        """Random, invalid signatures: the script's computed hypertree root
        equals the reference's, and a one-bit-different expectation fails."""
        for _ in range(20):
            pk, mp, sig, root = gf.random_probe()
            redeem = ss.differential_probe_redeem(pk, mp, root)
            unlock = ss.unlock_script(redeem, [(0, sig)], selector=None)
            ss.run_p2sh(gf.ctx(), redeem, unlock)
        bad = ss.differential_probe_redeem(pk, mp, gf._flip(root, 15))
        with self.assertRaises(ss.ScriptError):
            ss.run_p2sh(gf.ctx(), bad, ss.unlock_script(bad, [(0, sig)], selector=None))

    def test_two_of_three_spends_and_tampers_fail(self):
        s = Shared.get()
        unlock = ss.unlock_script(s.redeem, s.sigs)
        e = ss.run_p2sh(gf.ctx(), s.redeem, unlock)
        self.assertLessEqual(e.max_depth, ws_max_stack())
        _, peak = ss.slh_path(s.pol)
        self.assertEqual(peak, e.max_depth)
        budget = ss.covering_budget(e.units)
        ss.run_p2sh(gf.ctx(), s.redeem, unlock, limit=budget * 10_000 + 9_999)
        with self.assertRaises(ss.ScriptError):
            ss.run_p2sh(gf.ctx(), s.redeem, unlock, limit=(budget - 1) * 10_000 + 9_999)
        (s0, sig0), rest = s.sigs[0], s.sigs[1:]
        bad = [
            [(s0, gf.wrong_digit(s.keys[s0].pk, s.m, sig0))] + rest,
            [(s0, gf._flip(sig0, gf._field_offset("fors_auth", 13)))] + rest,
            s.sigs[:1],
            [s.sigs[0], s.sigs[0]],
            [(1, sig0)] + rest,
        ]
        for entries in bad:
            with self.assertRaises(ss.ScriptError):
                ss.run_p2sh(gf.ctx(), s.redeem, ss.unlock_script(s.redeem, entries))
        with self.assertRaises(ss.ScriptError):
            ss.run_p2sh(gf.ctx(gf.OUTS_BUMP), s.redeem, unlock)

    def test_wrong_digit_is_a_valid_chain_value(self):
        """The wrong-digit tamper is not noise: it is the next value on a real
        chain, which only the checksum stops."""
        s = Shared.get()
        s0, sig0 = s.sigs[0]
        forged = gf.wrong_digit(s.keys[s0].pk, s.m, sig0)
        diff = [i for i in range(0, P.sig_bytes, P.n) if forged[i:i + P.n] != sig0[i:i + P.n]]
        self.assertEqual(len(diff), 1)
        self.assertFalse(sd.verify(P, s.m, forged, s.keys[s0].pk))

    def test_path_b(self):
        s = Shared.get()
        pre = os.urandom(32)
        pol = ss.Policy(2, s.pol.pks, pv.sha256(pre), gf.RECOVERY_LOCK_TIME)
        redeem = ss.redeem_script(pol)
        u = ss.unlock_path_b(pre, redeem)
        ss.run_p2sh(gf.ctx(lock_time=gf.RECOVERY_LOCK_TIME), redeem, u)
        with self.assertRaises(ss.ScriptError):
            ss.run_p2sh(gf.ctx(lock_time=gf.RECOVERY_LOCK_TIME - 1), redeem, u)

    def test_witness_layout(self):
        s = Shared.get()
        items = ss.signer_items(s.sigs[0][1])
        self.assertEqual(len(items), 1 + P.k + P.d * (ss.WOTS_ITEMS + 1))
        self.assertEqual(sum(len(d) for _, d in items), P.sig_bytes)


def ws_max_stack():
    return ss.ws.MAX_STACK


if __name__ == "__main__":
    unittest.main()
