#!/usr/bin/env python3
"""Concurrency + guest/token script edge tests."""
from __future__ import annotations

import os
import tempfile
import threading
import unittest

from wallet.auditlog import AuditLog
from wallet.auth import AuthToken
from wallet.pending import PendingJournal
from wallet.review import signed_message
from wallet.ma_journal import journal_preimage, outputs_digest
from wallet.pqvault import (
    OP_INPUT_COVENANT_ID,
    OP_OUTPUT_COVENANT_ID,
    OP_TX_INPUT_COUNT,
    OP_TX_INPUT_SPK,
    ma_journal_probe_redeem,
    ma_journal_reconstruction_fragment,
    scriptnum_encode,
    VaultParams,
)
from wallet.token_spend import (
    TokenRefuse,
    require_vault_owned_token_in,
    script_hash_owner_from_params,
)
from wallet.kcc20 import OWNER_P2SH, TokenTemplate
from wallet.assets import IdentifierType


def params():
    return VaultParams(
        scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
        control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
        recovery_lock_time=500_000_000)


class TestConcurrency(unittest.TestCase):
    def test_auth_single_use_under_race(self):
        path = os.path.join(tempfile.mkdtemp(), "auth.jsonl")
        at = AuthToken(path)
        msg = signed_message(b"jp", "review")
        rec = at.issue(msg, ttl_seconds=60)
        results = []

        def w():
            try:
                at.consume(rec["token"], msg)
                results.append("ok")
            except Exception:
                results.append("refuse")

        threads = [threading.Thread(target=w) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count("ok"), 1)

    def test_audit_chain_under_race(self):
        path = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
        errors = []

        def w(i):
            try:
                a = AuditLog(path)
                for j in range(10):
                    a.append("e", {"i": i, "j": j})
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=w, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        AuditLog(path)  # chain must verify

    def test_pending_chain_under_race(self):
        path = os.path.join(tempfile.mkdtemp(), "p.jsonl")
        errors = []

        def w(i):
            try:
                p = PendingJournal(path)
                for j in range(8):
                    p.append("x", {"i": i, "j": j})
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=w, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        PendingJournal(path)


class TestScriptEdges(unittest.TestCase):
    def test_ma_fragment_has_covenant_and_spk_ops(self):
        frag = ma_journal_reconstruction_fragment(params())
        self.assertIn(bytes([OP_TX_INPUT_COUNT]), frag)
        self.assertIn(bytes([OP_TX_INPUT_SPK]), frag)
        self.assertIn(bytes([OP_INPUT_COVENANT_ID]), frag)
        self.assertIn(bytes([OP_OUTPUT_COVENANT_ID]), frag)
        self.assertIn(bytes([0x03]), frag)  # journal scheme

    def test_ma_probe_ends_with_equalverify_op1(self):
        probe = ma_journal_probe_redeem(params(), b"\x01" * 32)
        self.assertTrue(probe.endswith(bytes([0x88, 0x51])))  # EQUALVERIFY OP_1

    def test_scriptnum_edges(self):
        self.assertEqual(scriptnum_encode(0), b"")
        self.assertEqual(scriptnum_encode(0x7FFF), b"\xff\x7f")
        self.assertEqual(scriptnum_encode(0x8000), b"\x00\x80\x00")
        self.assertEqual(scriptnum_encode(0x80), b"\x80\x00")

    def test_outputs_digest_rejects_wrong_count(self):
        with self.assertRaises(ValueError):
            outputs_digest([(b"a", 1)])
        with self.assertRaises(ValueError):
            outputs_digest([(b"a", 1), (b"b", 2), (b"c", 3)])

    def test_journal_rejects_empty_token_spk(self):
        with self.assertRaises(ValueError):
            journal_preimage(b"\x01" * 32, b"\x02" * 32, 0, 1, b"", b"x", b"\x03" * 32,
                             [(b"a", 1), (b"b", 2)])

    def test_foreign_token_in_refused(self):
        t = TokenTemplate(b"\xaa" * 7, b"\xbb" * 5, shape="legacy")
        p = params()
        with self.assertRaises(TokenRefuse):
            require_vault_owned_token_in(t, p, b"not-our-spk", 5)

    def test_wrong_amount_escrow_refused(self):
        t = TokenTemplate(b"\xaa" * 7, b"\xbb" * 5, shape="legacy")
        p = params()
        owner = script_hash_owner_from_params(p)
        spk5 = t.token_spk(owner, IdentifierType.SCRIPT_HASH, 5, False)
        with self.assertRaises(TokenRefuse):
            require_vault_owned_token_in(t, p, spk5, 6)

    def test_final_wrong_owner_scheme_spk_differs(self):
        t = TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final",
                          template_hash=b"\xaa" * 32)
        a = t.token_spk_final(5, b"\x02" * 32, OWNER_P2SH)
        b = t.token_spk_final(5, b"\x02" * 32, 0x00)  # p2pk scheme
        self.assertNotEqual(a, b)


if __name__ == "__main__":
    unittest.main()
