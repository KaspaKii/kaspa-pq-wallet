#!/usr/bin/env python3
"""Tests: auth tokens, audit log, keychain, mutation gate."""
from __future__ import annotations

import os
import tempfile
import unittest

from wallet.auditlog import AuditLog, AuditLogError
from wallet.auth import AuthRefuse, AuthToken
from wallet.keychain import Keychain
from wallet.ma_journal import journal_preimage, journal_digest, spk_serialized
from wallet.review import signed_message


class TestAuth(unittest.TestCase):
    def test_issue_consume_once(self):
        td = tempfile.mkdtemp()
        t = AuthToken(os.path.join(td, "auth.jsonl"))
        msg = signed_message(b"jp", "review text")
        rec = t.issue(msg, ttl_seconds=60)
        t.consume(rec["token"], msg)
        with self.assertRaises(AuthRefuse):
            t.consume(rec["token"], msg)

    def test_wrong_message(self):
        td = tempfile.mkdtemp()
        t = AuthToken(os.path.join(td, "auth.jsonl"))
        msg = signed_message(b"jp", "review")
        rec = t.issue(msg, ttl_seconds=60)
        with self.assertRaises(AuthRefuse):
            t.consume(rec["token"], signed_message(b"jp", "other"))

    def test_expired(self):
        td = tempfile.mkdtemp()
        t = AuthToken(os.path.join(td, "auth.jsonl"))
        msg = signed_message(b"jp", "review")
        rec = t.issue(msg, ttl_seconds=1)
        import time
        time.sleep(1.1)
        with self.assertRaises(AuthRefuse):
            t.consume(rec["token"], msg)


class TestAuditLog(unittest.TestCase):
    def test_chain_and_head(self):
        td = tempfile.mkdtemp()
        a = AuditLog(os.path.join(td, "audit.jsonl"))
        a.append("spend", {"id": "1"})
        a.append("broadcast", {"txid": "ab"})
        head = a.export_head()
        b = AuditLog(os.path.join(td, "audit.jsonl"))
        self.assertTrue(b.verify_with_head(head))

    def test_tamper_detected(self):
        td = tempfile.mkdtemp()
        path = os.path.join(td, "audit.jsonl")
        a = AuditLog(path)
        a.append("spend", {"id": "1"})
        with open(path) as f:
            body = f.read()
        with open(path, "w") as f:
            f.write(body.replace("spend", "hacked"))
        with self.assertRaises(AuditLogError):
            AuditLog(path)


class TestKeychain(unittest.TestCase):
    def test_file_backend_roundtrip(self):
        td = tempfile.mkdtemp()
        k = Keychain(path=os.path.join(td, "ops.bin"))
        backend = k.set_secret("backup-pw", "hunter2")
        self.assertIn(backend, ("keyring", "file"))
        self.assertEqual(k.get_secret("backup-pw"), "hunter2")


class TestMutationGate(unittest.TestCase):
    def test_journal_byte_flip_changes_digest(self):
        pre = journal_preimage(
            b"\x01" * 32, b"\x02" * 32, 0, 100,
            spk_serialized(b"tin"), spk_serialized(b"tout"), b"\x03" * 32,
            [(spk_serialized(b"a"), 1), (spk_serialized(b"b"), 2)])
        dig = journal_digest(pre)
        for i in range(0, len(pre), 17):
            mut = bytearray(pre)
            mut[i] ^= 0x01
            self.assertNotEqual(journal_digest(bytes(mut)), dig)


if __name__ == "__main__":
    unittest.main()
