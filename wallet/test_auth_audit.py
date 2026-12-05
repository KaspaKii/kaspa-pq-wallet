#!/usr/bin/env python3
"""Tests: auth tokens, audit log, keychain, mutation gate."""
from __future__ import annotations

import os
import stat
import tempfile
import unittest
from unittest import mock

from wallet.auditlog import AuditLog, AuditLogError
from wallet.auth import AuthRefuse, AuthToken
from wallet.backup import BackupError, pack_backup, unpack_backup
from wallet.keychain import PASSPHRASE_FILE_ENV, Keychain, KeychainError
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


KS_PASS = "keystore passphrase one"


def file_backend():
    """Force the file backend even where the keyring package is installed."""
    return mock.patch.dict("sys.modules", {"keyring": None})


class TestKeychain(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        self.path = os.path.join(self.td, "ops.bin")

    def test_file_backend_roundtrip(self):
        with file_backend():
            k = Keychain(path=self.path, passphrase=KS_PASS)
            self.assertEqual(k.set_secret("backup-pw", "hunter2"), "file")
            self.assertEqual(k.get_secret("backup-pw"), "hunter2")
            self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_second_secret_does_not_replace_the_first(self):
        with file_backend():
            k = Keychain(path=self.path, passphrase=KS_PASS)
            k.set_secret("backup-pw", "hunter2")
            k.set_secret("api", "tok-1")
            k2 = Keychain(path=self.path, passphrase=KS_PASS)
            self.assertEqual(k2.get_secret("backup-pw"), "hunter2")
            self.assertEqual(k2.get_secret("api"), "tok-1")
            with self.assertRaises(KeychainError):
                k2.get_secret("missing")

    def test_secret_name_does_not_open_the_file(self):
        with file_backend():
            Keychain(path=self.path, passphrase=KS_PASS).set_secret("backup-pw", "hunter2")
        with open(self.path, "rb") as f:
            blob = f.read()
        self.assertNotIn(b"hunter2", blob)
        with self.assertRaises(BackupError):
            unpack_backup(blob, "backup-pw")

    def test_no_passphrase_refuses_and_writes_nothing(self):
        with file_backend(), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(PASSPHRASE_FILE_ENV, None)
            with self.assertRaisesRegex(KeychainError, "passphrase"):
                Keychain(path=self.path).set_secret("backup-pw", "hunter2")
        self.assertFalse(os.path.exists(self.path))

    def test_short_passphrase_refused(self):
        with file_backend():
            with self.assertRaises(KeychainError):
                Keychain(path=self.path, passphrase="short").set_secret("a", "b")

    def test_wrong_passphrase_never_overwrites(self):
        with file_backend():
            Keychain(path=self.path, passphrase=KS_PASS).set_secret("backup-pw", "hunter2")
            with open(self.path, "rb") as f:
                before = f.read()
            other = Keychain(path=self.path, passphrase="another passphrase")
            with self.assertRaises(KeychainError):
                other.get_secret("backup-pw")
            with self.assertRaises(KeychainError):
                other.set_secret("api", "tok-1")
            with open(self.path, "rb") as f:
                self.assertEqual(f.read(), before)

    def test_old_name_sealed_file_left_untouched(self):
        blob = pack_backup({"backup-pw": "hunter2"}, "backup-pw")
        with open(self.path, "wb") as f:
            f.write(blob)
        with file_backend():
            k = Keychain(path=self.path, passphrase=KS_PASS)
            with self.assertRaises(KeychainError):
                k.set_secret("backup-pw", "new")
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), blob)

    def test_wrong_payload_shape_refused(self):
        with open(self.path, "wb") as f:
            f.write(pack_backup({"backup-pw": "hunter2"}, KS_PASS))
        with file_backend():
            with self.assertRaisesRegex(KeychainError, "version"):
                Keychain(path=self.path, passphrase=KS_PASS).get_secret("backup-pw")

    def test_passphrase_file_from_environment(self):
        src = os.path.join(self.td, "ks.pass")
        with open(src, "w") as f:
            f.write(KS_PASS + "\n")
        os.chmod(src, 0o600)
        with file_backend(), mock.patch.dict(os.environ, {PASSPHRASE_FILE_ENV: src}):
            Keychain(path=self.path).set_secret("backup-pw", "hunter2")
            self.assertEqual(Keychain(path=self.path, passphrase=KS_PASS).get_secret("backup-pw"),
                             "hunter2")
            os.chmod(src, 0o644)
            with self.assertRaisesRegex(KeychainError, "passphrase file"):
                Keychain(path=self.path).get_secret("backup-pw")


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
