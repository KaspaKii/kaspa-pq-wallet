#!/usr/bin/env python3
"""Tests for the backup format: pq-backup-v2, and reading pq-backup-v1.

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import hmac
import types
import unittest
from unittest import mock

from wallet import backup
from wallet.backup import BackupError, pack_backup, unpack_backup

# Written by the pq-backup-v1 code as committed before v2 (password
# "correct horse v1"): one with `cryptography` present (AES-256-GCM), one
# with it absent (legacy SHA-256 stream and keyed-hash tag).
V1_GCM = bytes.fromhex(
    "505142414b76310673637279707455a6a41a6fd2463761cca36fd3aa2c6e964ece5bab9f"
    "5fa0c2d8c4aa2f42b1789ac8b26b1db014401185fbb437000000c528f97ddb11e6f2d6de"
    "61ea7886b646889f9887fbae7c1ad1768485a33c6d23b12c8bd59a48b897f25c78b5b0bd"
    "24e6e29fc35ddd1fdd")
V1_LEGACY = bytes.fromhex(
    "505142414b763106736372797074816eda33e4df59dda76bddc89fccd946e363ff4f02f3"
    "32c472ea33e05128224f951a351817d26d3ae692770c4a00000083ab4601f1b3939b7e66"
    "7580248d89f9d4df9c7667c5cc47708f4589427e5c78e973716bfae66505470bea53557e"
    "262bc68fb6d1cced6c97f838ac2e31728160783d2a12aa7143026e29")
PW_V1 = "correct horse v1"
PW = "correct horse battery"
PAYLOAD = {"vault": "corp", "shares": ["aa", "bb"], "n": 3}
# The v1 fixtures were sealed with scrypt; a Python whose hashlib lacks it
# (LibreSSL builds) cannot open them and must say so, not fail the password.
HAS_SCRYPT = hasattr(hashlib, "scrypt")
NEEDS_SCRYPT = unittest.skipUnless(HAS_SCRYPT, "this Python's hashlib has no scrypt")


def no_cryptography():
    return mock.patch.object(backup, "_aesgcm_cls", lambda: None)


def cipher_of(blob):
    i = len(backup.MAGIC)
    i += 1 + blob[i]
    n = blob[i]
    return blob[i + 1:i + 1 + n].decode("ascii")


def header_len(blob):
    r = backup._Reader(blob, len(backup.MAGIC))
    r.tag()
    r.tag()
    r.take(32 + 12 + 4)
    return r.i


def tamper_positions(blob):
    """Kdf tag, cipher tag, salt, nonce, ctlen, first and last ciphertext byte."""
    h = header_len(blob)
    return (len(backup.MAGIC) + 1, h - 49, h - 48, h - 16, h - 4, h, len(blob) - 1)


def flip(blob, pos):
    b = bytearray(blob)
    b[pos] ^= 0x01
    return bytes(b)


@unittest.skipIf(backup._aesgcm_cls() is None, "needs the cryptography package")
class TestV2AesGcm(unittest.TestCase):
    def test_roundtrip_records_cipher(self):
        blob = pack_backup(PAYLOAD, PW)
        self.assertTrue(blob.startswith(b"PQBAKv2"))
        self.assertEqual(cipher_of(blob), "aes-256-gcm")
        self.assertEqual(unpack_backup(blob, PW), PAYLOAD)

    def test_needs_cryptography_says_so(self):
        blob = pack_backup(PAYLOAD, PW)
        with no_cryptography():
            with self.assertRaisesRegex(BackupError, "cryptography"):
                unpack_backup(blob, PW)

    def test_wrong_password(self):
        blob = pack_backup(PAYLOAD, PW)
        with self.assertRaisesRegex(BackupError, "authentication failed"):
            unpack_backup(blob, "wrong horse battery")

    def test_tamper_detected_anywhere(self):
        blob = pack_backup(PAYLOAD, PW)
        for pos in tamper_positions(blob):
            with self.assertRaises(BackupError, msg="pos %d" % pos):
                unpack_backup(flip(blob, pos), PW)

    def test_cipher_tag_swap_detected(self):
        blob = pack_backup(PAYLOAD, PW)
        swapped = blob.replace(b"\x0baes-256-gcm", b"\x0faes-256-gcm-x", 1)
        with self.assertRaises(BackupError):
            unpack_backup(swapped, PW)

    def test_truncated_and_trailing(self):
        blob = pack_backup(PAYLOAD, PW)
        for bad in (blob[:-1], blob + b"\x00", blob[:20]):
            with self.assertRaises(BackupError):
                unpack_backup(bad, PW)


class TestV2Fallback(unittest.TestCase):
    def test_roundtrip_without_cryptography(self):
        with no_cryptography():
            blob = pack_backup(PAYLOAD, PW)
            self.assertTrue(blob.startswith(b"PQBAKv2"))
            self.assertEqual(cipher_of(blob), "hmac-sha256-ctr")
            self.assertEqual(unpack_backup(blob, PW), PAYLOAD)

    @unittest.skipIf(backup._aesgcm_cls() is None, "needs the cryptography package")
    def test_fallback_file_opens_with_cryptography(self):
        with no_cryptography():
            blob = pack_backup(PAYLOAD, PW)
        self.assertEqual(unpack_backup(blob, PW), PAYLOAD)

    def test_tag_is_hmac_over_header_and_body(self):
        with no_cryptography():
            blob = pack_backup(PAYLOAD, PW)
        r = backup._Reader(blob, len(backup.MAGIC))
        kdf, _ = r.tag(), r.tag()
        salt = r.take(32)
        h = header_len(blob)
        header, ct = blob[:h], blob[h:]
        key = backup._key_for(kdf, PW, salt)
        k_enc, k_mac = backup._v2_subkeys(key)
        self.assertEqual(ct[-32:], hmac.new(k_mac, header + ct[:-32], hashlib.sha256).digest())
        self.assertNotEqual(k_enc, k_mac)
        self.assertNotEqual(k_enc, key)

    def test_wrong_password(self):
        with no_cryptography():
            blob = pack_backup(PAYLOAD, PW)
            with self.assertRaisesRegex(BackupError, "authentication failed"):
                unpack_backup(blob, "wrong horse battery")

    def test_tamper_detected_anywhere(self):
        with no_cryptography():
            blob = pack_backup(PAYLOAD, PW)
            for pos in tamper_positions(blob) + (len(blob) - 33,):
                with self.assertRaises(BackupError, msg="pos %d" % pos):
                    unpack_backup(flip(blob, pos), PW)

    def test_kdf_tag_tamper_detected(self):
        with no_cryptography():
            blob = pack_backup(PAYLOAD, PW)
            kdf = backup.derive_key(PW, b"\x00" * 32)[1]
            if kdf != "scrypt":
                self.skipTest("kdf is %s" % kdf)
            forged = blob.replace(b"\x06scrypt", b"\x0dpbkdf2-sha256", 1)
            with self.assertRaises(BackupError):
                unpack_backup(forged, PW)


class TestV1StillOpens(unittest.TestCase):
    @NEEDS_SCRYPT
    @unittest.skipIf(backup._aesgcm_cls() is None, "needs the cryptography package")
    def test_v1_aesgcm_file(self):
        self.assertEqual(unpack_backup(V1_GCM, PW_V1),
                         {"fixture": "pq-backup-v1", "mode": "gcm"})

    @NEEDS_SCRYPT
    def test_v1_legacy_file_with_and_without_cryptography(self):
        want = {"fixture": "pq-backup-v1", "mode": "legacy"}
        self.assertEqual(unpack_backup(V1_LEGACY, PW_V1), want)
        with no_cryptography():
            self.assertEqual(unpack_backup(V1_LEGACY, PW_V1), want)

    @NEEDS_SCRYPT
    def test_v1_aesgcm_file_without_cryptography_says_so(self):
        with no_cryptography():
            with self.assertRaisesRegex(BackupError, "cryptography"):
                unpack_backup(V1_GCM, PW_V1)

    @NEEDS_SCRYPT
    def test_v1_wrong_password_and_tamper(self):
        for blob in (V1_GCM, V1_LEGACY):
            with self.assertRaises(BackupError):
                unpack_backup(blob, "wrong horse v1")
            with self.assertRaises(BackupError):
                unpack_backup(flip(blob, len(blob) - 1), PW_V1)
            with self.assertRaises(BackupError):
                unpack_backup(flip(blob, len(blob) - 40), PW_V1)

    def test_v1_never_written(self):
        self.assertFalse(pack_backup(PAYLOAD, PW).startswith(b"PQBAKv1"))


class TestScryptMissing(unittest.TestCase):
    """Review finding 1: opening honours the KDF the header names."""

    def without_scrypt(self):
        stub = types.SimpleNamespace(pbkdf2_hmac=hashlib.pbkdf2_hmac, sha256=hashlib.sha256)
        return mock.patch.object(backup, "hashlib", stub)

    def test_scrypt_backup_says_scrypt_is_missing(self):
        with self.without_scrypt():
            for blob in (V1_GCM, V1_LEGACY):
                with self.assertRaisesRegex(BackupError, "sealed with scrypt"):
                    unpack_backup(blob, PW_V1)

    def test_sealing_without_scrypt_labels_pbkdf2_and_opens(self):
        with self.without_scrypt(), mock.patch.object(backup, "_derive_key_argon2id",
                                                      side_effect=ImportError):
            blob = pack_backup(PAYLOAD, PW)
            self.assertIn(b"\x0dpbkdf2-sha256", blob[:40])
            self.assertEqual(unpack_backup(blob, PW), PAYLOAD)


class TestFraming(unittest.TestCase):
    def test_not_a_backup(self):
        with self.assertRaises(BackupError):
            unpack_backup(b"NOPE", PW)

    def test_unknown_cipher(self):
        with no_cryptography():
            blob = pack_backup(PAYLOAD, PW)
        forged = blob.replace(b"\x0fhmac-sha256-ctr", b"\x0fhmac-sha256-xyz", 1)
        with self.assertRaisesRegex(BackupError, "unknown cipher"):
            unpack_backup(forged, PW)


class CliBackup(object):
    def setUp(self):
        import json
        import os
        import tempfile
        from types import SimpleNamespace
        from wallet import cli
        self.cli, self.ns, self.os = cli, SimpleNamespace, os
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)
        self.old_umask = os.umask(0o022)
        self.addCleanup(os.umask, self.old_umask)
        p = lambda name: os.path.join(self.d, name)
        self.src, self.pw, self.blob, self.out = p("d.json"), p("pw"), p("d.pqbak"), p("r.json")
        with open(self.src, "w") as f:
            json.dump(PAYLOAD, f)
        with open(self.pw, "w") as f:
            f.write(PW)
        cli.cmd_backup(SimpleNamespace(path=self.src, out=self.blob, password_file=self.pw))

    def _restore(self, **kw):
        return self.cli.cmd_unbackup(self.ns(path=self.blob, out=self.out,
                                             password_file=self.pw, **kw))

    def _mode(self):
        import stat
        return stat.S_IMODE(self.os.stat(self.out).st_mode)


class TestCliRestoreMode(CliBackup, unittest.TestCase):
    """`pq unbackup` writes a descriptor that can hold every Path B and veto
    secret, so the restored file must be 0600 whatever the umask."""

    def test_new_file_is_0600(self):
        import json
        self.assertEqual(self._restore(), 0)
        self.assertEqual(self._mode(), 0o600)
        with open(self.out) as f:
            self.assertEqual(json.load(f), PAYLOAD)

    def test_existing_open_file_is_tightened(self):
        with open(self.out, "w") as f:
            f.write("stale")
        self.os.chmod(self.out, 0o644)
        self.assertEqual(self._restore(overwrite=True), 0)
        self.assertEqual(self._mode(), 0o600)


class TestCliTargets(CliBackup, unittest.TestCase):
    """X7: `pq backup --out` and `pq unbackup --out` replaced an existing,
    different file without a word. A restore over a live descriptor puts the
    backup's older secrets in place of the current ones.
    X11: `pq unbackup` into a fresh clone failed with a traceback, because
    the keys folder did not exist yet."""

    def _quiet(self, fn, *a, **kw):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                return fn(*a, **kw), err.getvalue()
            except SystemExit as e:
                return e, err.getvalue()

    def _read(self, path, mode="r"):
        with open(path, mode) as f:
            return f.read()

    def test_restore_refuses_to_replace_a_different_file(self):
        live = '{"recovery_secret_hex": "test-only live copy"}'
        with open(self.out, "w") as f:
            f.write(live)
        got, err = self._quiet(self._restore)
        self.assertIsInstance(got, SystemExit)
        self.assertNotEqual(got.code, 0)
        self.assertIn("--overwrite", err)
        self.assertEqual(self._read(self.out), live)

    def test_restore_over_the_same_content_is_not_refused(self):
        import json
        with open(self.out, "w") as f:
            json.dump(PAYLOAD, f)
        got, _ = self._quiet(self._restore)
        self.assertEqual(got, 0)

    def test_restore_replaces_only_when_asked(self):
        import json
        with open(self.out, "w") as f:
            f.write("stale")
        got, _ = self._quiet(self._restore, overwrite=True)
        self.assertEqual(got, 0)
        self.assertEqual(json.loads(self._read(self.out)), PAYLOAD)

    def test_backup_refuses_to_replace_an_existing_file(self):
        before = self._read(self.blob, "rb")
        got, err = self._quiet(self.cli.cmd_backup, self.ns(
            path=self.src, out=self.blob, password_file=self.pw))
        self.assertIsInstance(got, SystemExit)
        self.assertNotEqual(got.code, 0)
        self.assertIn("--overwrite", err)
        self.assertEqual(self._read(self.blob, "rb"), before)
        got, _ = self._quiet(self.cli.cmd_backup, self.ns(
            path=self.src, out=self.blob, password_file=self.pw, overwrite=True))
        self.assertEqual(got, 0)
        self.assertNotEqual(self._read(self.blob, "rb"), before)

    def test_the_flag_is_on_the_command_line(self):
        import sys
        from unittest import mock
        with open(self.out, "w") as f:
            f.write("stale")
        argv = ["pq", "unbackup", self.blob, "--out", self.out,
                "--password-file", self.pw, "--overwrite"]
        with mock.patch.object(sys, "argv", argv):
            got, _ = self._quiet(self.cli.main)
        self.assertEqual(got, 0)
        argv = ["pq", "backup", self.src, "--out", self.blob,
                "--password-file", self.pw, "--overwrite"]
        with mock.patch.object(sys, "argv", argv):
            got, _ = self._quiet(self.cli.main)
        self.assertEqual(got, 0)

    def test_a_refused_restore_is_one_line(self):
        """X12: a wrong password, an altered blob and a truncated one ended in
        a Python traceback. Each is an expected refusal."""
        blob = self._read(self.blob, "rb")
        wrong = self.os.path.join(self.d, "wrong-pw")
        with open(wrong, "w") as f:
            f.write("test-only wrong password")
        cases = (("wrong password", blob, wrong, "authentication failed"),
                 ("flipped byte", blob[:-1] + bytes([blob[-1] ^ 1]), self.pw,
                  "authentication failed"),
                 ("truncated", blob[:-10], self.pw, "length"))
        for label, data, pw, says in cases:
            with open(self.blob, "wb") as f:
                f.write(data)
            got, err = self._quiet(self.cli.cmd_unbackup, self.ns(
                path=self.blob, out=self.out, password_file=pw))
            self.assertIsInstance(got, SystemExit, label)
            self.assertNotEqual(got.code, 0, label)
            self.assertIn(says, err, label)
            self.assertEqual(err.strip().count("\n"), 0, "%s: %r" % (label, err))
            self.assertFalse(self.os.path.exists(self.out), label)

    def test_restore_into_a_fresh_clone_makes_the_keys_folder(self):
        import json
        self.out = self.os.path.join(self.d, "clone", "wallet", "tn10", "keys", "v.json")
        got, err = self._quiet(self._restore)
        self.assertEqual(got, 0, err)
        self.assertEqual(json.loads(self._read(self.out)), PAYLOAD)
        self.assertEqual(self._mode(), 0o600)


if __name__ == "__main__":
    unittest.main()
