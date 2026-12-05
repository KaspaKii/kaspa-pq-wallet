#!/usr/bin/env python3
"""Tests for the backup format: pq-backup-v2, and reading pq-backup-v1.

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import hmac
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
    @unittest.skipIf(backup._aesgcm_cls() is None, "needs the cryptography package")
    def test_v1_aesgcm_file(self):
        self.assertEqual(unpack_backup(V1_GCM, PW_V1),
                         {"fixture": "pq-backup-v1", "mode": "gcm"})

    def test_v1_legacy_file_with_and_without_cryptography(self):
        want = {"fixture": "pq-backup-v1", "mode": "legacy"}
        self.assertEqual(unpack_backup(V1_LEGACY, PW_V1), want)
        with no_cryptography():
            self.assertEqual(unpack_backup(V1_LEGACY, PW_V1), want)

    def test_v1_aesgcm_file_without_cryptography_says_so(self):
        with no_cryptography():
            with self.assertRaisesRegex(BackupError, "cryptography"):
                unpack_backup(V1_GCM, PW_V1)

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


if __name__ == "__main__":
    unittest.main()
