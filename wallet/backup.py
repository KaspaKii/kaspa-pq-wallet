#!/usr/bin/env python3
"""Portable encrypted backup for vault descriptors and custody shares.

Format `pq-backup-v2`, written by pack_backup:
  magic   "PQBAKv2"
  kdf     1-byte length + ASCII tag: "argon2id", "scrypt" or "pbkdf2-sha256"
  cipher  1-byte length + ASCII tag: "aes-256-gcm" or "hmac-sha256-ctr"
  salt    32 bytes
  nonce   12 bytes
  ctlen   4 bytes, little-endian
  ct      ciphertext of a canonical JSON payload, tag included

Every header byte before `ct` is authenticated: it is the AES-GCM associated
data, and the fallback's HMAC tag covers it.

Ciphers:
  aes-256-gcm      used when the `cryptography` package is importable.
  hmac-sha256-ctr  stdlib fallback, encrypt-then-MAC. The keystream is
                   HMAC-SHA256(k_enc, nonce || counter) blocks and the tag is
                   HMAC-SHA256(k_mac, header || body), compared in constant
                   time. k_enc and k_mac are derived separately from the KDF
                   output with HMAC-SHA256 under distinct labels.

A reader opens a v2 file by its cipher tag, so a fallback file opens on a
machine that has `cryptography`. An AES-GCM file needs `cryptography`; without
it the reader says so instead of reporting a wrong password.

Format `pq-backup-v1` (magic "PQBAKv1") is read, never written. It has the
same layout without the cipher field and without associated data, and it does
not record its cipher: AES-256-GCM when `cryptography` was present, otherwise
a SHA-256 keystream with a SHA-256(key, label, nonce, ct) tag (a keyed hash,
not HMAC). A reader tries AES-GCM first, then that legacy fallback.

Argon2id is used when the `argon2` package is importable; otherwise
hashlib.scrypt (memory-hard, stdlib) with equivalent parameters and the
kdf tag records which was used. Passwords are never logged. Writers should use wallet.harden.write_secret_file (0600).

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import struct

MAGIC = b"PQBAKv2"
MAGIC_V1 = b"PQBAKv1"
CIPHER_AESGCM = "aes-256-gcm"
CIPHER_HMAC_CTR = "hmac-sha256-ctr"
# Argon2id: 32 MiB, t=3, p=1
ARGON2_TIME = 3
ARGON2_MEMORY_KIB = 32 * 1024
ARGON2_PARALLELISM = 1
# scrypt fallback: N=2^15, r=8, p=1 (~32 MiB)
SCRYPT_N = 1 << 15
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LEN = 32
SALT_LEN = 32
NONCE_LEN = 12
GCM_TAG_LEN = 16
MAC_LEN = 32


class BackupError(ValueError):
    code = "BACKUP_INVALID"


def _derive_key_argon2id(password: bytes, salt: bytes) -> bytes:
    from argon2.low_level import Type, hash_secret_raw
    return hash_secret_raw(
        secret=password, salt=salt,
        time_cost=ARGON2_TIME, memory_cost=ARGON2_MEMORY_KIB,
        parallelism=ARGON2_PARALLELISM, hash_len=KEY_LEN, type=Type.ID)


def _derive_key_scrypt(password: bytes, salt: bytes) -> bytes:
    if hasattr(hashlib, "scrypt"):
        return hashlib.scrypt(
            password, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
            dklen=KEY_LEN, maxmem=64 * 1024 * 1024)
    # Python builds without scrypt: PBKDF2-HMAC-SHA256, high iteration count.
    return hashlib.pbkdf2_hmac("sha256", password, salt, 600_000, dklen=KEY_LEN)


def derive_key(password: str, salt: bytes):
    """Returns (key, kdf_tag). Prefer argon2id; fall back to scrypt/pbkdf2."""
    pw = password.encode("utf-8")
    try:
        return _derive_key_argon2id(pw, salt), "argon2id"
    except ImportError:
        pass
    if hasattr(hashlib, "scrypt"):
        return _derive_key_scrypt(pw, salt), "scrypt"
    return _derive_key_scrypt(pw, salt), "pbkdf2-sha256"


def _key_for(kdf: str, password: str, salt: bytes) -> bytes:
    pw = password.encode("utf-8")
    if kdf == "argon2id":
        try:
            return _derive_key_argon2id(pw, salt)
        except ImportError:
            raise BackupError("backup used argon2id but the argon2 package is missing")
    if kdf == "scrypt":
        # Opening must use the KDF the header names. Falling back to PBKDF2
        # here turned a missing hashlib.scrypt into "authentication failed".
        if not hasattr(hashlib, "scrypt"):
            raise BackupError("this backup was sealed with scrypt, which this Python's "
                              "hashlib lacks (it needs OpenSSL 1.1 or later); open it "
                              "with a Python that has hashlib.scrypt, such as the "
                              "project's .venv")
        return _derive_key_scrypt(pw, salt)
    if kdf == "pbkdf2-sha256":
        return hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000, dklen=KEY_LEN)
    raise BackupError("unknown kdf %r" % (kdf,))


def _aesgcm_cls():
    """The AESGCM class from `cryptography`, or None when it is not installed."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        return None
    return AESGCM


# ------------------------------------------------ v2 stdlib fallback cipher

def _v2_subkeys(key: bytes):
    k_enc = hmac.new(key, b"pq-backup-v2 enc", hashlib.sha256).digest()
    k_mac = hmac.new(key, b"pq-backup-v2 mac", hashlib.sha256).digest()
    return k_enc, k_mac


def _v2_keystream(k_enc: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac.new(k_enc, nonce + struct.pack(">I", counter), hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])


def _hmac_ctr_seal(key: bytes, nonce: bytes, plaintext: bytes, header: bytes) -> bytes:
    """Encrypt-then-MAC with HMAC-SHA256 for both the keystream and the tag."""
    k_enc, k_mac = _v2_subkeys(key)
    stream = _v2_keystream(k_enc, nonce, len(plaintext))
    body = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(k_mac, header + body, hashlib.sha256).digest()
    return body + tag


def _hmac_ctr_open(key: bytes, nonce: bytes, ct: bytes, header: bytes) -> bytes:
    if len(ct) < MAC_LEN:
        raise BackupError("ciphertext too short")
    body, tag = ct[:-MAC_LEN], ct[-MAC_LEN:]
    k_enc, k_mac = _v2_subkeys(key)
    expect = hmac.new(k_mac, header + body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise BackupError("authentication failed (wrong password or corrupt file)")
    stream = _v2_keystream(k_enc, nonce, len(body))
    return bytes(a ^ b for a, b in zip(body, stream))


# ------------------------------------------- v1 legacy fallback (read only)

def _v1_legacy_stream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(key + b"pq-bak-ctr" + nonce + struct.pack("<I", counter)).digest()
        counter += 1
    return bytes(out[:length])


def _v1_legacy_open(key: bytes, nonce: bytes, ct: bytes):
    """Opens a v1 file sealed without `cryptography`. Returns None on a bad tag."""
    if len(ct) < MAC_LEN:
        return None
    body, tag = ct[:-MAC_LEN], ct[-MAC_LEN:]
    expect = hashlib.sha256(key + b"pq-bak-mac" + nonce + body).digest()
    if not hmac.compare_digest(tag, expect):
        return None
    stream = _v1_legacy_stream(key, nonce, len(body))
    return bytes(a ^ b for a, b in zip(body, stream))


# ------------------------------------------------------------- pack/unpack

def _tag_field(tag: str) -> bytes:
    b = tag.encode("ascii")
    return bytes([len(b)]) + b


def pack_backup(payload: dict, password: str) -> bytes:
    """Seals payload as `pq-backup-v2`."""
    if not password or not password.strip():
        raise BackupError("password must be non-empty")
    if len(password) < 8:
        raise BackupError("password too short (min 8)")
    salt = secrets.token_bytes(SALT_LEN)
    nonce = secrets.token_bytes(NONCE_LEN)
    key, kdf = derive_key(password, salt)
    pt = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aesgcm = _aesgcm_cls()
    if aesgcm is not None:
        cipher, ctlen = CIPHER_AESGCM, len(pt) + GCM_TAG_LEN
    else:
        cipher, ctlen = CIPHER_HMAC_CTR, len(pt) + MAC_LEN
    header = (MAGIC + _tag_field(kdf) + _tag_field(cipher)
              + salt + nonce + struct.pack("<I", ctlen))
    if aesgcm is not None:
        ct = aesgcm(key).encrypt(nonce, pt, header)
    else:
        ct = _hmac_ctr_seal(key, nonce, pt, header)
    if len(ct) != ctlen:
        raise BackupError("internal error: ciphertext length")
    return header + ct


class _Reader(object):
    def __init__(self, blob: bytes, start: int):
        self.blob = blob
        self.i = start

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.blob):
            raise BackupError("truncated")
        out = self.blob[self.i:self.i + n]
        self.i += n
        return out

    def tag(self) -> str:
        n = self.take(1)[0]
        try:
            return self.take(n).decode("ascii")
        except UnicodeDecodeError:
            raise BackupError("bad header tag")


def unpack_backup(blob: bytes, password: str) -> dict:
    """Opens `pq-backup-v2`, or a legacy `pq-backup-v1` file."""
    if not password or not password.strip():
        raise BackupError("password must be non-empty")
    if blob.startswith(MAGIC):
        pt = _open_v2(blob, password)
    elif blob.startswith(MAGIC_V1):
        pt = _open_v1(blob, password)
    else:
        raise BackupError("not a pq-backup file")
    return json.loads(pt.decode("utf-8"))


def _open_v2(blob: bytes, password: str) -> bytes:
    r = _Reader(blob, len(MAGIC))
    kdf = r.tag()
    cipher = r.tag()
    salt = r.take(SALT_LEN)
    nonce = r.take(NONCE_LEN)
    (ctlen,) = struct.unpack("<I", r.take(4))
    header = blob[:r.i]
    ct = blob[r.i:]
    if len(ct) != ctlen:
        raise BackupError("ciphertext length does not match the header")
    if cipher == CIPHER_AESGCM:
        aesgcm = _aesgcm_cls()
        if aesgcm is None:
            raise BackupError("backup was sealed with AES-256-GCM: install the "
                              "`cryptography` package to open it")
        key = _key_for(kdf, password, salt)
        try:
            return aesgcm(key).decrypt(nonce, ct, header)
        except Exception:
            raise BackupError("authentication failed (wrong password or corrupt file)")
    if cipher == CIPHER_HMAC_CTR:
        key = _key_for(kdf, password, salt)
        return _hmac_ctr_open(key, nonce, ct, header)
    raise BackupError("unknown cipher %r" % (cipher,))


def _open_v1(blob: bytes, password: str) -> bytes:
    r = _Reader(blob, len(MAGIC_V1))
    kdf = r.tag()
    salt = r.take(SALT_LEN)
    nonce = r.take(NONCE_LEN)
    (ctlen,) = struct.unpack("<I", r.take(4))
    ct = r.take(ctlen)
    key = _key_for(kdf, password, salt)
    aesgcm = _aesgcm_cls()
    if aesgcm is not None:
        try:
            return aesgcm(key).decrypt(nonce, ct, None)
        except Exception:
            pass
    pt = _v1_legacy_open(key, nonce, ct)
    if pt is not None:
        return pt
    if aesgcm is None:
        raise BackupError("authentication failed (wrong password or corrupt file; a "
                          "pq-backup-v1 file sealed with AES-256-GCM also needs the "
                          "`cryptography` package)")
    raise BackupError("authentication failed (wrong password or corrupt file)")
