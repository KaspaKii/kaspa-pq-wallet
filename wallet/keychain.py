#!/usr/bin/env python3
"""Operational secret keystore adapter.

Holds ONLY operational secrets (backup passwords, session tokens, API
tokens). NEVER ML-DSA private keys, recovery preimages, or seed phrases.

Backends:
  - keyring (OS keychain) when the `keyring` package is available
  - file fallback at 0600: one pq-backup-v2 file holding every secret, sealed
    under a keystore passphrase. The passphrase comes from the `passphrase`
    argument, or from the 0600 file named by PQ_KEYCHAIN_PASSPHRASE_FILE.
    Without one the file backend refuses rather than seal secrets under a
    key that anyone who can read the file could derive.

A keystore file that does not open with the passphrase given is never
overwritten. Files from before the passphrase was required (each sealed
under its secret's own name) are not read.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import os

SERVICE = "kaspa-pq-wallet"
PASSPHRASE_FILE_ENV = "PQ_KEYCHAIN_PASSPHRASE_FILE"
FILE_FORMAT = 2
MIN_PASSPHRASE = 8


class KeychainError(ValueError):
    code = "KEYCHAIN"


class Keychain(object):
    def __init__(self, path=None, passphrase=None):
        self.path = path or os.path.expanduser("~/.kaspa-pq-wallet/ops.keychain")
        self._passphrase = passphrase

    def set_secret(self, name: str, value: str):
        if not name or "/" in name or "\x00" in name:
            raise KeychainError("bad secret name")
        try:
            import keyring
            keyring.set_password(SERVICE, name, value)
            return "keyring"
        except Exception:
            pass
        from wallet.flock import locked
        pw = self._file_passphrase()
        with locked(self.path):
            secrets_ = self._load(pw)
            secrets_[name] = value
            self._store(secrets_, pw)
        return "file"

    def get_secret(self, name: str):
        try:
            import keyring
            v = keyring.get_password(SERVICE, name)
            if v is not None:
                return v
        except Exception:
            pass
        if not os.path.exists(self.path):
            raise KeychainError("no keystore")
        from wallet.flock import locked
        pw = self._file_passphrase()
        with locked(self.path, exclusive=False):
            secrets_ = self._load(pw)
        if name not in secrets_:
            raise KeychainError("secret %r not found" % name)
        return secrets_[name]

    # ------------------------------------------------------------ file backend

    def _file_passphrase(self) -> str:
        if self._passphrase is not None:
            pw = self._passphrase
        else:
            src = os.environ.get(PASSPHRASE_FILE_ENV)
            if not src:
                raise KeychainError(
                    "no OS keychain, and the file keystore needs a passphrase: pass "
                    "passphrase= or set %s to a 0600 file holding it" % PASSPHRASE_FILE_ENV)
            from wallet.harden import HardenError, require_file_mode
            try:
                require_file_mode(src)
            except HardenError as e:
                raise KeychainError("keystore passphrase file: %s" % e)
            with open(src) as f:
                pw = f.read().strip()
        if len(pw.strip()) < MIN_PASSPHRASE:
            raise KeychainError("keystore passphrase too short (min %d)" % MIN_PASSPHRASE)
        return pw

    def _load(self, pw: str) -> dict:
        """Every stored secret; {} when there is no keystore file yet."""
        from wallet.backup import unpack_backup
        if not os.path.exists(self.path):
            return {}
        with open(self.path, "rb") as f:
            blob = f.read()
        try:
            data = unpack_backup(blob, pw)
        except ValueError as e:
            raise KeychainError("keystore %s does not open with this passphrase (%s); "
                                "it was left untouched" % (self.path, e))
        if (not isinstance(data, dict) or data.get("pq-keychain") != FILE_FORMAT
                or not isinstance(data.get("secrets"), dict)):
            raise KeychainError("keystore %s is not a version %d keystore; it was left "
                                "untouched" % (self.path, FILE_FORMAT))
        return data["secrets"]

    def _store(self, secrets_: dict, pw: str):
        """Atomic replace: a crash leaves the old keystore or the new one."""
        from wallet.backup import pack_backup
        from wallet.harden import write_secret_file
        blob = pack_backup({"pq-keychain": FILE_FORMAT, "secrets": secrets_}, pw)
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        if os.path.lexists(tmp):
            os.remove(tmp)
        write_secret_file(tmp, blob, exclusive=True)
        os.replace(tmp, self.path)
