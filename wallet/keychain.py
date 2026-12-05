#!/usr/bin/env python3
"""Operational secret keystore adapter.

Holds ONLY operational secrets (backup passwords, session tokens, API
tokens). NEVER ML-DSA private keys, recovery preimages, or seed phrases.

Backends:
  - keyring (OS keychain) when the `keyring` package is available
  - file fallback at 0600, sealed as pq-backup-v2 with the secret's name as
    the password: this hides the value from casual reading but does not
    protect it from anyone who can read the file

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import os

SERVICE = "kaspa-pq-wallet"


class KeychainError(ValueError):
    code = "KEYCHAIN"


class Keychain(object):
    def __init__(self, path=None):
        self.path = path or os.path.expanduser("~/.kaspa-pq-wallet/ops.keychain")

    def set_secret(self, name: str, value: str):
        if not name or "/" in name or "\x00" in name:
            raise KeychainError("bad secret name")
        try:
            import keyring
            keyring.set_password(SERVICE, name, value)
            return "keyring"
        except Exception:
            pass
        from wallet.backup import pack_backup
        from wallet.harden import write_secret_file
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        blob = pack_backup({name: value}, name)
        write_secret_file(self.path, blob, exclusive=not os.path.exists(self.path))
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
        from wallet.backup import unpack_backup
        with open(self.path, "rb") as f:
            data = unpack_backup(f.read(), name)
        if name not in data:
            raise KeychainError("secret %r not found" % name)
        return data[name]
