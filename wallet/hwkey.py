#!/usr/bin/env python3
"""Hardware key adapters (sign in place; never export key material).

P0 soft mock for tests (requires PQ_ALLOW_SOFT_HWKEY=1).
P1+ real devices: FIDO2, PKCS#11, ML-DSA HSM when available.

See docs/HARDWARE-KEYS.md.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import hashlib
import os
import time


class HwKeyError(ValueError):
    code = "HWKEY"


class HwKey(object):
    """Interface: attest / sign_digest / public_key / close."""

    def attest(self) -> dict:
        raise NotImplementedError

    def sign_digest(self, message: bytes) -> bytes:
        raise NotImplementedError

    def public_key(self) -> bytes:
        raise NotImplementedError

    def close(self):
        pass


class SoftMockKey(HwKey):
    """TEST ONLY. Not a security boundary."""

    def __init__(self, seed: bytes = b"test-only"):
        if os.environ.get("PQ_ALLOW_SOFT_HWKEY") != "1":
            raise HwKeyError(
                "SoftMockKey is test-only; set PQ_ALLOW_SOFT_HWKEY=1")
        self._seed = seed
        self._closed = False

    def attest(self) -> dict:
        return {
            "kind": "soft-mock",
            "id": hashlib.sha256(self._seed).hexdigest()[:16],
            "algs": ["HMAC-SHA256-mock"],
            "firmware": "0",
            "production": False,
        }

    def public_key(self) -> bytes:
        return hashlib.sha256(b"pk" + self._seed).digest()

    def sign_digest(self, message: bytes) -> bytes:
        if self._closed:
            raise HwKeyError("device closed")
        return hashlib.sha256(b"mock-sig" + self._seed + message).digest()

    def close(self):
        self._closed = True
        self._seed = b""


class Fido2Key(HwKey):
    """P1 placeholder: real authenticator via python-fido2 when installed."""

    def __init__(self, device_path=None):
        self.device_path = device_path
        try:
            import fido2  # noqa: F401
        except ImportError:
            raise HwKeyError("python-fido2 not installed; P1 adapter unavailable")

    def attest(self) -> dict:
        raise HwKeyError("Fido2Key.attest not implemented on this platform yet")

    def sign_digest(self, message: bytes) -> bytes:
        raise HwKeyError("Fido2Key.sign_digest not implemented yet")

    def public_key(self) -> bytes:
        raise HwKeyError("Fido2Key.public_key not implemented yet")


def open_device(kind: str = "soft", **kw) -> HwKey:
    kind = (kind or "soft").lower()
    if kind in ("soft", "mock"):
        return SoftMockKey(**kw)
    if kind == "fido2":
        return Fido2Key(**kw)
    raise HwKeyError("unknown hardware kind %r" % kind)
