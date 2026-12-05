#!/usr/bin/env python3
"""Tests: device session and hardware key adapters (feature branch)."""
from __future__ import annotations

import os
import tempfile
import unittest

from wallet.biometric import AuthDeviceError, DeviceSession
from wallet.hwkey import HwKeyError, SoftMockKey, open_device


class TestDeviceSession(unittest.TestCase):
    def test_unlock_pin_and_current(self):
        td = tempfile.mkdtemp()
        s = DeviceSession(path=os.path.join(td, "session.json"))
        os.environ["PQ_AUTH"] = "none"
        try:
            rec = s.unlock(level="pin", ttl_seconds=300, pin="1234")
            self.assertIn(rec["level"], ("none", "pin"))
            cur = s.current(min_level="none")
            self.assertEqual(cur["token"], rec["token"])
        finally:
            os.environ.pop("PQ_AUTH", None)

    def test_expired_session(self):
        td = tempfile.mkdtemp()
        s = DeviceSession(path=os.path.join(td, "session.json"))
        os.environ["PQ_AUTH"] = "none"
        try:
            rec = s.unlock(level="pin", ttl_seconds=60, pin="1234")
            # force expire
            import json, time
            with open(s.path) as f:
                data = json.load(f)
            data["expires"] = time.time() - 1
            with open(s.path, "w") as f:
                json.dump(data, f)
            os.chmod(s.path, 0o600)
            with self.assertRaises(AuthDeviceError):
                s.current(min_level="none")
        finally:
            os.environ.pop("PQ_AUTH", None)

    def test_lock(self):
        td = tempfile.mkdtemp()
        s = DeviceSession(path=os.path.join(td, "session.json"))
        os.environ["PQ_AUTH"] = "none"
        try:
            s.unlock(level="pin", ttl_seconds=300, pin="1234")
            s.lock()
            with self.assertRaises(AuthDeviceError):
                s.current(min_level="none")
        finally:
            os.environ.pop("PQ_AUTH", None)


class TestHwKey(unittest.TestCase):
    def test_soft_mock_requires_env(self):
        os.environ.pop("PQ_ALLOW_SOFT_HWKEY", None)
        with self.assertRaises(HwKeyError):
            SoftMockKey()

    def test_soft_mock_sign_and_close(self):
        os.environ["PQ_ALLOW_SOFT_HWKEY"] = "1"
        try:
            k = open_device("soft", seed=b"abc")
            att = k.attest()
            self.assertFalse(att["production"])
            sig = k.sign_digest(b"message-to-sign")
            self.assertEqual(len(sig), 32)
            k.close()
            with self.assertRaises(HwKeyError):
                k.sign_digest(b"x")
        finally:
            os.environ.pop("PQ_ALLOW_SOFT_HWKEY", None)

    def test_unknown_kind(self):
        with self.assertRaises(HwKeyError):
            open_device("tpm-that-does-not-exist")


if __name__ == "__main__":
    unittest.main()
