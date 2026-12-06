#!/usr/bin/env python3
"""Platform matrix smoke tests (Windows/macOS/Linux)."""
from __future__ import annotations

import platform
import unittest

from wallet.flock import locked
from wallet.biometric import DeviceSession


class TestPlatform(unittest.TestCase):
    def test_flock_works(self):
        import os, tempfile
        path = os.path.join(tempfile.mkdtemp(), "x")
        with locked(path):
            with locked(path):
                pass  # reentrant in-process
        self.assertTrue(True)

    def test_system_reported(self):
        self.assertIn(platform.system(), ("Darwin", "Linux", "Windows", "Java"))

    def test_session_unlock_pin_none_env(self):
        import os, tempfile
        from wallet.biometric import FileKey
        os.environ["PQ_AUTH"] = "none"
        try:
            # a throwaway key file: the suite never touches the Keychain
            key = FileKey(os.path.join(tempfile.mkdtemp(), "session.key"))
            s = DeviceSession(path=os.path.join(tempfile.mkdtemp(), "s.json"), key=key)
            rec = s.unlock(level="pin", ttl_seconds=300, pin="1234")
            self.assertIn(rec["level"], ("none", "pin", "biometric"))
            s.lock()
        finally:
            os.environ.pop("PQ_AUTH", None)


if __name__ == "__main__":
    unittest.main()
