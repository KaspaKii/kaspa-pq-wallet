#!/usr/bin/env python3
"""Tests: device session and hardware key adapters (feature branch)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import platform
import sys
import tempfile
import unittest
from unittest import mock

from wallet import biometric as B
from wallet.biometric import AuthDeviceError, DeviceSession
from wallet.hwkey import HwKeyError, SoftMockKey, open_device


def use_throwaway_session_key(case):
    """Sign every session in the test with a key file in a temp folder, so the
    suite never reads or writes the operator's Keychain."""
    path = os.path.join(tempfile.mkdtemp(), "session.key")
    p = mock.patch.object(B, "session_key", lambda: B.FileKey(path))
    p.start()
    case.addCleanup(p.stop)
    return path


class TestDeviceSession(unittest.TestCase):
    def setUp(self):
        use_throwaway_session_key(self)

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
            data["mac"] = B._signature(data, B.session_key().get())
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


class TestSessionLifetime(unittest.TestCase):
    """X4: the default session (900 s) expired before a v1 proof reached the
    gate, and on macOS every session stopped matching at 00:00 UTC, because
    the "boot id" there was the host name plus the UTC day."""

    MIDNIGHT = 1796601600                  # 2026-12-07T00:00:00Z
    PROOF = 1614                           # v1 proof as typed, 5 December 2026

    def setUp(self):
        from wallet import biometric as B
        self.B = B
        self.td = tempfile.mkdtemp()
        for p in (mock.patch.object(B, "SESSION_DIR", self.td),
                  mock.patch.dict(os.environ, {"PQ_AUTH": "none"})):
            p.start()
            self.addCleanup(p.stop)
        self.path = os.path.join(self.td, "session.json")
        use_throwaway_session_key(self)

    def write(self, rec):
        rec = dict(rec, mac=B._signature(rec, B.session_key().get(create=True)))
        with open(self.path, "w") as f:
            json.dump(rec, f)
        os.chmod(self.path, 0o600)

    def legacy(self, opened, ttl=43200, host=None):
        """A session with the boot id the code before X4 wrote on macOS, and
        that the fallback still writes where no boot id can be read."""
        host = host or platform.node()
        return {"token": "test-only", "level": "none", "ttl": ttl,
                "expires": opened + ttl, "created": opened,
                "machine": {"host": host, "system": platform.system(),
                            "boot": "%s:%d" % (host, int(opened // 86400))}}

    @contextlib.contextmanager
    def darwin(self, uuid="TEST-ONLY-BOOT-1"):
        real = os.path.exists
        out = mock.Mock(returncode=0, stdout=uuid + "\n")
        with mock.patch("platform.system", return_value="Darwin"), \
                mock.patch("os.path.exists",
                           side_effect=lambda p: False if str(p).startswith("/proc/")
                           else real(p)), \
                mock.patch.object(self.B.subprocess, "run", return_value=out) as run:
            yield run

    def test_the_default_lifetime_outlasts_a_proof(self):
        with mock.patch("time.time", return_value=self.MIDNIGHT - 7200):
            DeviceSession(self.path).unlock(pin="test-only")
        with mock.patch("time.time", return_value=self.MIDNIGHT - 7200 + self.PROOF):
            DeviceSession(self.path).current(min_level="none")

    def test_pq_auth_unlock_defaults_to_the_same_lifetime(self):
        from wallet import cli
        with mock.patch.object(sys, "argv", ["pq", "auth", "unlock"]), \
                contextlib.redirect_stdout(io.StringIO()):
            cli.main()
        with open(self.path) as f:
            self.assertEqual(json.load(f)["ttl"], self.B.DEFAULT_TTL)
        self.assertGreaterEqual(self.B.DEFAULT_TTL, 2 * self.PROOF)

    def test_a_session_opened_before_midnight_matches_after_it(self):
        self.write(self.legacy(self.MIDNIGHT - 600))
        with mock.patch("time.time", return_value=self.MIDNIGHT + 600):
            DeviceSession(self.path).current(min_level="none")
        with self.darwin(), mock.patch("time.time", return_value=self.MIDNIGHT + 600):
            DeviceSession(self.path).current(min_level="none")

    def test_a_legacy_session_still_ends_when_it_expires(self):
        self.write(self.legacy(self.MIDNIGHT - 600, ttl=3600))
        with mock.patch("time.time", return_value=self.MIDNIGHT + 3001):
            with self.assertRaisesRegex(AuthDeviceError, "expired"):
                DeviceSession(self.path).current(min_level="none")

    def test_a_legacy_session_from_another_host_is_refused(self):
        self.write(self.legacy(self.MIDNIGHT - 600, host="test-only-other-host"))
        with mock.patch("time.time", return_value=self.MIDNIGHT - 300):
            with self.assertRaisesRegex(AuthDeviceError, "another machine"):
                DeviceSession(self.path).current(min_level="none")

    def test_macos_boot_id_does_not_change_at_midnight(self):
        with self.darwin() as run:
            with mock.patch("time.time", return_value=self.MIDNIGHT - 60):
                before = self.B._boot_id()
            with mock.patch("time.time", return_value=self.MIDNIGHT + 60):
                after = self.B._boot_id()
        self.assertEqual(before, after)
        self.assertIn("TEST-ONLY-BOOT-1", before)
        self.assertIn("sysctl", run.call_args[0][0][0])

    def test_a_new_session_does_not_survive_a_reboot(self):
        with self.darwin("TEST-ONLY-BOOT-1"):
            DeviceSession(self.path).unlock(pin="test-only")
            DeviceSession(self.path).current(min_level="none")
        with self.darwin("TEST-ONLY-BOOT-2"):
            with self.assertRaisesRegex(AuthDeviceError, "another machine"):
                DeviceSession(self.path).current(min_level="none")


class TestSessionIsSigned(unittest.TestCase):
    """A well-formed 0600 session.json passed as an unlock whoever wrote it, so
    a file write could stand in for the PIN (final TN10 rehearsal, 6 December
    2026). A session is now signed with a key the file writer cannot read."""

    def setUp(self):
        self.td = tempfile.mkdtemp()
        self.keyfile = use_throwaway_session_key(self)
        p = mock.patch.dict(os.environ, {"PQ_AUTH": "none"})
        p.start()
        self.addCleanup(p.stop)
        self.path = os.path.join(self.td, "session.json")
        self.rec = DeviceSession(self.path).unlock(pin="test-only")

    def rewrite(self, rec):
        with open(self.path, "w") as f:
            json.dump(rec, f)
        os.chmod(self.path, 0o600)

    def test_an_unlocked_session_passes(self):
        self.assertEqual(DeviceSession(self.path).current(min_level="none")["token"],
                         self.rec["token"])

    def test_an_unsigned_session_is_refused(self):
        rec = dict(self.rec)
        del rec["mac"]
        self.rewrite(rec)
        with self.assertRaisesRegex(AuthDeviceError, "not signed"):
            DeviceSession(self.path).current(min_level="none")

    def test_a_session_with_a_raised_level_is_refused(self):
        self.rewrite(dict(self.rec, level="hardware"))
        with self.assertRaisesRegex(AuthDeviceError, "signature does not match"):
            DeviceSession(self.path).current(min_level="hardware")

    def test_a_session_with_a_later_expiry_is_refused(self):
        self.rewrite(dict(self.rec, expires=self.rec["expires"] + 86400))
        with self.assertRaisesRegex(AuthDeviceError, "signature does not match"):
            DeviceSession(self.path).current(min_level="none")

    def test_a_session_signed_with_another_key_is_refused(self):
        other = B.FileKey(os.path.join(tempfile.mkdtemp(), "session.key"))
        self.rewrite(dict(self.rec, mac=B._signature(self.rec, other.get(create=True))))
        with self.assertRaisesRegex(AuthDeviceError, "signature does not match"):
            DeviceSession(self.path).current(min_level="none")

    def test_a_session_whose_key_is_gone_is_refused(self):
        os.remove(self.keyfile)
        with self.assertRaisesRegex(AuthDeviceError, "no device-session key"):
            DeviceSession(self.path).current(min_level="none")

    def test_a_second_unlock_keeps_the_key(self):
        with open(self.keyfile) as f:
            first = f.read()
        DeviceSession(self.path).unlock(pin="test-only")
        with open(self.keyfile) as f:
            self.assertEqual(f.read(), first)
        DeviceSession(self.path).current(min_level="none")

    def test_the_key_file_must_be_owner_only(self):
        from wallet.harden import HardenError
        os.chmod(self.keyfile, 0o644)
        with self.assertRaisesRegex(HardenError, "too open"):
            DeviceSession(self.path).current(min_level="none")


class TestPinVerifierIsSigned(unittest.TestCase):
    """pin.verifier was a bare SHA-256 of the PIN: a copy of the file gave the
    PIN up offline in a few thousand guesses. It is now signed with the
    device-session key, and an old verifier is replaced at the next unlock."""

    PIN = "test-only-pin"

    def setUp(self):
        self.td = tempfile.mkdtemp()
        p = mock.patch.object(B, "SESSION_DIR", self.td)
        p.start()
        self.addCleanup(p.stop)
        self.keyfile = use_throwaway_session_key(self)
        p = mock.patch.dict(os.environ)
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("PQ_AUTH", None)
        self.vpath = os.path.join(self.td, "pin.verifier")
        self.path = os.path.join(self.td, "session.json")

    def unlock(self, pin):
        return DeviceSession(self.path).unlock(level="pin", pin=pin)

    def verifier(self):
        with open(self.vpath) as f:
            return f.read().strip()

    def test_the_first_pin_writes_a_signed_verifier(self):
        self.assertEqual(self.unlock(self.PIN)["level"], "pin")
        import hashlib
        legacy = hashlib.sha256(("pq-pin-v1" + self.PIN).encode()).hexdigest()
        self.assertTrue(self.verifier().startswith("v2:"))
        self.assertNotIn(legacy, self.verifier())
        DeviceSession(self.path).current(min_level="pin")

    def test_the_right_pin_passes_and_a_wrong_one_is_refused(self):
        self.unlock(self.PIN)
        self.unlock(self.PIN)
        with self.assertRaisesRegex(AuthDeviceError, "PIN mismatch"):
            self.unlock("test-only-wrong")

    def test_an_old_verifier_takes_its_pin_once_and_is_then_signed(self):
        import hashlib
        legacy = hashlib.sha256(("pq-pin-v1" + self.PIN).encode()).hexdigest()
        with open(self.vpath, "w") as f:
            f.write(legacy + "\n")
        os.chmod(self.vpath, 0o600)
        with self.assertRaisesRegex(AuthDeviceError, "PIN mismatch"):
            self.unlock("test-only-wrong")
        self.assertEqual(self.verifier(), legacy)
        self.unlock(self.PIN)
        self.assertTrue(self.verifier().startswith("v2:"))
        self.unlock(self.PIN)
        with self.assertRaisesRegex(AuthDeviceError, "PIN mismatch"):
            self.unlock("test-only-wrong")

    def test_a_copy_of_the_verifier_is_no_use_without_its_key(self):
        self.unlock(self.PIN)
        other = os.path.join(tempfile.mkdtemp(), "session.key")
        B.FileKey(other).get(create=True)
        with mock.patch.object(B, "session_key", lambda: B.FileKey(other)):
            with self.assertRaisesRegex(AuthDeviceError, "PIN mismatch"):
                self.unlock(self.PIN)

    def test_a_verifier_whose_key_is_gone_says_how_to_reset(self):
        self.unlock(self.PIN)
        os.remove(self.keyfile)
        with self.assertRaisesRegex(AuthDeviceError, "remove .*pin.verifier"):
            self.unlock(self.PIN)
        self.assertFalse(os.path.exists(self.keyfile), "a new key was made")


class TestKeychainKey(unittest.TestCase):
    """The macOS store, with `security` stubbed: the suite never touches the
    operator's Keychain."""

    def run_security(self, store):
        def run(argv, input=None, **kw):
            self.calls.append((argv, input))
            if argv[1] == "find-generic-password":
                if "key" in store:
                    return mock.Mock(returncode=0, stdout=store["key"] + "\n", stderr="")
                return mock.Mock(returncode=44, stdout="", stderr="not found")
            if argv[1] == "-i":
                store.setdefault("key", input.split()[-1])
                return mock.Mock(returncode=0, stdout="", stderr="")
            raise AssertionError(argv)
        return run

    def setUp(self):
        self.calls = []

    def test_the_first_unlock_makes_the_key_off_the_command_line(self):
        store = {}
        with mock.patch.object(B.subprocess, "run", side_effect=self.run_security(store)):
            key = B.KeychainKey().get(create=True)
            self.assertEqual(B.KeychainKey().get(), key)
        self.assertEqual(len(key), 32)
        added = [(argv, stdin) for argv, stdin in self.calls if argv[1] == "-i"]
        self.assertEqual(len(added), 1)
        self.assertIn(key.hex(), added[0][1])
        for argv, _ in self.calls:
            self.assertEqual(argv[0], "/usr/bin/security")
            self.assertNotIn(key.hex(), " ".join(argv))
        self.assertIn("-s %s -a %s" % (B.SESSION_KEY_SERVICE, B.SESSION_KEY_ACCOUNT),
                      added[0][1])

    def test_checking_a_session_never_makes_a_key(self):
        with mock.patch.object(B.subprocess, "run", side_effect=self.run_security({})):
            with self.assertRaisesRegex(AuthDeviceError, "no device-session key"):
                B.KeychainKey().get()
        self.assertFalse([c for c in self.calls if c[0][1] == "-i"])

    def test_a_locked_keychain_is_an_auth_error(self):
        out = mock.Mock(returncode=36, stdout="", stderr="User interaction is not allowed.")
        with mock.patch.object(B.subprocess, "run", return_value=out):
            with self.assertRaisesRegex(AuthDeviceError, "not allowed"):
                B.KeychainKey().get()

    def test_macos_uses_the_keychain_and_other_systems_a_key_file(self):
        with mock.patch("platform.system", return_value="Darwin"):
            self.assertIsInstance(B.session_key(), B.KeychainKey)
        with mock.patch("platform.system", return_value="Linux"):
            self.assertIsInstance(B.session_key(), B.FileKey)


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


class TestVetoAndRecoveryNeedNoDevice(unittest.TestCase):
    """HW-06: a device session or classical hardware key may gate a spend
    locally, but never a veto or a recovery. Both must stay reachable with no
    device, or a lost laptop could block the one action that limits a theft."""

    DEVICE_TOKENS = ("biometric", "require_device_auth", "run_gate", "wallet.gate",
                     "wallet.auth", "DeviceSession", "AuthToken", "hwkey")

    def _clean(self, label, src):
        for tok in self.DEVICE_TOKENS:
            self.assertNotIn(tok, src, "%s references %r" % (label, tok))

    def test_entry_points_call_no_device_gate(self):
        import inspect
        from wallet import cli
        from wallet.tn10 import recover
        from wallet.v2 import tn10 as v2
        for label, fn in (("pq vault veto", cli.cmd_vault_veto),
                          ("pq vault recover", cli.cmd_vault_recover),
                          ("v2 veto", v2.cmd_veto),
                          ("v2 recover", v2.cmd_recover),
                          ("v1 Path B recover", recover.main)):
            self._clean(label, inspect.getsource(fn))

    def test_veto_recover_and_watch_modules_reference_no_device_code(self):
        import inspect
        from wallet.tn10 import recover
        from wallet.v2 import veto, watchtower
        for mod in (recover, veto, watchtower):
            self._clean(mod.__name__, inspect.getsource(mod))

    def test_importing_them_loads_no_device_module(self):
        import subprocess
        import sys
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = ("import sys; import wallet.tn10.recover, wallet.v2.veto, wallet.v2.watchtower; "
                "print(sorted(m for m in sys.modules if m in "
                "('wallet.biometric', 'wallet.gate', 'wallet.auth', 'wallet.hwkey')))")
        out = subprocess.run([sys.executable, "-c", code], cwd=root,
                             capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(out, "[]")



class TestTouchIdIsARealMatch(unittest.TestCase):
    """The biometric level needs a Touch ID match: never `bioutil -w`, which
    writes biometric settings and checks no finger, and never a password
    dialog."""

    def setUp(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ("PQ_BIOMETRIC_HELPER", "PQ_TOUCHID_HELPER")}
        patches = [mock.patch.dict(os.environ, env, clear=True),
                   mock.patch.object(B.platform, "system", lambda: "Darwin")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.calls = []

    def run_with(self, returncode=None, raises=None):
        def fake_run(cmd, **kw):
            self.calls.append(list(cmd))
            if raises:
                raise raises
            return mock.Mock(returncode=returncode, stdout=b"", stderr=b"")
        with mock.patch.object(B.subprocess, "run", fake_run):
            return DeviceSession(path=os.path.join(tempfile.mkdtemp(), "s.json"))._try_touchid()

    def test_a_match_counts_and_only_the_touch_id_check_runs(self):
        self.assertEqual("biometric", self.run_with(returncode=0))
        self.assertEqual(1, len(self.calls))
        self.assertIn(B.TOUCHID_SOURCE, self.calls[0])
        flat = " ".join(" ".join(c) for c in self.calls)
        self.assertNotIn("bioutil", flat)
        self.assertNotIn("osascript", flat)

    def test_refused_unavailable_or_missing_swift_is_not_biometric(self):
        for rc in (1, 2):
            self.assertEqual("none", self.run_with(returncode=rc))
        self.assertEqual("none", self.run_with(raises=FileNotFoundError("swift")))

    @unittest.skipUnless(platform.system() == "Darwin" and os.path.exists(B._SWIFT),
                         "needs macOS and /usr/bin/swift")
    def test_the_swift_check_compiles(self):
        import subprocess
        r = subprocess.run([B._SWIFT, "-swift-version", "5", B.TOUCHID_SOURCE, "--probe"],
                           capture_output=True, text=True, timeout=120)
        self.assertIn(r.returncode, (0, 2), r.stderr)
        self.assertNotIn("error:", r.stderr)


if __name__ == "__main__":
    unittest.main()
