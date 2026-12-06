#!/usr/bin/env python3
"""Biometric / device fresh-auth for operational spends.

Never handles PQ private keys. Produces a short-lived session file (0600)
bound to the machine and signed (HMAC-SHA256) with a device-session key.
On macOS that key lives in the login Keychain, so a session file written by
anything that cannot read the Keychain item does not pass. Elsewhere it is a
0600 file beside the session folder, no stronger than its permissions.
Neither stops code already running as the operator, which can read the key.
Spends refuse without a valid session when policy requires device auth.

Backends (first available wins, or PQ_AUTH override):
  touchid   macOS LocalAuthentication, biometrics only (wallet/touchid.swift)
  pin       PIN, stored as a verifier signed with the same key (no rate limit)
  none      CI only, if PQ_AUTH=none

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import platform
import secrets
import subprocess
import time

from wallet.harden import write_secret_file, require_file_mode

SESSION_DIR = os.path.expanduser("~/.kaspa-pq-wallet/sessions")
TOUCHID_SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "touchid.swift")
_SWIFT = "/usr/bin/swift"
TOUCHID_TIMEOUT = 60
AUTH_LEVELS = ("none", "pin", "biometric", "hardware")
# X4: 900 s ran out before a v1 proof reached the gate (26.9 min as typed on
# testnet-10, 5 December 2026). An hour covers one proof with room to spare.
DEFAULT_TTL = 3600
# The key that signs sessions: one Keychain item, made at the first unlock.
SESSION_KEY_SERVICE = "kaspa-pq-wallet.device-session"
SESSION_KEY_ACCOUNT = "session-mac-v1"
_SECURITY = "/usr/bin/security"
_KEYCHAIN_NOT_FOUND = 44                 # errSecItemNotFound, as `security` exits


class AuthDeviceError(ValueError):
    code = "AUTH_DEVICE"


class KeychainKey(object):
    """32 random bytes in the macOS login Keychain. The item trusts
    /usr/bin/security, so reading it raises no prompt."""

    def __init__(self, service=SESSION_KEY_SERVICE, account=SESSION_KEY_ACCOUNT):
        self.service, self.account = service, account

    def _security(self, args, stdin=None):
        try:
            return subprocess.run([_SECURITY] + args, input=stdin,
                                  capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            raise AuthDeviceError("cannot reach the Keychain: %s" % e)

    def _find(self):
        r = self._security(["find-generic-password", "-s", self.service,
                            "-a", self.account, "-w"])
        if r.returncode == _KEYCHAIN_NOT_FOUND:
            return None
        if r.returncode != 0:
            raise AuthDeviceError("cannot read the device-session key from the Keychain: %s"
                                  % (r.stderr or "").strip())
        return _key_bytes(r.stdout)

    def get(self, create=False) -> bytes:
        key = self._find()
        if key is None and create:
            # Given on stdin, so the key is never on a command line. A second
            # unlock racing this one fails to add a duplicate and reads ours.
            self._security(["-i"], stdin="add-generic-password -s %s -a %s -w %s\n" % (
                self.service, self.account, secrets.token_hex(32)))
            key = self._find()
        if key is None:
            raise AuthDeviceError("no device-session key in the Keychain; run: pq auth unlock")
        return key


class FileKey(object):
    """32 random bytes in a 0600 file beside the session folder, for systems
    with no Keychain. It is only as strong as the file's permissions."""

    def __init__(self, path=None):
        self.path = path or os.path.join(os.path.dirname(SESSION_DIR), "session.key")

    def get(self, create=False) -> bytes:
        if not os.path.exists(self.path):
            if not create:
                raise AuthDeviceError("no device-session key; run: pq auth unlock")
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            try:
                write_secret_file(self.path, (secrets.token_hex(32) + "\n").encode("utf-8"))
            except FileExistsError:
                pass                         # a racing unlock wrote it first
        require_file_mode(self.path)
        with open(self.path) as f:
            return _key_bytes(f.read())


def session_key():
    return KeychainKey() if platform.system() == "Darwin" else FileKey()


def _key_bytes(text) -> bytes:
    try:
        key = bytes.fromhex((text or "").strip())
    except ValueError:
        key = b""
    if len(key) != 32:
        raise AuthDeviceError("the device-session key is malformed")
    return key


def _pin_verifier(pin, key) -> str:
    return "v2:" + hmac.new(key, b"pq-pin-v2\x00" + pin.encode("utf-8"),
                            hashlib.sha256).hexdigest()


def _signature(rec, key) -> str:
    body = {k: v for k, v in rec.items() if k != "mac"}
    msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, b"pq-device-session-v1\x00" + msg, hashlib.sha256).hexdigest()


class DeviceSession(object):
    def __init__(self, path=None, key=None):
        self.path = path or os.path.join(SESSION_DIR, "session.json")
        self.key = key

    def _key(self, create):
        return (self.key or session_key()).get(create=create)

    def _machine(self):
        return {
            "host": platform.node(),
            "system": platform.system(),
            "boot": _boot_id(),
        }

    def unlock(self, level="pin", ttl_seconds=DEFAULT_TTL, pin=None) -> dict:
        if ttl_seconds < 60 or ttl_seconds > 86400:
            raise AuthDeviceError("ttl out of range")
        env = os.environ.get("PQ_AUTH", "").lower()
        achieved = "none"
        if env == "none":
            achieved = "none"
        elif level == "biometric" or env == "biometric":
            achieved = self._try_touchid()
            if achieved != "biometric":
                if pin is None:
                    pin = getpass.getpass("PIN (biometric unavailable): ")
                achieved = self._check_pin(pin)
        else:
            if pin is None:
                pin = getpass.getpass("PIN: ")
            achieved = self._check_pin(pin)
        rec = {
            "token": secrets.token_hex(16),
            "level": achieved,
            "ttl": int(ttl_seconds),
            "expires": time.time() + int(ttl_seconds),
            "machine": self._machine(),
            "created": time.time(),
        }
        rec["mac"] = _signature(rec, self._key(create=True))
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        blob = json.dumps(rec, sort_keys=True).encode("utf-8")
        write_secret_file(self.path, blob, exclusive=not os.path.exists(self.path))
        return rec

    def lock(self):
        if os.path.exists(self.path):
            os.remove(self.path)

    def current(self, min_level="pin") -> dict:
        if not os.path.exists(self.path):
            raise AuthDeviceError("no device session; run: pq auth unlock")
        require_file_mode(self.path)
        with open(self.path) as f:
            rec = json.load(f)
        # A session file anyone could write used to pass as an unlock. Check
        # the signature before anything in the file is believed.
        mac = rec.get("mac") if isinstance(rec, dict) else None
        if not isinstance(mac, str):
            raise AuthDeviceError("device session is not signed (an older version wrote it); "
                                  "run: pq auth unlock")
        if not hmac.compare_digest(mac.encode("utf-8"),
                                   _signature(rec, self._key(create=False)).encode("utf-8")):
            raise AuthDeviceError("device session signature does not match; run: pq auth unlock")
        if rec.get("expires", 0) < time.time():
            self.lock()
            raise AuthDeviceError("device session expired")
        if not _same_machine(rec, self._machine()):
            raise AuthDeviceError("device session is for another machine")
        if _level_rank(rec.get("level", "none")) < _level_rank(min_level):
            raise AuthDeviceError(
                "session level %s below required %s" % (rec.get("level"), min_level))
        return rec

    def _try_touchid(self) -> str:
        """Best-effort platform biometric. Returns 'biometric' or 'none'.

        macOS: Touch ID helper. Windows: Hello helper. Linux: polkit/PAM helper.
        Any platform can set PQ_BIOMETRIC_HELPER (or PQ_TOUCHID_HELPER).
        """
        helper = os.environ.get("PQ_BIOMETRIC_HELPER") or os.environ.get("PQ_TOUCHID_HELPER")
        if helper and os.path.exists(helper):
            try:
                r = subprocess.run([helper, "unlock"], capture_output=True, timeout=30)
                if r.returncode == 0:
                    return "biometric"
            except Exception:
                pass
        system = platform.system()
        cmds = []
        if system == "Darwin":
            # A real Touch ID match, biometrics only. This used to run
            # `bioutil -w` (which writes biometric settings and checks no
            # finger) and then an admin-password dialog, so "biometric" could
            # be recorded without Touch ID.
            cmds = [[_SWIFT, "-swift-version", "5", TOUCHID_SOURCE,
                     "unlock the PQ wallet device session"]]
        elif system == "Windows":
            # Host-side Hello helper; not implemented in-tree yet (HARDWARE-KEYS P0).
            cmds = []
        else:
            # Linux: pkexec / pam helper if the operator installs one
            cmds = [["/usr/bin/pkexec", "--version"]]
        for cmd in cmds:
            try:
                r = subprocess.run(cmd, capture_output=True, timeout=TOUCHID_TIMEOUT)
                if r.returncode == 0 and system != "Linux":
                    return "biometric"
                if system == "Linux" and r.returncode == 0:
                    # pkexec exists but we still need a real auth helper
                    pass
            except Exception:
                continue
        return "none"

    def _check_pin(self, pin: str) -> str:
        if not pin or len(pin) < 4:
            raise AuthDeviceError("PIN too short")
        # The verifier was a bare SHA-256 of the PIN, so a copy of the file
        # (a backup, say) gave the PIN up to a few thousand guesses offline.
        # It is now signed with the device-session key, which the copy lacks.
        vpath = os.path.join(SESSION_DIR, "pin.verifier")
        os.makedirs(SESSION_DIR, exist_ok=True)
        want = None
        if os.path.exists(vpath):
            with open(vpath) as f:
                want = f.read().strip()
        if want is not None and want.startswith("v2:"):
            try:
                key = self._key(create=False)
            except AuthDeviceError:
                raise AuthDeviceError("the PIN verifier was signed with a device-session key "
                                      "that is gone; remove %s to set the PIN again" % vpath)
            if not hmac.compare_digest(want.encode("utf-8"),
                                       _pin_verifier(pin, key).encode("utf-8")):
                raise AuthDeviceError("PIN mismatch")
            return "pin"
        signed = _pin_verifier(pin, self._key(create=True))
        if want is None:
            write_secret_file(vpath, (signed + "\n").encode("utf-8"), exclusive=True)
            return "pin"
        # An unsigned verifier from before: check the PIN against it, then
        # replace it with the signed form.
        legacy = hashlib.sha256(("pq-pin-v1" + pin).encode("utf-8")).hexdigest()
        if not hmac.compare_digest(legacy.encode("utf-8"), want.encode("utf-8")):
            raise AuthDeviceError("PIN mismatch")
        write_secret_file(vpath, (signed + "\n").encode("utf-8"), exclusive=False)
        return "pin"


def _boot_id() -> str:
    for p in ("/proc/sys/kernel/random/boot_id",):
        if os.path.exists(p):
            return open(p).read().strip()
    # X4: macOS has no /proc, and the fallback below changes at every 00:00
    # UTC, which ended every session there at midnight. The kernel's boot
    # session UUID changes at a boot and at nothing else.
    if platform.system() == "Darwin":
        boot = _darwin_boot_id()
        if boot:
            return boot
    return _legacy_boot_id(time.time())


def _darwin_boot_id():
    for key in ("kern.bootsessionuuid", "kern.boottime"):
        try:
            r = subprocess.run(["/usr/sbin/sysctl", "-n", key],
                               capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            continue
        value = (r.stdout or "").strip()
        if key == "kern.boottime":
            # "{ sec = 1795955565, usec = 887481 } Sun Nov 29 ...": the seconds
            value = value.split(",")[0].split("=")[-1].strip() if "sec =" in value else ""
        if r.returncode == 0 and value:
            return "%s:%s" % (key, value)
    return None


def _legacy_boot_id(t) -> str:
    return platform.node() + ":" + str(int(t // 86400))


def _same_machine(rec, machine) -> bool:
    got = rec.get("machine")
    if got == machine:
        return True
    # X4: a session written before the real boot id carries the host name and
    # the UTC day it was opened. Keep it matching on this host until it
    # expires, rather than until the next 00:00 UTC.
    if not isinstance(got, dict) or {k: got.get(k) for k in ("host", "system")} \
            != {k: machine[k] for k in ("host", "system")}:
        return False
    try:
        opened = {float(rec["expires"]) - float(rec["ttl"]), float(rec["created"])}
    except (KeyError, TypeError, ValueError):
        return False
    return got.get("boot") in {_legacy_boot_id(t) for t in opened}


def _level_rank(level: str) -> int:
    try:
        return AUTH_LEVELS.index(level)
    except ValueError:
        return -1


def require_device_auth(min_level="pin", path=None) -> dict:
    return DeviceSession(path).current(min_level=min_level)
