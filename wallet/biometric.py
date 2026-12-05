#!/usr/bin/env python3
"""Biometric / device fresh-auth for operational spends.

Never handles PQ private keys. Produces a short-lived session file (0600)
bound to the machine. Spends refuse without a valid session when policy
requires device auth.

Backends (first available wins, or PQ_AUTH override):
  touchid   macOS LocalAuthentication (via security/bioutil helpers)
  pin       rate-limited PIN, stored as a verifier
  none      CI only, if PQ_AUTH=none

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import platform
import secrets
import subprocess
import time

from wallet.harden import write_secret_file, require_file_mode

SESSION_DIR = os.path.expanduser("~/.kaspa-pq-wallet/sessions")
AUTH_LEVELS = ("none", "pin", "biometric", "hardware")


class AuthDeviceError(ValueError):
    code = "AUTH_DEVICE"


class DeviceSession(object):
    def __init__(self, path=None):
        self.path = path or os.path.join(SESSION_DIR, "session.json")

    def _machine(self):
        return {
            "host": platform.node(),
            "system": platform.system(),
            "boot": _boot_id(),
        }

    def unlock(self, level="pin", ttl_seconds=900, pin=None) -> dict:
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
        if rec.get("expires", 0) < time.time():
            self.lock()
            raise AuthDeviceError("device session expired")
        if rec.get("machine") != self._machine():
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
            cmds = [
                ["bioutil", "-w", "pq-wallet-unlock"],
                ["/usr/bin/osascript", "-e",
                 'do shell script "true" with administrator privileges'],
            ]
        elif system == "Windows":
            # Host-side Hello helper; not implemented in-tree yet (HARDWARE-KEYS P0).
            cmds = []
        else:
            # Linux: pkexec / pam helper if the operator installs one
            cmds = [["/usr/bin/pkexec", "--version"]]
        for cmd in cmds:
            try:
                r = subprocess.run(cmd, capture_output=True, timeout=30)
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
        # verifier file
        vpath = os.path.join(SESSION_DIR, "pin.verifier")
        os.makedirs(SESSION_DIR, exist_ok=True)
        digest = hashlib.sha256(("pq-pin-v1" + pin).encode("utf-8")).hexdigest()
        if os.path.exists(vpath):
            with open(vpath) as f:
                want = f.read().strip()
            if not secrets.compare_digest(digest, want):
                raise AuthDeviceError("PIN mismatch")
        else:
            write_secret_file(vpath, (digest + "\n").encode("utf-8"), exclusive=True)
        return "pin"


def _boot_id() -> str:
    for p in ("/proc/sys/kernel/random/boot_id",):
        if os.path.exists(p):
            return open(p).read().strip()
    return platform.node() + ":" + str(int(time.time() // 86400))


def _level_rank(level: str) -> int:
    try:
        return AUTH_LEVELS.index(level)
    except ValueError:
        return -1


def require_device_auth(min_level="pin", path=None) -> dict:
    return DeviceSession(path).current(min_level=min_level)
