#!/usr/bin/env python3
"""One-shot spend authorization tokens (fresh auth per transfer).

Binds a token to SHA256(message_to_sign) and expires after TTL seconds.
`consume` is single-use. This is NOT a substitute for ML-DSA signatures;
it is an operational gate so a coordinator cannot reuse an old approval.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time

from wallet.flock import locked


class AuthRefuse(ValueError):
    code = "AUTH_REFUSE"


class AuthToken(object):
    def __init__(self, path):
        self.path = path

    def issue(self, message_to_sign: bytes, ttl_seconds=900, purpose="spend") -> dict:
        if ttl_seconds <= 0 or ttl_seconds > 86400:
            raise AuthRefuse("ttl out of range")
        if not message_to_sign:
            raise AuthRefuse("message_to_sign required")
        tok = secrets.token_hex(16)
        rec = {
            "token": tok,
            "msg_digest": hashlib.sha256(message_to_sign).hexdigest(),
            "purpose": purpose,
            "expires": time.time() + int(ttl_seconds),
            "used": False,
        }
        self._append(rec)
        return rec

    def _append(self, rec):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        rows = self._load_all()
        if len(rows) > 1000:
            raise AuthRefuse("auth token store too large; rotate it")
        import stat
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        fd = os.open(self.path, flags, 0o600)
        try:
            os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _load_all(self):
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path) as f:
            for line in f:
                if line.strip():
                    out.append(json.loads(line))
        return out

    def consume(self, token: str, message_to_sign: bytes) -> dict:
        want = hashlib.sha256(message_to_sign).hexdigest()
        now = time.time()
        with locked(self.path):
            rows = self._load_all()
            found = None
            for r in rows:
                if r.get("token") == token:
                    found = r
            if not found:
                raise AuthRefuse("unknown token")
            if found.get("used"):
                raise AuthRefuse("token already used")
            if found.get("expires", 0) < now:
                raise AuthRefuse("token expired")
            if found.get("msg_digest") != want:
                raise AuthRefuse("token is not bound to this message_to_sign")
            # mark used atomically under the lock
            for r in rows:
                if r.get("token") == token:
                    r["used"] = True
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                for r in rows:
                    f.write(json.dumps(r, sort_keys=True) + "\n")
            os.replace(tmp, self.path)
            return found
