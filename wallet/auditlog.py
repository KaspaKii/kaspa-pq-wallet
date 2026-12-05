#!/usr/bin/env python3
"""Tamper-evident spend audit log with exportable head (AUD / SP-04).

Same digest chain as pending journals. Export the head off-box after each
material event; truncation of the tail is then detectable.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import hashlib
import json
import os
import time

from wallet.flock import locked


class AuditLogError(ValueError):
    code = "AUDIT_LOG"


def _digest(prev: bytes, payload: bytes) -> bytes:
    return hashlib.sha256(b"pq-audit-v1" + prev + payload).digest()


class AuditLog(object):
    def __init__(self, path):
        self.path = path
        self.head = b"\x00" * 32
        self._load()

    def _load(self):
        if not os.path.exists(self.path):
            return
        with open(self.path) as f:
            for line in f:
                if not line.strip():
                    continue
                rec = json.loads(line)
                payload = rec["payload"].encode("utf-8")
                prev = bytes.fromhex(rec["prev"])
                want = _digest(prev, payload).hex()
                if want != rec["digest"]:
                    raise AuditLogError("audit chain broken")
                self.head = bytes.fromhex(rec["digest"])

    def append(self, event: str, data: dict) -> str:
        payload = json.dumps(
            {"event": event, "data": data, "ts": time.time()},
            sort_keys=True, separators=(",", ":"))
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with locked(self.path):
            # re-read head under the lock so concurrent writers chain correctly
            self._load()
            dig = _digest(self.head, payload.encode("utf-8"))
            rec = {"prev": self.head.hex(), "digest": dig.hex(), "payload": payload}
            with open(self.path, "a") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
            self.head = dig
            return dig.hex()

    def export_head(self) -> str:
        return self.head.hex()

    def verify_with_head(self, expected_head_hex: str) -> bool:
        return self.head.hex() == expected_head_hex.lower()

    def events(self):
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path) as f:
            for line in f:
                if line.strip():
                    out.append(json.loads(line))
        return out
