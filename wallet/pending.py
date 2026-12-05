#!/usr/bin/env python3
"""Pending commit/reveal journals.

Incomplete KRC-20 (or other two-stage) operations are saved as recoverable
pending state instead of being hidden. Each journal entry is append-only
JSON lines with a digest chain so truncation of the tail is detectable when
the caller carries the head.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import hashlib
import json
import os
import time

from wallet.flock import locked


class PendingError(ValueError):
    code = "PENDING_INVALID"


def _digest(prev: bytes, payload: bytes) -> bytes:
    return hashlib.sha256(b"pq-pending-v1" + prev + payload).digest()


class PendingJournal(object):
    def __init__(self, path):
        self.path = path
        self.head = b"\x00" * 32
        self._load()

    def _load(self):
        if not os.path.exists(self.path):
            return
        with open(self.path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                payload = rec["payload"].encode("utf-8")
                prev = bytes.fromhex(rec["prev"])
                want = _digest(prev, payload).hex()
                if want != rec["digest"]:
                    raise PendingError("pending journal digest mismatch")
                self.head = bytes.fromhex(rec["digest"])

    def append(self, kind: str, data: dict) -> str:
        payload = json.dumps({"kind": kind, "data": data, "ts": time.time()},
                             sort_keys=True, separators=(",", ":"))
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with locked(self.path):
            self._load()
            dig = _digest(self.head, payload.encode("utf-8"))
            rec = {"prev": self.head.hex(), "digest": dig.hex(), "payload": payload}
            with open(self.path, "a") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
            self.head = dig
            return dig.hex()

    def entries(self):
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path) as f:
            for line in f:
                if line.strip():
                    out.append(json.loads(line))
        return out

    def open_items(self):
        """Items not yet closed by a 'done' record with the same op id."""
        closed = set()
        items = []
        for rec in self.entries():
            data = json.loads(rec["payload"])
            if data.get("kind") == "done":
                closed.add(data["data"].get("op_id"))
            else:
                items.append(data)
        return [i for i in items if i.get("data", {}).get("op_id") not in closed]

    def mark_done(self, op_id: str, result: dict = None):
        return self.append("done", {"op_id": op_id, "result": result or {}})
