#!/usr/bin/env python3
"""Velocity / blast-radius tracking (C8).

Append-only JSONL of spend events. `check` refuses when the rolling window
exceeds the policy cap. Used by the gate before broadcast.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import json
import os
import time

from wallet.flock import locked


class VelocityRefuse(ValueError):
    code = "VELOCITY"


class VelocityLog(object):
    def __init__(self, path, window_seconds=3600, max_events=10, max_value_sompi=None):
        self.path = path
        self.window_seconds = int(window_seconds)
        self.max_events = int(max_events)
        self.max_value_sompi = max_value_sompi

    @classmethod
    def for_policy(cls, policy):
        """The window a policy is held to: its own log and its own limits."""
        return cls(policy.velocity_path(),
                   max_events=int(policy.data.get("velocity_max_events", 10)),
                   max_value_sompi=policy.data.get("velocity_max_sompi"))

    def record(self, kind: str, amount_sompi: int, txid: str = ""):
        rec = {"ts": time.time(), "kind": kind, "amount": int(amount_sompi), "txid": txid}
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with locked(self.path):
            with open(self.path, "a") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")

    def recent(self):
        if not os.path.exists(self.path):
            return []
        cutoff = time.time() - self.window_seconds
        out = []
        with open(self.path) as f:
            for line in f:
                if not line.strip():
                    continue
                rec = json.loads(line)
                if rec.get("ts", 0) >= cutoff:
                    out.append(rec)
        return out

    def check(self, amount_sompi: int = 0, kind: str = "spend"):
        if int(amount_sompi) < 0:
            raise VelocityRefuse("velocity: negative amount refused")
        recent = self.recent()
        if len(recent) >= self.max_events:
            raise VelocityRefuse(
                "velocity: %d events in %ds window (max %d)"
                % (len(recent), self.window_seconds, self.max_events))
        if self.max_value_sompi is not None:
            total = sum(int(r.get("amount", 0)) for r in recent) + int(amount_sompi)
            if total > self.max_value_sompi:
                raise VelocityRefuse(
                    "velocity: window total %d exceeds cap %d"
                    % (total, self.max_value_sompi))
        return True
