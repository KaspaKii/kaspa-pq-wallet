#!/usr/bin/env python3
"""KNS / dot.k name inventory: READ-ONLY.

We never transfer, register, or sell names here. This module only records
and displays names an address is known to hold (local file or a caller-supplied
resolver). Directory listing != verified ownership.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import json
import os

from wallet.harden import read_json_limited, write_secret_file


class KnSRefuse(ValueError):
    code = "KNS"


class KnSInventory(object):
    def __init__(self, path="kns.json"):
        self.path = path
        self.data = {"names": []}
        if os.path.exists(path):
            self.data = read_json_limited(path) or {"names": []}
            if "names" not in self.data:
                self.data["names"] = []

    def add(self, name: str, owner_address: str = "", deed_address: str = "",
            verified=False, note=""):
        if not name or not str(name).strip():
            raise KnSRefuse("name required")
        n = str(name).strip()
        if len(n) > 256:
            raise KnSRefuse("name too long")
        # never claim transfer capability
        rec = {
            "name": n,
            "owner_address": owner_address,
            "deed_address": deed_address,
            "verified": bool(verified),
            "note": note[:256],
            "capability": "inventory-only",
        }
        # replace same name
        self.data["names"] = [r for r in self.data["names"] if r.get("name") != n]
        self.data["names"].append(rec)
        return rec

    def list(self, verified_only=False):
        rows = self.data.get("names") or []
        if verified_only:
            rows = [r for r in rows if r.get("verified")]
        return rows

    def show(self, name: str):
        for r in self.data.get("names") or []:
            if r.get("name") == name:
                return r
        raise KnSRefuse("unknown name %r" % name)

    def save(self):
        blob = json.dumps(self.data, indent=2, sort_keys=True).encode("utf-8")
        write_secret_file(self.path, blob, exclusive=not os.path.exists(self.path))
        return self.path


def format_names(rows) -> str:
    if not rows:
        return "kns: none recorded (read-only inventory)\n"
    lines = ["kns names (read-only; no transfer/registry in this wallet)", ""]
    lines.append("%-24s %-10s %-20s %s" % ("name", "verified", "owner", "note"))
    lines.append("-" * 72)
    for r in rows:
        lines.append("%-24s %-10s %-20s %s" % (
            r.get("name", ""),
            "yes" if r.get("verified") else "listing",
            (r.get("owner_address") or "")[:18],
            r.get("note", ""),
        ))
    return "\n".join(lines) + "\n"
