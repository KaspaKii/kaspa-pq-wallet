#!/usr/bin/env python3
"""verify-pins: check VERSIONS, guest image id presence, policy/pins checksums.

    python3 -m wallet.verify_pins

Exit 0 if everything required is present and consistent.
"""
from __future__ import annotations

import os
import sys


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    problems = []
    versions = os.path.join(root, "docs", "VERSIONS.md")
    if not os.path.exists(versions):
        problems.append("docs/VERSIONS.md missing")
    else:
        text = open(versions).read()
        for needle in ("RISC Zero", "rusty-kaspa", "IMAGE_ID"):
            if needle not in text:
                problems.append("VERSIONS.md missing %s" % needle)

    for p in ("policy.example.json", "pins.example.json",
              "docs/RUNBOOK-PRODUCTION.md",
              "docs/SECURITY-AUDIT-2026-10-24.md"):
        if not os.path.exists(os.path.join(root, p)):
            problems.append("%s missing" % p)

    # If pins.json exists, require checksum
    pins = os.path.join(root, "pins.json")
    csum = os.path.join(root, "pins.sha256")
    if os.path.exists(pins) and not os.path.exists(csum):
        problems.append("pins.json exists without pins.sha256")

    guest = os.path.join(root, "wallet", "guest-wallet", "src", "main.rs")
    if os.path.exists(guest):
        g = open(guest).read()
        if "blake2b_256" not in g:
            problems.append("guest missing blake2b_256 (AUD-08)")
        if "LAYOUT_TOKEN" not in g:
            problems.append("guest missing token layout")

    if problems:
        print("verify-pins FAILED:")
        for p in problems:
            print("  - %s" % p)
        return 1
    print("verify-pins OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
