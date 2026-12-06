#!/usr/bin/env python3
"""Product name and brand strings: single source for a future rename.

If the product is renamed, change PRODUCT_NAME and
related constants here, then run:

    python3 -m wallet.brand --check
    python3 -m wallet.brand --rename NEW_NAME

Do not scatter display names. CLI prog, docs banners, and TUI read from here.
Copyright notices stay "KiiLabs".

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import os
import re
import sys

# --- change these at brand decision ---
PRODUCT_NAME = "kaspa-pq-wallet"
PRODUCT_SHORT = "pq"
PRODUCT_TAGLINE = "Post-quantum self-custody vault for Kaspa"
PRODUCT_DOMAIN = ""  # e.g. example.org after brand is chosen

# Product author (branding and copyright notices).
AUTHOR_ORG = "KiiLabs"
AUTHOR_LEGAL = "KiiLabs"
COPYRIGHT_YEAR = "2026"
COPYRIGHT_PRODUCT = "Copyright %s %s" % (COPYRIGHT_YEAR, AUTHOR_ORG)
# ---------------------------------------

# Paths that must be updated on rename (relative to repo root).
RENAME_TOUCHPOINTS = [
    "README.md",
    "docs/MULTI-ASSET.md",
    "docs/PLATFORM.md",
    "docs/RUNBOOK-PRODUCTION.md",
    "docs/RUNBOOK-TN10-DRYRUN.md",
    "docs/RUNBOOK-TN10-TOKEN.md",
    "docs/HARDWARE-KEYS.md",
    "wallet/tui.py",
    "wallet/cli.py",
    "wallet/brand.py",
]

# Never rename these on brand alone (identity of keys / proofs).
FROZEN_ON_BRAND = [
    "wallet/guest-wallet/src/main.rs",  # image id is cryptographic
    "prover/methods/guest-wallet/src/main.rs",
    "docs/VERSIONS.md",
]


def display_name() -> str:
    return PRODUCT_NAME


def short_name() -> str:
    return PRODUCT_SHORT


def banner() -> str:
    return "%s: %s" % (PRODUCT_NAME, PRODUCT_TAGLINE)


def copyright_line() -> str:
    return COPYRIGHT_PRODUCT


def check(root=".") -> list:
    """List files still containing the old product string."""
    hits = []
    for rel in RENAME_TOUCHPOINTS:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if PRODUCT_NAME in text or PRODUCT_SHORT in text:
            hits.append(rel)
    return hits


def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    if not argv or argv[0] == "--show":
        print(banner())
        print("short: %s" % PRODUCT_SHORT)
        print("author: %s" % AUTHOR_ORG)
        print(copyright_line())
        return 0
    if argv[0] == "--check":
        hits = check()
        if not hits:
            print("brand check: no stale product strings in rename list")
        else:
            print("brand check: update these on rename:")
            for h in hits:
                print("  %s" % h)
        print("frozen (do not brand-rename):")
        for h in FROZEN_ON_BRAND:
            print("  %s" % h)
        return 0
    if argv[0] == "--rename" and len(argv) >= 2:
        print("Rename is a human decision. When ready:")
        print("  1. Set PRODUCT_NAME / PRODUCT_SHORT in wallet/brand.py")
        print("  2. Replace display strings in RENAME_TOUCHPOINTS")
        print("  3. Leave FROZEN_ON_BRAND alone (guest image id)")
        print("  4. Re-run: python3 -m wallet.brand --check")
        print("  5. Record the new name in the docs")
        print("Requested target name: %s" % argv[1])
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
