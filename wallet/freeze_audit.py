#!/usr/bin/env python3
"""Freeze the review package: hash every artefact it names.

    python3 -m wallet.freeze_audit --out docs/AUDIT-FREEZE

Writes MANIFEST.sha256 and FREEZE.json (brand KiiLabs).

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time

AUDIT_FILES = [
    "docs/AUDIT-PACKAGE.md",
    "docs/GUEST-SPEC.md",
    "docs/SECURITY-AUDIT-2026-10-24.md",
    "docs/SECURITY-AUDIT-2026-10-25.md",
    "docs/MULTI-ASSET.md",
    "docs/HARDWARE-KEYS.md",
    "docs/PLATFORM.md",
    "docs/RUNBOOK-PRODUCTION.md",
    "docs/VERSIONS.md",
    "wallet/pqvault.py",
    "wallet/ma_journal.py",
    "wallet/token_spend.py",
    "wallet/gate.py",
    "wallet/review.py",
    "wallet/kcc20.py",
    "wallet/guest-wallet/src/main.rs",
    "wallet/guest-wallet/Cargo.toml",
    "wallet/guest-wallet/Cargo.lock",
    "wallet/guest-wallet/IMAGE_ID.txt",
    # The reviewed v2 guest and everything that decides its image id. The
    # first freeze excluded these (risk 5): it held the v1 guest and not
    # the one every v2 vault address commits to. The built
    # copy the image id actually names lives in prover/methods and is tied
    # to this one by wallet/test_guest_sync.py, so both are frozen.
    "wallet/v2/guest/main.rs",
    "wallet/v2/guest/Cargo.toml",
    "wallet/v2/guest/Cargo.lock",
    "wallet/v2/GUEST_V2_IMAGE_ID.txt",
    "prover/methods/guest-wallet-v2/src/main.rs",
    "prover/methods/guest-wallet/src/main.rs",
    # The v2 policy and script layer the guest ports byte for byte, and the
    # veto table that policy version 3 commits.
    "wallet/v2/scripts.py",
    "wallet/v2/binding.py",
    "wallet/v2/veto.py",
    "docs/STAGING-BINDING.md",
    "docs/PATH-B-OUTPUT-BINDING.md",
    "docs/V2-ARCHITECTURE.md",
    "wallet/v2/conformance/pqvault_v2_conformance.rs",
    "wallet/v2/conformance/v2_anchor_conformance.rs",
    "wallet/conformance/pathb_bound_conformance.rs",
    "wallet/conformance/staging_bound_conformance.rs",
    "wallet/test_path_b_binding.py",
    "wallet/test_staging_binding.py",
    "wallet/conformance/token_spend_conformance.rs",
    "wallet/conformance/run.sh",
    "wallet/gen_token_spend_fixture.py",
]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def freeze(root=".", out_dir="docs/AUDIT-FREEZE"):
    os.makedirs(out_dir, exist_ok=True)
    rows = []
    missing = []
    for rel in AUDIT_FILES:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            missing.append(rel)
            continue
        rows.append((rel, sha256_file(path), os.path.getsize(path)))
    manifest = os.path.join(out_dir, "MANIFEST.sha256")
    with open(manifest, "w") as f:
        for rel, digest, _sz in rows:
            f.write("%s  %s\n" % (digest, rel))
    meta = {
        "brand": "KiiLabs",
        "product": "kaspa-pq-wallet",
        "frozen_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "file_count": len(rows),
        "missing": missing,
        "manifest": os.path.basename(manifest),
        "note": "Guest image id is separate (VERSIONS.md).",
    }
    with open(os.path.join(out_dir, "FREEZE.json"), "w") as f:
        json.dump(meta, f, indent=2, sort_keys=True)
    return rows, missing, out_dir


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="docs/AUDIT-FREEZE")
    ap.add_argument("--root", default=".")
    a = ap.parse_args(argv)
    rows, missing, out_dir = freeze(a.root, a.out)
    print("froze %d files -> %s" % (len(rows), out_dir))
    for m in missing:
        print("  missing: %s" % m)
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
