#!/usr/bin/env python3
"""The guest the prover builds must be the guest this repo documents.

Each vault guest exists twice: the reviewed copy here (wallet/guest-wallet,
wallet/v2/guest; frozen for review) and the copy under prover/methods that
risc0-build actually compiles into the image ID every vault address commits
to. Nothing else ties them
together, so a fix landed in one copy would ship an image nobody
reviewed. Skipped when the prover workspace is not checked out (hosted CI).

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import os
import unittest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROVER_METHODS = os.path.join(_REPO, "prover", "methods")
# (reviewed copy in this repo, built copy in the prover)
PAIRS = [
    ("wallet/guest-wallet/src/main.rs", "guest-wallet/src/main.rs"),
    ("wallet/guest-wallet/Cargo.toml", "guest-wallet/Cargo.toml"),
    ("wallet/guest-wallet/Cargo.lock", "guest-wallet/Cargo.lock"),
    ("wallet/v2/guest/main.rs", "guest-wallet-v2/src/main.rs"),
    ("wallet/v2/guest/Cargo.toml", "guest-wallet-v2/Cargo.toml"),
    ("wallet/v2/guest/Cargo.lock", "guest-wallet-v2/Cargo.lock"),
]


@unittest.skipUnless(os.path.isdir(PROVER_METHODS), "prover workspace not present")
class TestGuestSync(unittest.TestCase):
    def test_prover_builds_the_reviewed_guests(self):
        for mine, built in PAIRS:
            with open(os.path.join(_REPO, mine), "rb") as a, \
                    open(os.path.join(PROVER_METHODS, built), "rb") as b:
                self.assertEqual(a.read(), b.read(),
                                 "%s differs from prover/methods/%s" % (mine, built))


if __name__ == "__main__":
    unittest.main()
