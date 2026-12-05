#!/usr/bin/env python3
"""Offline signer review surface.

Prints the human review, the message_to_sign, and a checklist the policy
officer must complete before signing. Never holds or prints private keys.

    python3 -m wallet.review_cli spend_meta.json

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import json
import sys

from wallet.review import review_digest, signed_message
from wallet.token_spend import require_ready_to_prove


CHECKLIST = [
    "I read every output address and amount in the review above.",
    "The token destination is the address the business intended.",
    "The template hash is pinned and is the asset we hold.",
    "The fee is acceptable and the vault is the named vault.",
    "The network is the one we mean (testnet-10 vs mainnet).",
    "This signature is not reusable for any other spend context.",
]


def render(meta: dict) -> str:
    jp = bytes.fromhex(meta["journal_preimage"])
    rtext = meta.get("review_text") or ""
    lines = []
    lines.append("=" * 60)
    lines.append(rtext.rstrip())
    lines.append("=" * 60)
    lines.append("journal_digest  %s" % meta.get("journal_digest"))
    lines.append("review_digest   %s" % review_digest(rtext).hex())
    lines.append("message_to_sign %s" % meta.get("message_to_sign"))
    lines.append("")
    lines.append("Signer checklist (every box must be true before signing):")
    for i, c in enumerate(CHECKLIST, 1):
        lines.append("  [ ] %d. %s" % (i, c))
    lines.append("")
    lines.append("Sign ONLY message_to_sign with the policy ML-DSA-44 keys.")
    lines.append("Do not sign journal_preimage alone (AUD-02).")
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    with open(argv[1]) as f:
        meta = json.load(f)
    try:
        require_ready_to_prove(meta)
    except Exception as e:
        print("REFUSE: %s" % e, file=sys.stderr)
        return 1
    sys.stdout.write(render(meta))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
