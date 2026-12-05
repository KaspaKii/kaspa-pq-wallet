#!/usr/bin/env python3
"""Review-hash binding.

A human-readable spend review is hashed and that digest is bound to the
bytes the quorum signs. If any reviewed field changes after approval, the
digest no longer matches and the build refuses.

Layout of the bound preimage extension (added as a prefix domain):

    review_digest = SHA256(UTF8(review_text))
    signed_message = "pq-review-v1" || SHA256(journal_preimage) || review_digest

Signers sign `signed_message` (or the journal preimage when legacy); the
prover verifies the review digest matches what was shown.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import hashlib
import secrets

REVIEW_DOMAIN = b"pq-review-v1"


class ReviewMismatch(ValueError):
    code = "REVIEW_HASH_MISMATCH"


def review_digest(review_text: str) -> bytes:
    return hashlib.sha256(review_text.encode("utf-8")).digest()


def canonical_hex(v) -> str:
    """AUD-06: review fields must not be case/0x malleable."""
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    s = str(v).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s


def signed_message(journal_preimage: bytes, review_text: str) -> bytes:
    return (REVIEW_DOMAIN
            + hashlib.sha256(journal_preimage).digest()
            + review_digest(review_text))


def verify_review(journal_preimage: bytes, review_text: str, expected_digest: bytes):
    expected_digest = bytes(expected_digest)
    if len(expected_digest) != 32:
        raise ReviewMismatch("review digest must be 32 bytes")
    got = review_digest(review_text)
    if not secrets.compare_digest(got, bytes(expected_digest)):
        raise ReviewMismatch("review text does not match the bound digest")
    return signed_message(journal_preimage, review_text)


def format_spend_review(*, vault, address, network, amount_sompi, fee_sompi,
                        outputs, token=None, memo="") -> str:
    """Deterministic human-readable review. Same fields every time."""
    lines = [
        "pq spend review v1",
        "vault: %s" % vault,
        "address: %s" % canonical_hex(address),
        "network: %s" % network,
        "amount_sompi: %d" % int(amount_sompi),
        "fee_sompi: %d" % int(fee_sompi),
    ]
    if token:
        lines.append("token_shape: %s" % token.get("shape", ""))
        lines.append("token_amount: %s" % token.get("amount", ""))
        lines.append("token_dest: %s" % canonical_hex(token.get("dest", "")))
        lines.append("token_template: %s" % canonical_hex(token.get("template", "")))
    for i, o in enumerate(outputs):
        lines.append("out[%d]: %s sompi -> %s" % (
            i, o.get("amount"), canonical_hex(o.get("spk") or o.get("to") or "")))
    if memo:
        lines.append("memo: %s" % memo)
    return "\n".join(lines) + "\n"
