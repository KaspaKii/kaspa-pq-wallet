#!/usr/bin/env python3
"""Compliance audit trail: a tamper-evident record of every authorization.

What insurers, boards and compliance teams ask for is not "the chain shows a payment",
it is: who authorized this, what exactly did they authorize, when, under which
policy, and does the on-chain outcome match. This module produces that record
and can verify it later.

An AuditRecord binds:
  - the proposal identity and human memo (already committed in the journal's
    context digest, so the record cannot be quietly restated)
  - the policy in force and the tier the amount fell into, with the quorum and
    delay that tier demanded
  - which policy members signed, by index and public-key hash
  - the exact 226-byte binding preimage and its journal digest
  - the on-chain outcome once known (unvault txid, completion or veto txid)

Records chain: each carries the digest of the previous one, so a removed or
reordered record is detectable. This is deliberately a plain-JSON, hash-chained
log rather than a database: it survives, it diffs, and anyone can verify it
with nothing but a SHA-256 implementation.

Copyright (c) 2026 KiiLabs.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from wallet.pqvault import sha256  # noqa: E402
from wallet.v2 import binding as B  # noqa: E402

RECORD_VERSION = 1
GENESIS_PREV = "00" * 32


def _canonical(obj):
    """Deterministic serialization: sorted keys, no incidental whitespace.
    The record digest must not depend on formatting."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def record_digest(rec):
    """Digest over everything except the digest field itself."""
    body = {k: v for k, v in rec.items() if k != "record_digest"}
    return sha256(_canonical(body)).hex()


def build_record(proposal_id, memo, tiers, pk_hashes, total_in, tier,
                 signer_indices, signer_pk_hashes, preimage,
                 prev_digest=GENESIS_PREV, timestamp_daa=None):
    """Create an audit record for one authorization. `timestamp_daa` is a chain
    height rather than a wall clock: it is verifiable after the fact."""
    rec = {
        "record_version": RECORD_VERSION,
        "prev_record_digest": prev_digest,
        "proposal_id": proposal_id,
        "memo": memo,
        "policy": {
            "n": len(pk_hashes),
            "pk_hashes": [h.hex() if isinstance(h, bytes) else h for h in pk_hashes],
            "tiers": [list(t.as_tuple()) if hasattr(t, "as_tuple") else list(t) for t in tiers],
            "policy_hash": B.policy_hash_v2(tiers, pk_hashes).hex(),
        },
        "authorization": {
            "total_in": int(total_in),
            "tier_applied": {"max_amount": tier.max_amount, "required_k": tier.k,
                             "delay_blocks": tier.delay_blocks},
            "signers": [
                {"index": int(i), "pk_hash": (h.hex() if isinstance(h, bytes) else h)}
                for i, h in zip(signer_indices, signer_pk_hashes)
            ],
            "quorum_met": len(signer_indices) >= tier.k,
        },
        "binding": {
            "preimage_hex": preimage.hex() if isinstance(preimage, bytes) else preimage,
            "journal_digest": sha256(preimage).hex() if isinstance(preimage, bytes)
            else sha256(bytes.fromhex(preimage)).hex(),
        },
        "outcome": {"unvault_txid": None, "settlement_txid": None, "settlement": None},
        "timestamp_daa": timestamp_daa,
    }
    rec["record_digest"] = record_digest(rec)
    return rec


def attach_outcome(rec, unvault_txid=None, settlement_txid=None, settlement=None):
    """Record what actually happened on-chain. Re-digests the record, so the
    chain must be re-linked from this point (see append)."""
    if settlement not in (None, "completed", "vetoed"):
        raise ValueError("settlement must be 'completed', 'vetoed' or None")
    rec = dict(rec)
    rec["outcome"] = {"unvault_txid": unvault_txid,
                      "settlement_txid": settlement_txid,
                      "settlement": settlement}
    rec["record_digest"] = record_digest(rec)
    return rec


def verify_record(rec):
    """Internal consistency of one record.

    WC-RT-53: this used to check the digest, a quorum count and the journal
    digest, while its docstring claimed the record bound "the policy in force
    and the tier the amount fell into" and "which policy members signed, by
    index and public-key hash". None of those three were verified, so a record
    could restate the ladder with a lower K, claim a large spend fell into a
    small tier, or attribute a signature to the wrong director, and verify
    clean. An audit trail that does not check its own claims is a log."""
    problems = []
    if rec.get("record_digest") != record_digest(rec):
        problems.append("record digest mismatch (record altered)")
    auth = rec.get("authorization", {})
    tier = auth.get("tier_applied", {})
    policy = rec.get("policy", {})

    # The policy hash must follow from the ladder and keys recorded here.
    try:
        tiers = [B.Tier(int(t[0]), int(t[1]), int(t[2])) if isinstance(t, (list, tuple))
                 else B.Tier(int(t["max_amount"]), int(t["k"]), int(t["delay_blocks"]))
                 for t in policy.get("tiers", [])]
        pk_hashes = [bytes.fromhex(h) for h in policy.get("pk_hashes", [])]
        if tiers and pk_hashes:
            got = B.policy_hash_v2(tiers, pk_hashes).hex()
            if got != policy.get("policy_hash"):
                problems.append("policy hash does not follow from the recorded "
                                "ladder and keys")
            # And the tier applied must be the one the amount actually selects.
            total_in = int(auth.get("total_in", -1))
            if total_in >= 0:
                want = B.select_tier(tiers, total_in)
                if int(tier.get("required_k", -1)) != want.k:
                    problems.append("tier applied claims K=%s but %d sompi selects K=%d"
                                    % (tier.get("required_k"), total_in, want.k))
        else:
            problems.append("policy does not record its ladder and key set, so "
                            "nothing about it can be verified")
    except (ValueError, KeyError, TypeError) as e:
        problems.append("policy is unverifiable: %s" % e)

    if "required_k" not in tier:
        problems.append("no tier recorded, so the quorum claim means nothing")
    if len(auth.get("signers", [])) < int(tier.get("required_k", 0)):
        problems.append("quorum below the tier's requirement")
    if auth.get("quorum_met") is not (len(auth.get("signers", [])) >= int(tier.get("required_k", 0))):
        problems.append("quorum_met flag inconsistent with the signer list")
    b = rec.get("binding", {})
    try:
        pre = bytes.fromhex(b.get("preimage_hex", ""))
        if len(pre) != B.JOURNAL_LEN_V2:
            problems.append("preimage is not %d bytes" % B.JOURNAL_LEN_V2)
        if sha256(pre).hex() != b.get("journal_digest"):
            problems.append("journal digest does not match the preimage")
    except ValueError:
        problems.append("preimage is not valid hex")
    idx = [s["index"] for s in auth.get("signers", [])]
    if len(set(idx)) != len(idx):
        problems.append("duplicate signer index")
    n = policy.get("n", 0)
    if any(i < 0 or i >= n for i in idx):
        problems.append("signer index outside the policy")   # -1 used to pass
    # Each signature must be attributed to the key that actually sits at that
    # index in the sorted policy, or the record names the wrong person.
    recorded = policy.get("pk_hashes", [])
    for sgn in auth.get("signers", []):
        i = sgn.get("index")
        if isinstance(i, int) and 0 <= i < len(recorded):
            if sgn.get("pk_hash") and sgn["pk_hash"] != recorded[i]:
                problems.append("signer %d is attributed to a key that is not at "
                                "index %d in the policy" % (i, i))
    return problems


def verify_chain(records, expect_head=None, expect_count=None):
    """Verify each record and the hash chain linking them.

    WC-RT-54: a hash chain detects reordering and deletion in the MIDDLE. It
    cannot detect truncation of its own tail, because a prefix of a valid
    chain is a valid chain. The most valuable record to remove is the latest
    one. So the head digest and the record count have to be carried
    somewhere this file does not control, and passed back in here.

    Pass expect_head (the digest of the last record you last saw) and/or
    expect_count. Without them this function says so, rather than implying a
    guarantee it cannot give."""
    problems = []
    prev = GENESIS_PREV
    for i, rec in enumerate(records):
        for p in verify_record(rec):
            problems.append("record %d: %s" % (i, p))
        if rec.get("prev_record_digest") != prev:
            problems.append("record %d: broken chain (expected prev %s)" % (i, prev[:16]))
        prev = rec.get("record_digest")
    if expect_count is not None and len(records) != expect_count:
        problems.append("expected %d records, found %d: the ledger has been "
                        "truncated or extended" % (expect_count, len(records)))
    if expect_head is not None and prev != expect_head:
        problems.append("head digest is %s, expected %s: the tail has been "
                        "removed or rewritten" % ((prev or "none")[:16], expect_head[:16]))
    if expect_head is None and expect_count is None:
        problems.append("NOTE: no external head or count supplied, so tail "
                        "truncation is undetectable by construction. Record "
                        "head() somewhere this file cannot reach.")
    return problems


def head(records):
    """The digest to carry off-box. Checking a chain against nothing external
    proves only that it is internally consistent, which an adversary with a
    text editor can also arrange."""
    return records[-1]["record_digest"] if records else GENESIS_PREV


def append(path, rec):
    """Append to a JSONL ledger, linking to the current tail."""
    records = load(path)
    prev = records[-1]["record_digest"] if records else GENESIS_PREV
    rec = dict(rec)
    rec["prev_record_digest"] = prev
    rec["record_digest"] = record_digest(rec)
    # WC-RT-55: durable and atomic-per-line. A crash mid-write used to leave a
    # truncated JSON line, after which load() raised on every later call and
    # the ledger was unreadable rather than degraded.
    line = json.dumps(rec, sort_keys=True) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    return rec


def load(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def export_csv(records, path):
    """Flat export for finance/audit tooling."""
    import csv
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["proposal_id", "memo", "total_in", "required_k", "signers",
                    "delay_blocks", "journal_digest", "unvault_txid",
                    "settlement", "settlement_txid"])
        for r in records:
            a = r["authorization"]
            w.writerow([r["proposal_id"], r["memo"], a["total_in"],
                        a["tier_applied"]["required_k"],
                        ";".join(str(s["index"]) for s in a["signers"]),
                        a["tier_applied"]["delay_blocks"],
                        r["binding"]["journal_digest"],
                        r["outcome"]["unvault_txid"], r["outcome"]["settlement"],
                        r["outcome"]["settlement_txid"]])
    return path
