#!/usr/bin/env python3
"""v2 binding: tiered policy commitment and the 226-byte journal preimage.

Spec: docs/V2-ARCHITECTURE.md. Differences from v1:
  - variable-length, length-prefixed input and output lists (batch payments,
    multi-input consolidation) while staying injective
  - policy commits a TIER TABLE (amount thresholds -> required K + delay),
    enforced by the guest so a compromised coordinator cannot under-tier
  - a validity window (valid_from enforced on-chain, valid_until bound and
    off-chain enforced: see the spec for the honest scope)
  - a context digest carrying proposal id + memo, for the audit trail

Injectivity: every variable-length component is hashed to 32 bytes before
concatenation, and every list is length-prefixed before hashing, so neither
field boundaries nor list boundaries can be shifted.

Copyright (c) 2026 KiiLabs.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from wallet.pqvault import sha256, scriptnum_encode, spk_to_bytes  # noqa: E402

JOURNAL_VERSION_V2 = 0x02
SCHEME_MLDSA44 = 0x01
POLICY_TYPE_TIERED = 0x03
MAX_POLICY_KEYS = 16
MAX_TIERS = 8
JOURNAL_LEN_V2 = 226

# Sentinel for the top tier's threshold: "no upper bound".
UNBOUNDED = (1 << 63) - 1


class Tier(object):
    """One rung of the policy ladder: any spend whose input amount is <=
    max_amount requires `k` signatures and `delay_blocks` of staging delay."""

    def __init__(self, max_amount, k, delay_blocks):
        if max_amount <= 0 or k < 1 or delay_blocks < 0:
            raise ValueError("bad tier parameters")
        self.max_amount = int(max_amount)
        self.k = int(k)
        self.delay_blocks = int(delay_blocks)

    def as_tuple(self):
        return (self.max_amount, self.k, self.delay_blocks)

    def __repr__(self):
        return "Tier(max=%d, k=%d, delay=%d)" % self.as_tuple()


def validate_tiers(tiers, n):
    """Tiers must be non-empty, ascending by threshold, with non-decreasing K
    and delay (a larger spend can never be easier to authorize or faster to
    settle), every K <= N, and the last tier unbounded."""
    if not tiers or len(tiers) > MAX_TIERS:
        raise ValueError("need 1..%d tiers" % MAX_TIERS)
    prev_amount = 0
    prev_k = 0
    prev_delay = -1
    for t in tiers:
        if t.max_amount <= prev_amount:
            raise ValueError("tier thresholds must strictly ascend")
        if t.k < prev_k:
            raise ValueError("tier K must not decrease as amounts rise")
        if t.delay_blocks < prev_delay:
            raise ValueError("tier delay must not decrease as amounts rise")
        if t.k > n:
            raise ValueError("tier K=%d exceeds N=%d" % (t.k, n))
        prev_amount, prev_k, prev_delay = t.max_amount, t.k, t.delay_blocks
    if tiers[-1].max_amount != UNBOUNDED:
        raise ValueError("the highest tier must be unbounded (max_amount=UNBOUNDED)")
    return True


def select_tier(tiers, amount):
    """The tier governing `amount`. Selection is by INPUT amount (the whole
    value leaving the vault): conservative by construction."""
    for t in tiers:
        if amount <= t.max_amount:
            return t
    raise ValueError("no tier covers amount %d (missing unbounded tier)" % amount)


POLICY_VERSION_V2 = 0x02        # bumped: the v1 tier encoding was ambiguous


def policy_hash_v2(tiers, pk_hashes):
    """SHA256( 0x03 || 0x02 || N || tier_count || per-tier(max u64 BE || K ||
               delay u64 BE) || pk_hash_0 .. pk_hash_{N-1} ), keys sorted and
    unique. Every field is FIXED WIDTH.

    WC-RT-42 (CRITICAL, found 5 Aug by adversarial review): this used to
    concatenate three variable-length ScriptNum fields per tier with no length
    prefix. Since the tier region has a fixed total length, the same bytes
    re-split into a DIFFERENT, fully valid ladder that hashes identically and
    passes every validation check, in the guest as well as here. On the
    ladder this project shipped, an alternate parse made the K=5 top tier
    unreachable, so three of five keyholders could authorize an arbitrarily
    large spend; on some plausible ladders it collapses to one signer. A scan
    of 17,640 realistic two-tier ladders found 25.6% admit such a reparse.

    The lesson is not "add a length prefix". It is that this file's own
    docstring already promised injectivity for the journal ("every
    variable-length component is hashed to 32 bytes before concatenation") and
    the policy hash quietly did not follow its own rule. Three independent
    implementations agreeing did not catch it, because all three implemented
    the same ambiguous spec.

    A version byte is included so a future format change is a different hash
    by construction rather than by luck."""
    return sha256(_policy_buf(tiers, pk_hashes, POLICY_VERSION_V2))


def _policy_buf(tiers, pk_hashes, version):
    n = len(pk_hashes)
    if not (1 <= n <= MAX_POLICY_KEYS):
        raise ValueError("need 1 <= N <= %d" % MAX_POLICY_KEYS)
    if any(len(h) != 32 for h in pk_hashes):
        raise ValueError("pk hashes must be 32 bytes")
    if sorted(pk_hashes) != list(pk_hashes) or len(set(pk_hashes)) != n:
        raise ValueError("pk hashes must be sorted and unique")
    validate_tiers(tiers, n)
    buf = bytearray([POLICY_TYPE_TIERED, version, n, len(tiers)])
    for t in tiers:
        if not 0 <= t.max_amount < (1 << 64):
            raise ValueError("tier max out of range")
        if not 0 <= t.delay_blocks < (1 << 64):
            raise ValueError("tier delay out of range")
        buf += t.max_amount.to_bytes(8, "big")
        buf.append(t.k)
        buf += t.delay_blocks.to_bytes(8, "big")
    buf += b"".join(pk_hashes)
    return bytes(buf)


POLICY_VERSION_V3 = 0x03        # 30 Oct: the policy also commits the staging rules

# Fee caps the v3 policy commits (WC-RT-66, red team S-2 and S-6). A party
# holding K signing keys chooses every amount in an unvault, so without a cap
# it could leave the storage-mass minimum in staging and the rest as fee,
# skipping the delay and the veto entirely, or set up a COMPLETE whose fee
# pays miners to censor vetoes. The unvault is a ~474k-gram transaction with
# a minimum relay fee near 0.47 KAS, so its cap is larger; VETO and COMPLETE
# are a few thousand grams.
DEFAULT_UNVAULT_FEE_CAP = 1_000_000_000        # 10 KAS
MIN_UNVAULT_FEE_CAP = 100_000_000              # 1 KAS
MAX_UNVAULT_FEE_CAP = 10_000_000_000           # 100 KAS
DEFAULT_STAGING_FEE_CAP = 100_000_000          # 1 KAS
MIN_STAGING_FEE_CAP = 10_000_000               # 0.1 KAS
MAX_STAGING_FEE_CAP = 1_000_000_000            # 10 KAS


class StagingPolicy(object):
    """What a v3 policy commits about staging, beside the tiers and keys.

      veto_n, veto_m      the veto quorum
      table_id            32 random bytes naming this vault's veto table, so a
                          seed reused elsewhere yields unrelated secrets (S-7)
      veto_root           root of the per-staging veto table (wallet/v2/veto.py)
      cold_spk            where a veto pays (version-prefixed)
      unvault_fee_cap     most an unvault may leave as fee
      staging_fee_cap     most a VETO or COMPLETE may leave as fee

    Checks here are structural, so a recorded policy always re-derives.
    check_new_staging_policy holds the creation-time bounds."""

    def __init__(self, veto_n, veto_m, table_id, veto_root, cold_spk,
                 unvault_fee_cap, staging_fee_cap):
        from wallet.v2.veto import MAX_VETOERS
        if not 1 <= veto_m <= veto_n <= MAX_VETOERS:
            raise ValueError("need 1 <= veto M <= veto N <= %d" % MAX_VETOERS)
        if len(table_id) != 32 or len(veto_root) != 32:
            raise ValueError("table_id and veto_root are 32 bytes")
        if len(cold_spk) < 3:
            raise ValueError("cold_spk must be spk_to_bytes(version, script)")
        for cap in (unvault_fee_cap, staging_fee_cap):
            if not 1 <= cap < (1 << 62):
                raise ValueError("fee cap %d out of range" % cap)
        self.veto_n, self.veto_m = int(veto_n), int(veto_m)
        self.table_id, self.veto_root = bytes(table_id), bytes(veto_root)
        self.cold_spk = bytes(cold_spk)
        self.unvault_fee_cap = int(unvault_fee_cap)
        self.staging_fee_cap = int(staging_fee_cap)

    def encode(self):
        return (bytes([self.veto_n, self.veto_m]) + self.table_id + self.veto_root
                + sha256(self.cold_spk) + self.unvault_fee_cap.to_bytes(8, "big")
                + self.staging_fee_cap.to_bytes(8, "big"))


def check_new_staging_policy(sp, allow_bare_key=False):
    """Creation-time policy for a v3 vault. The v2 guest enforces the same
    bounds and the standard-output rule on every unvault.

    - cold must be a standard output, or no veto ever relays
    - a bare-key cold is refused unless allowed: every unvault now publishes
      the staging script, and with it that key, years before a veto pays it
    - both fee caps inside their bounds"""
    from wallet.pqvault import spk_class
    cls = spk_class(sp.cold_spk)
    if cls is None:
        raise ValueError("cold must be a standard version-0 P2PK or P2SH output")
    if cls != "p2sh" and not allow_bare_key:
        raise ValueError("cold is a bare public key; use a P2SH cold, or allow it "
                         "explicitly for a rehearsal")
    if not MIN_UNVAULT_FEE_CAP <= sp.unvault_fee_cap <= MAX_UNVAULT_FEE_CAP:
        raise ValueError("unvault fee cap %d outside %d..%d sompi"
                         % (sp.unvault_fee_cap, MIN_UNVAULT_FEE_CAP, MAX_UNVAULT_FEE_CAP))
    if not MIN_STAGING_FEE_CAP <= sp.staging_fee_cap <= MAX_STAGING_FEE_CAP:
        raise ValueError("staging fee cap %d outside %d..%d sompi"
                         % (sp.staging_fee_cap, MIN_STAGING_FEE_CAP, MAX_STAGING_FEE_CAP))
    return cls


def policy_hash_v3(tiers, pk_hashes, staging_policy):
    """SHA256( policy_hash_v2's fields with version 0x03 || veto_n || veto_m
               || table_id(32) || veto_root(32) || SHA256(cold_spk)
               || unvault_fee_cap u64 BE || staging_fee_cap u64 BE )

    WC-RT-67. The v2 guest used to take the veto set and the cold script as
    declared inputs, so whoever held K signing keys could unvault into a
    staging script with a veto set and a cold script of their own, and the
    real vetoers could not act during the delay that exists to stop exactly
    that. Committing them here, where the guest recomputes the hash, makes the
    receipt attest them, and the fee caps with them. veto_root commits a table
    of per-staging veto hashes, so a veto at one staging reveals nothing usable
    at another. Every field after the keys is fixed width, so given N and the
    tier count the layout is injective, as WC-RT-42 requires."""
    return sha256(_policy_buf(tiers, pk_hashes, POLICY_VERSION_V3)
                  + staging_policy.encode())


def inputs_digest(inputs):
    """SHA256( SN(count) || for each: txid(32) || SHA256(SN(index)) || SHA256(SN(amount)) ).
    `inputs` is [(txid_bytes32, index, amount)]."""
    if not inputs:
        raise ValueError("at least one input required")
    buf = scriptnum_encode(len(inputs))
    for txid, index, amount in inputs:
        if len(txid) != 32:
            raise ValueError("txid must be 32 bytes")
        buf += txid + sha256(scriptnum_encode(index)) + sha256(scriptnum_encode(amount))
    return sha256(buf)


def outputs_digest(outputs):
    """SHA256( SN(count) || for each: SHA256(spk_bytes) || SHA256(SN(amount)) ).
    `outputs` is [(spk_bytes, amount)] where spk_bytes = spk_to_bytes(ver, script)."""
    if not outputs:
        raise ValueError("at least one output required")
    buf = scriptnum_encode(len(outputs))
    for spk, amount in outputs:
        buf += sha256(spk) + sha256(scriptnum_encode(amount))
    return sha256(buf)


def context_digest(proposal_id, memo):
    """Audit-trail commitment: the proposal's identity and human memo are
    bound into the authorization, so the signed record is self-describing."""
    pid = proposal_id.encode() if isinstance(proposal_id, str) else proposal_id
    m = memo.encode() if isinstance(memo, str) else memo
    return sha256(sha256(pid) + sha256(m))


def journal_preimage_v2(policy_hash, inputs, total_in, outputs,
                        valid_from_daa, valid_until_daa,
                        proposal_id, memo, scheme=SCHEME_MLDSA44):
    """The 226-byte v2 binding preimage (see docs/V2-ARCHITECTURE.md)."""
    if len(policy_hash) != 32:
        raise ValueError("policy_hash must be 32 bytes")
    if valid_until_daa <= valid_from_daa:
        raise ValueError("valid_until must be after valid_from")
    total_out = sum(a for _, a in outputs)
    if total_out >= total_in:
        raise ValueError("outputs must leave a positive fee")
    pre = (bytes([JOURNAL_VERSION_V2, scheme])
           + policy_hash
           + inputs_digest(inputs)
           + sha256(scriptnum_encode(total_in))
           + outputs_digest(outputs)
           + sha256(scriptnum_encode(valid_from_daa))
           + sha256(scriptnum_encode(valid_until_daa))
           + context_digest(proposal_id, memo))
    assert len(pre) == JOURNAL_LEN_V2, len(pre)
    return pre


def journal_digest_v2(preimage):
    return sha256(preimage)


def required_k_for(tiers, total_in):
    """What the guest enforces: the quorum size this spend's amount demands."""
    return select_tier(tiers, total_in).k


def required_delay_for(tiers, total_in):
    return select_tier(tiers, total_in).delay_blocks
