#!/usr/bin/env python3
"""Vectors for the v2 guest exerciser (prover host bin test_v2_guest).

    python3 -m wallet.v2.gen_guest_vectors <vectors.json>
    RISC0_DEV_MODE=1 PQ_V2_VECTORS=<vectors.json> \
        cargo run --release --bin test_v2_guest          (in prover/)

Every staging script pubkey here is computed by wallet/v2/scripts.py, and
the guest rebuilds its own and refuses any output that differs, so a case
that should pass only passes when the guest's Rust port and the Python agree
byte for byte. The exerciser makes throwaway ML-DSA keys in memory; nothing
here is a key. The veto seeds are fixed test values, never used for a vault.

Copyright (c) 2026 KiiLabs.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet import pqvault as pv  # noqa: E402
from wallet.v2 import binding as B  # noqa: E402
from wallet.v2 import scripts as S  # noqa: E402
from wallet.v2 import veto as V  # noqa: E402

KAS = pv.SOMPI_PER_KAS
TIERS = [B.Tier(10_000 * KAS, 2, 360), B.Tier(100_000 * KAS, 3, 4320),
         B.Tier(B.UNBOUNDED, 5, 17280)]
VETO_M = 2
SEEDS = [pv.sha256(b"test-only veto seed %d" % i) for i in range(3)]
ATTACKER_SEEDS = [pv.sha256(b"test-only other veto seed %d" % i) for i in range(3)]
TABLE_ID = pv.sha256(b"test-only veto table id")
COLD = pv.spk_to_bytes(0, bytes([0xAA, 0x20]) + b"\xc0" * 32 + bytes([0x87]))
OTHER_COLD = pv.spk_to_bytes(0, bytes([0xAA, 0x20]) + b"\xc1" * 32 + bytes([0x87]))
FEE_CAP = B.DEFAULT_STAGING_FEE_CAP
UNVAULT_CAP = B.DEFAULT_UNVAULT_FEE_CAP
UNVAULT_FEE = 100_000_000
TXID = bytes(range(32))
DEST_SPKS = [pv.spk_to_bytes(0, bytes([0xAA, 0x20]) + bytes([0xA0 + i]) * 32 + bytes([0x87]))
             for i in range(3)]


def dests_for(amount, completion_fee=1_000_000, unvault_fee=UNVAULT_FEE):
    """Three destinations taking all but completion_fee of the staged amount."""
    staged = amount - unvault_fee
    first = staged - completion_fee - 2 * (staged // 4)
    return list(zip(DEST_SPKS, [first, staged // 4, staged // 4]))


def staging_spk(amount, k, rows, dests, cold=COLD, cap=FEE_CAP, bound=True):
    delay = B.select_tier(TIERS, amount).delay_blocks
    sp = S.StagingParams(B.outputs_digest(dests), len(dests), delay, rows[k], VETO_M,
                         cold, veto_max_fee=cap if bound else None)
    return pv.spk_to_bytes(0, S.staging_address_spk(sp)[0])


def case(name, expect, amount, k, path_k, row_hashes, signers, cold=COLD, cap=FEE_CAP,
         unvault_cap=UNVAULT_CAP, unvault_fee=UNVAULT_FEE, completion_fee=1_000_000,
         staging_rows=None, staging_cold=None, staging_cap=None, bound=True):
    dests = dests_for(amount, completion_fee, unvault_fee)
    spk = staging_spk(amount, k, staging_rows or ROWS, dests, staging_cold or cold,
                      staging_cap or cap, bound)
    return {"name": name, "expect": expect, "amount": amount, "veto_index": k,
            "veto_hashes": [h.hex() for h in row_hashes],
            "veto_path": [x.hex() for x in V.path(ROWS, path_k)],
            "staging_spk": spk.hex(), "staged": amount - unvault_fee,
            "dests": [[d.hex(), a] for d, a in dests], "signers": signers,
            "policy_cold_spk": cold.hex(), "policy_staging_fee_cap": cap,
            "policy_unvault_fee_cap": unvault_cap}


ROWS = V.rows_from_seeds(SEEDS, TABLE_ID)
OTHER_ROWS = V.rows_from_seeds(ATTACKER_SEEDS, TABLE_ID)


def main():
    small, big = 5_000 * KAS, 500_000 * KAS
    cases = [
        case("bound staging at row 3, 2-of-5 for tier 0", "ok", small, 3, 3, ROWS[3], 2),
        case("row 1023, the last row", "ok", small, 1023, 1023, ROWS[1023], 2),
        case("top tier with 5 signatures", "ok", big, 7, 7, ROWS[7], 5),
        case("fees exactly at both caps", "ok", small, 5, 5, ROWS[5], 2,
             unvault_fee=UNVAULT_CAP, completion_fee=FEE_CAP),
        case("top tier with 2 signatures (tier enforcement)", "reject", big, 7, 7,
             ROWS[7], 2),
        case("legacy staging shape is never authorized", "reject", small, 3, 3, ROWS[3],
             2, bound=False),
        case("row 3 hashes with row 4's path", "reject", small, 3, 4, ROWS[3], 2),
        case("row 3 hashes claimed as row 4", "reject", small, 4, 3, ROWS[3], 2),
        case("a veto set of the quorum's own (WC-RT-67)", "reject", small, 3, 3,
             OTHER_ROWS[3], 2, staging_rows=OTHER_ROWS),
        case("a cold script of the quorum's own (WC-RT-67)", "reject", small, 3, 3,
             ROWS[3], 2, staging_cold=OTHER_COLD),
        case("a staging fee cap the policy did not set", "reject", small, 3, 3, ROWS[3],
             2, staging_cap=FEE_CAP * 2),
        case("unvault fee one sompi over its cap (S-2)", "reject", small, 3, 3, ROWS[3],
             2, unvault_fee=UNVAULT_CAP + 1),
        case("completion fee one sompi over its cap (S-6)", "reject", small, 3, 3,
             ROWS[3], 2, completion_fee=FEE_CAP + 1),
        case("policy staging fee cap below the floor", "reject", small, 3, 3, ROWS[3],
             2, cap=B.MIN_STAGING_FEE_CAP - 1),
        case("policy unvault fee cap below the floor", "reject", small, 3, 3, ROWS[3],
             2, unvault_cap=B.MIN_UNVAULT_FEE_CAP - 1),
        case("non-standard cold script", "reject", small, 3, 3, ROWS[3], 2,
             cold=pv.spk_to_bytes(0, b"\x51")),
    ]
    # Fixed pk hashes for the policy-hash cross-check: Python here, the
    # exerciser's Rust there, and the guest's (through the journal) all agree.
    fixed_pk = sorted(pv.sha256(bytes([i])) for i in range(5))
    out = {
        "tiers": [list(t.as_tuple()) for t in TIERS],
        "veto_n": len(SEEDS), "veto_m": VETO_M, "veto_root": V.root(ROWS).hex(),
        "table_id": TABLE_ID.hex(), "txid": TXID.hex(), "index": 3,
        "valid_from": 470_000_100, "valid_until": 470_009_000,
        "context": B.context_digest("PROP-2026-0042", "Q3 supplier batch").hex(),
        "fixed_pk_hashes": [h.hex() for h in fixed_pk],
        "fixed_policy_hash": B.policy_hash_v3(TIERS, fixed_pk, B.StagingPolicy(
            len(SEEDS), VETO_M, TABLE_ID, V.root(ROWS), COLD, UNVAULT_CAP,
            FEE_CAP)).hex(),
        "fixed_policy_cold_spk": COLD.hex(),
        "fixed_policy_unvault_fee_cap": UNVAULT_CAP,
        "fixed_policy_staging_fee_cap": FEE_CAP,
        "cases": cases,
    }
    path = sys.argv[1] if len(sys.argv) > 1 else "v2_guest_vectors.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=1)
    print("wrote %s (%d cases)" % (path, len(cases)))


if __name__ == "__main__":
    main()
