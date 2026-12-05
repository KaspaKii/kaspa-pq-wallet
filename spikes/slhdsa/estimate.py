#!/usr/bin/env python3
"""Pre-build arithmetic model (step 1 of the spike, written before any script
existed): can a K-of-N vault verify SLH-DSA-SHA2-128s (FIPS 205) in Kaspa
script, and at what cost? Every number printed here is MODELLED. The per-step
byte and unit costs come from the opcode sequences planned for slh_script.py,
priced with the v2.1.0 rules the WOTS spike measured (spikes/wots/FINDINGS.md
section 3): literal pushes free, computed pushes their length, OpSHA256 one
unit per input byte, P2SH redeem hashing two units per byte.

    python3 spikes/slhdsa/estimate.py

Kept unchanged after the build so FINDINGS.md can set it against what the
engine measured.

Copyright (c) 2026 KiiLabs.
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from wallet import pqvault as pv     # noqa: E402

# SLH-DSA-SHA2-128s (FIPS 205 table 2).
N, H, D, HP, A, K_FORS, LGW = 16, 63, 7, 9, 12, 14, 4
W = 1 << LGW
LEN1, LEN2 = 32, 3
LEN = LEN1 + LEN2
SIG_BYTES = (1 + K_FORS * (1 + A) + H + D * LEN) * N          # 7,856

# Planned script costs, (bytes, units). Units for a hash step: build the
# 102-byte preimage (85 + 86 + 102 pushed), hash it (102 + 32), truncate (16).
STEP_BYTES, STEP0_BYTES = 15, 16
STEP_UNITS_RUN, STEP_UNITS_SKIP = 425, 1
CHAIN_SETUP = (27, 317)          # digit, base || chain address, y_i cut, park
TLEN = (124, 5_000)              # P_pk, balanced concat of 35 ends, T_len
XMSS_LEVEL = (42, 660)           # auth cut, order bit, index bytes, H
LAYER_SETUP = (80, 700)          # tree address bytes, keypair, three prefixes
FORS_INDEX = (14, 60)            # one 12-bit index out of md
FORS_LEAF = (41, 650)
FORS_LEVEL = (46, 720)
FORS_TK = (60, 1_400)
SIGNER_FIXED = (360, 1_000)      # slot, table cut, H_msg, idx_tree number
VAULT_FIXED_BYTES = 69 + 43 + 12  # journal, Path B, glue
SLOT_RECORD = 32                  # PK.seed || PK.root

# Witness: R, 14 FORS items (sk || auth), 7 x (5 WOTS items of 7 values, 1 auth).
WITNESS_ITEMS = 1 + K_FORS + D * (5 + 1)
WITNESS_BYTES = (1 + N) + K_FORS * (2 + 13 * N) + D * (5 * (2 + 7 * N) + (2 + HP * N)) + 1


def steps_per_layer(rng):
    """Executed chain steps in one WOTS+ verification: sum of (w-1-digit)
    over the 32 message digits and the 3 checksum digits (FIPS 205 alg. 8)."""
    msg = [rng.randrange(W) for _ in range(LEN1)]
    csum = sum(W - 1 - x for x in msg) << 4
    ck = [(csum >> 12) & 15, (csum >> 8) & 15, (csum >> 4) & 15]
    return sum(W - 1 - x for x in msg + ck)


def signer_cost(steps):
    chain_bytes = LEN * (CHAIN_SETUP[0] + STEP0_BYTES + 14 * STEP_BYTES)
    layer_bytes = chain_bytes + TLEN[0] + HP * XMSS_LEVEL[0] + LAYER_SETUP[0]
    fors_bytes = K_FORS * (FORS_INDEX[0] + FORS_LEAF[0] + A * FORS_LEVEL[0]) + FORS_TK[0]
    b = SIGNER_FIXED[0] + fors_bytes + D * layer_bytes
    skipped = D * LEN * (W - 1) - steps
    u = (steps * STEP_UNITS_RUN + skipped * STEP_UNITS_SKIP
         + D * (LEN * CHAIN_SETUP[1] + TLEN[1] + HP * XMSS_LEVEL[1] + LAYER_SETUP[1])
         + K_FORS * (FORS_INDEX[1] + FORS_LEAF[1] + A * FORS_LEVEL[1]) + FORS_TK[1]
         + SIGNER_FIXED[1])
    return b, u


def spend(k, n, steps):
    sb, su = signer_cost(steps / k)
    redeem = VAULT_FIXED_BYTES + n * SLOT_RECORD * k + k * sb
    push_redeem = 3 if redeem < 65_536 else 5
    unlock = k * WITNESS_BYTES + 1 + push_redeem + redeem
    units = k * su + 2 * redeem + 33
    cbu = -(-max(0, units - pv.FREE_SCRIPT_UNITS_PER_INPUT) // 10_000)
    m = pv.transaction_masses(1, [(int(unlock), 35, 10 * pv.SOMPI_PER_KAS)],
                              [(34, 3 * pv.SOMPI_PER_KAS), (35, 6 * pv.SOMPI_PER_KAS)],
                              budget_units=cbu)
    return redeem, unlock, units, cbu, m


def main():
    rng = random.Random(205)
    samples = sorted(steps_per_layer(rng) for _ in range(20_000))
    mean = sum(samples) / len(samples)
    worst = D * max_layer_steps()
    print("SLH-DSA-SHA2-128s pre-build model (MODELLED, arithmetic only)")
    print("signature %d B; hashes per verification: H_msg 2, FORS %d, WOTS chains ~%.0f, "
          "T_len %d, XMSS %d, T_k 1"
          % (SIG_BYTES, K_FORS * (1 + A), D * mean, D, D * HP))
    print("chain steps per WOTS layer: mean %.1f, p1 %d, p99 %d; worst per signature %d"
          % (mean, samples[len(samples) // 100], samples[-len(samples) // 100], worst))
    sb, su = signer_cost(D * mean)
    print("per signer: redeem %d B, witness %d B in %d items, units %d (mean digits)"
          % (sb, WITNESS_BYTES, WITNESS_ITEMS, su))
    print()
    print("%-8s %8s %8s %10s %5s %8s %9s %9s %10s %6s"
          % ("policy", "redeem", "unlock", "units", "CBU", "compute", "transient",
             "%block T", "sigscript", "stack"))
    for k in (1, 2, 3):
        redeem, unlock, units, cbu, m = spend(k, 3, k * D * mean)
        stack = k * WITNESS_ITEMS + 2
        print("%-8s %8d %8d %10d %5d %8d %9d %8.1f%% %10s %6d"
              % ("%d-of-3" % k, redeem, unlock, units, cbu, m["compute"], m["transient"],
                 100.0 * m["transient"] / pv.BLOCK_TRANSIENT_LIMIT,
                 "ok" if unlock <= 250_000 else "OVER", stack))
    print()
    print("reference points (measured): in-script LMS h=10 2-of-3 compute 39,252, transient 141,288;")
    print("zk Path A 2-of-3 compute 474,136, transient 893,664; block limits 500,000 / 1,000,000;")
    print("signature script cap 250,000 B; stack 244 items")


def max_layer_steps():
    """Most chain steps one WOTS+ verification can need: csum message steps
    plus the checksum chains' steps, over every possible csum."""
    best = 0
    for csum in range(LEN1 * (W - 1) + 1):
        c = csum << 4
        best = max(best, csum + sum(W - 1 - ((c >> s) & 15) for s in (12, 8, 4)))
    return best


if __name__ == "__main__":
    main()
