#!/usr/bin/env python3
"""Modelled numbers for FINDINGS.md: script-unit spread and worst case, and
the key-reuse forgery work. Everything here is MODELLED: it runs the Python
engine model (wots_script.Engine), whose script-unit count the real v2.1.0
engine reproduces to the unit in wots_conformance.rs W1/M1.

    python3 spikes/wots/model.py [samples]

Copyright (c) 2026 KiiLabs.
"""
import math
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import gen_wots_fixture as g        # noqa: E402
import lmots                        # noqa: E402
import wots_script as ws            # noqa: E402


def max_steps_per_signer():
    """The most chain steps one valid signature can need: over every possible
    message-digit sum, (960 - sum) message steps plus the checksum chains'
    steps. Attained when every message digit is 0."""
    best = 0
    for total in range(lmots.MSG_DIGITS * lmots.MAX_DIGIT + 1):
        ck = lmots.u16(total << lmots.LS)
        steps = total + sum(lmots.MAX_DIGIT - lmots.coef(ck, k)
                            for k in range(lmots.P - lmots.MSG_DIGITS))
        best = max(best, steps)
    return best


def sample_spend(hash_name, k, n, signing):
    keys = [lmots.OneTimeKey(hash_name) for _ in range(n)]
    pol = ws.Policy(hash_name, k, [(x.ident, x.key) for x in keys],
                    bytes(32), g.RECOVERY_LOCK_TIME)
    redeem = ws.redeem_script(pol)
    m = pol.message(g.TXID, g.OUTPOINT_INDEX, g.INPUT_AMOUNT, g.OUTS)
    entries, steps = [], 0
    for s in signing:
        c, ys = keys[s].sign(m)
        a = lmots.signature_digits(hash_name, keys[s].ident, m, c)
        steps += sum(lmots.MAX_DIGIT - d for d in a)
        entries.append((s, c, ys))
    e = ws.run_p2sh(g.ctx(), redeem, ws.unlock_script(redeem, entries))
    return e.units, steps


def fit(xs, ys):
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    return slope, my - slope * mx


def units_report(samples):
    worst_steps = max_steps_per_signer()
    print("Script units over %d fresh-key spends per policy (modelled)" % samples)
    print("max chain steps one signature can need: %d (all message digits 0)" % worst_steps)
    print("%-16s %8s %8s %8s %9s %9s %9s %6s"
          % ("policy", "min", "median", "max", "per-step", "worst", "worstCBU", "maxres"))
    for h in lmots.HASHES:
        for k, n, signing in ((1, 3, [1]), (2, 3, [0, 2])):
            runs = [sample_spend(h, k, n, signing) for _ in range(samples)]
            units = [u for u, _ in runs]
            steps = [s for _, s in runs]
            slope, icept = fit(steps, units)
            resid = max(abs(u - (icept + slope * s)) for u, s in runs)
            worst = icept + slope * worst_steps * k + resid
            print("%-16s %8d %8d %8d %9.1f %9d %9d %6.0f"
                  % ("%s K=%d" % (h, k), min(units), statistics.median(units), max(units),
                     slope, worst, ws.covering_budget(math.ceil(worst)), resid))


def lms_report():
    """What an LMS tree per slot adds per signer, exactly: the tree climb run
    in the engine model on a consistent random path, plus the leaf-index copy,
    plus 2 units per extra redeem byte for the P2SH hash, and the witness."""
    print()
    print("LMS layer cost per signer (modelled exactly from the engine model)")
    print("%-8s %6s %8s %12s %10s %10s %10s"
          % ("hash", "height", "leaves", "climb units", "redeem +B", "units +", "witness +B"))
    for h in lmots.HASHES:
        bare = ws.Policy(h, 1, [(bytes(16), bytes(32))], bytes(32), 0)
        for height in (5, 10, 15):
            lms = ws.Policy(h, 1, [(bytes(16), bytes(32))], bytes(32), 0, height)
            ident, kc, q = os.urandom(16), os.urandom(32), (1 << height) - 1
            path = [os.urandom(32) for _ in range(height)]
            root = lmots.lms_root_from_path(h, ident, height, q, kc, path)
            e = ws.Engine(None)
            e.main = [b"".join(path), root, ident + lmots.u32(q), kc]
            e.execute(ws._lms_climb(height, ws.HASH_OP[h]))
            assert e.main == []
            extra = len(ws.signer_block(lms)) - len(ws.signer_block(bare))
            witness = len(ws.push(b"".join(path))) + len(ws.push(lmots.u32(q)))
            print("%-8s %6d %8d %12d %10d %10d %10d"
                  % (h, height, 1 << height, e.units, extra, e.units + 20 + 2 * extra, witness))


def reuse_report(samples):
    print()
    print("Key reuse: work to forge one slot from r leaked signatures (modelled, random oracle)")
    print("log2(1/p) per grinding trial, p exact per sample; one trial = one hash of Q")
    print("%3s %8s %8s %8s %8s %8s %10s %10s"
          % ("r", "min", "p01", "p10", "median", "p90", "P(<=2^40)", "P(<=2^64)"))
    for r in (1, 2, 3, 4, 8):
        works = []
        for _ in range(samples):
            floor = lmots.reuse_floor([lmots.digits(os.urandom(32)) for _ in range(r)])
            p = lmots.reuse_success_probability(floor)
            works.append(math.inf if p == 0 else -math.log2(p))
        works.sort()
        q = lambda f: works[min(len(works) - 1, int(f * len(works)))]
        print("%3d %8.1f %8.1f %8.1f %8.1f %8.1f %10.4f %10.4f"
              % (r, works[0], q(0.01), q(0.10), q(0.5), q(0.9),
                 sum(w <= 40 for w in works) / len(works),
                 sum(w <= 64 for w in works) / len(works)))


def main(argv):
    n = int(argv[1]) if len(argv) > 1 else 100
    units_report(n)
    lms_report()
    reuse_report(20 * n)


if __name__ == "__main__":
    main(sys.argv)
