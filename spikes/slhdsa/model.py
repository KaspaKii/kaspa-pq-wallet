#!/usr/bin/env python3
"""Modelled numbers for FINDINGS.md: script-unit spread and worst case, where
the redeem bytes go, and the size limits for K = 4. Everything here is
MODELLED: it runs the Python engine model (slh_script.Engine), whose
script-unit count the real v2.1.0 engine reproduces to the unit in
slh_conformance.rs S1, A1 and M1.

    python3 spikes/slhdsa/model.py [samples]

Copyright (c) 2026 KiiLabs.
"""
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, ROOT, os.path.join(ROOT, "spikes", "wots")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import slhdsa as sd                 # noqa: E402
import slh_script as ss             # noqa: E402
import gen_slh_fixture as gf        # noqa: E402
from wallet import pqvault as pv    # noqa: E402

P = ss.P
WORST_STEPS = P.d * 510             # FIPS 205 alg. 8 maximum per layer, see estimate.py


def fake_pks(n):
    return [os.urandom(2 * P.n) for _ in range(n)]


def chain_steps(pk, m_prime, sig):
    """Executed WOTS+ chain steps for this signature: the sum over the 7
    layers of (15 - digit) for the 35 digits (reference arithmetic)."""
    pk_seed, pk_root = pk[:P.n], pk[P.n:]
    s = sd.Signature.from_bytes(P, sig)
    hs = sd.Hasher(P, pk_seed)
    md, idx_tree, idx_leaf = sd.split_digest(P, sd.h_msg(P, s.r, pk_seed, pk_root, m_prime))
    adrs = sd.Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(sd.FORS_TREE)
    adrs.set_keypair(idx_leaf)
    node = sd.fors_pk_from_sig(hs, s.fors, md, adrs)
    steps = 0
    adrs = sd.Adrs()
    for j in range(P.d):
        if j:
            idx_leaf = idx_tree % (1 << P.hp)
            idx_tree >>= P.hp
        steps += sum(P.w - 1 - a for a in sd.wots_digits(P, node))
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        wsig, auth = s.ht[j]
        node = sd.xmss_pk_from_sig(hs, idx_leaf, wsig, auth, node, adrs)
    return steps


def units_until_fail(redeem, unlock):
    """Script units up to the point a random witness fails: the final
    PK.root comparison, after the whole verification has run, so the count
    equals a valid spend's with the same digits."""
    spk, _ = pv.p2sh_script_public_key(redeem)
    e = ss.Engine(gf.ctx())
    e.execute(unlock, push_only=True)
    saved = list(e.main)
    e.execute(spk)
    e.pop()
    e.main = saved
    try:
        e.execute(e.pop())
    except ss.ScriptError as err:
        if "equalverify" not in str(err):
            raise
        return e.units
    raise RuntimeError("a random witness verified")


def fit(xs, ys):
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
    return slope, my - slope * mx


def journal_units():
    """Units of the vault's fixed prefix (journal, M', alt set-up), net of
    its own P2SH hash."""
    pol = ss.Policy(1, fake_pks(3), bytes(32), gf.RECOVERY_LOCK_TIME)
    s = bytearray(pv.journal_reconstruction_fragment(pol.jp))
    s += ss.push(b"\x00\x00") + bytes([ss.ws.OP_SWAP, ss.ws.OP_CAT])
    s += bytes([ss.ws.OP_1NEGATE, ss.ws.OP_TOALTSTACK, ss.ws.OP_TOALTSTACK])
    s += bytes([ss.ws.OP_1])
    redeem = bytes(s)
    e = ss.run_p2sh(gf.ctx(), redeem, ss.push(redeem))
    return e.units - (2 * len(redeem) + 33)


def units_report(samples):
    pol = ss.Policy(1, fake_pks(3), bytes(32), gf.RECOVERY_LOCK_TIME)
    redeem = ss.redeem_script(pol)
    mp = sd.pure_message(pol.message(gf.TXID, gf.OUTPOINT_INDEX, gf.INPUT_AMOUNT, gf.OUTS))
    xs, ys = [], []
    for _ in range(samples):
        sig = os.urandom(P.sig_bytes)
        xs.append(chain_steps(pol.pks[1], mp, sig))
        ys.append(units_until_fail(redeem, ss.unlock_script(redeem, [(1, sig)])))
    slope, icept = fit(xs, ys)
    resid = max(abs(y - (icept + slope * x)) for x, y in zip(xs, ys))
    fixed1 = 2 * len(redeem) + 33 + journal_units()
    signer_icept = icept - fixed1
    print("Script units over %d random-witness runs, 1-of-3 vault (modelled)" % samples)
    print("chain steps per signature: min %d median %d max %d; most possible %d"
          % (min(xs), statistics.median(xs), max(xs), WORST_STEPS))
    print("units: min %d median %d max %d; %.1f per executed step; largest fit residual %.0f"
          % (min(ys), statistics.median(ys), max(ys), slope, resid))
    print("per-signer units = %.0f + %.1f x steps; vault fixed part (P2SH hash, journal) = %d"
          % (signer_icept, slope, fixed1))
    print()
    print("%-8s %8s %10s %10s %6s %10s %9s %8s" % ("policy", "redeem", "median", "worst", "CBU",
                                                   "compute@W", "transient", "%c@W"))
    med_steps = statistics.median(xs)
    for k in (1, 2, 3):
        pk = ss.Policy(k, fake_pks(3), bytes(32), gf.RECOVERY_LOCK_TIME)
        rk = ss.redeem_script(pk)
        unlock_len = len(ss.push(rk)) + 1 + k * (signer_witness_bytes() + 1)
        fixed = 2 * len(rk) + 33 + journal_units()
        med = fixed + k * (signer_icept + slope * med_steps)
        worst = fixed + k * (signer_icept + slope * WORST_STEPS + resid)
        cbu = ss.covering_budget(int(worst + 0.999))
        m = pv.transaction_masses(1, [(unlock_len, 35, gf.INPUT_AMOUNT)],
                                  [(len(o[1]), o[2]) for o in gf.OUTS], budget_units=cbu)
        print("%-8s %8d %10d %10d %6d %10d %9d %7.1f%%"
              % ("%d-of-3" % k, len(rk), med, worst, cbu, m["compute"], m["transient"],
                 100.0 * m["compute"] / pv.BLOCK_COMPUTE_LIMIT))
    return slope, signer_icept, resid


def signer_witness_bytes():
    sig = os.urandom(P.sig_bytes)
    return sum(len(ss.push(d)) for _, d in ss.signer_items(sig))


def bytes_report():
    """Redeem bytes per signer by phase, measured by wrapping the generator's
    phase functions."""
    counts = {}
    phases = ["_fors", "_wots_layer", "_xmss_climb", "_layer_address"]
    orig = {name: getattr(ss, name) for name in phases}

    def wrap(name):
        def f(a, *args):
            before = len(a.code)
            r = orig[name](a, *args)
            counts[name] = counts.get(name, 0) + len(a.code) - before
            return r
        return f

    for name in phases:
        setattr(ss, name, wrap(name))
    try:
        a = ss.Asm(ss._initial_stack(1), ["prev", "M'"])
        ss.signer_block(a, ss.Policy(1, fake_pks(3), bytes(32), gf.RECOVERY_LOCK_TIME), 0)
    finally:
        for name in phases:
            setattr(ss, name, orig[name])
    total = len(a.code)
    print()
    print("Redeem bytes per signer, 1-of-3 (modelled, exact for this generator)")
    rows = [("WOTS+ chains, T_len (7 layers)", counts["_wots_layer"]),
            ("XMSS climbs (7 x 9 levels)", counts["_xmss_climb"]),
            ("FORS (14 trees, 12 levels, T_k)", counts["_fors"]),
            ("layer addresses (layers 1-6)", counts["_layer_address"])]
    rows.append(("slot, table, H_msg, digest split", total - sum(c for _, c in rows)))
    for label, c in rows:
        print("  %-36s %7d B  %5.1f%%" % (label, c, 100.0 * c / total))
    print("  %-36s %7d B" % ("signer block", total))
    per_chain = counts["_wots_layer"] / (P.d * P.len)
    print("  %.1f B per WOTS+ chain incl. digit and T_len share; 15 B per conditional step"
          % per_chain)
    print("  witness per signer: %d B in %d items" % (signer_witness_bytes(), len(ss.item_names()) + 1))
    return total


def limits_report():
    print()
    print("K = 4 (modelled): sizes and stack against the v2.1.0 limits")
    for k, n in ((3, 3), (4, 4)):
        pol = ss.Policy(k, fake_pks(n), bytes(32), gf.RECOVERY_LOCK_TIME)
        redeem = ss.redeem_script(pol)
        _, peak = ss.slh_path(pol)
        unlock_len = len(ss.push(redeem)) + 1 + k * (signer_witness_bytes() + 1)
        size = pv.estimated_serialized_size(1, [unlock_len], [34, 35])
        print("  %d-of-%d: redeem %d B, unlock %d B (cap 250,000), transient %d (limit 1,000,000), "
              "stack peak %d (limit 244), items at push %d"
              % (k, n, len(redeem), unlock_len, 4 * size, peak,
                 k * (len(ss.item_names()) + 1) + 2))


def decomposition_check(slope, signer_icept):
    """The per-signer formula against a real 2-of-3 spend in the model."""
    keys = [sd.SigningKey() for _ in range(3)]
    pol = ss.Policy(2, [k.pk for k in keys], bytes(32), gf.RECOVERY_LOCK_TIME)
    redeem = ss.redeem_script(pol)
    m = pol.message(gf.TXID, gf.OUTPOINT_INDEX, gf.INPUT_AMOUNT, gf.OUTS)
    sigs = [(s, keys[s].sign(m)) for s in (0, 2)]
    for k in keys:
        k.drop_secrets()
    units = ss.run_p2sh(gf.ctx(), redeem, ss.unlock_script(redeem, sigs)).units
    steps = [chain_steps(pol.pks[s], sd.pure_message(m), sig) for s, sig in sigs]
    pred = 2 * len(redeem) + 33 + journal_units() + sum(signer_icept + slope * x for x in steps)
    print("  check: a signed 2-of-3 spend used %d units; the formula predicts %.0f (%+.0f)"
          % (units, pred, units - pred))


def differential_report(samples):
    """Random, invalid signatures: the script, compared with the reference's
    computed root instead of PK.root, must accept every one."""
    ok = 0
    for _ in range(samples):
        pk, mp, sig, root = gf.random_probe()
        redeem = ss.differential_probe_redeem(pk, mp, root)
        try:
            ss.run_p2sh(gf.ctx(), redeem, ss.unlock_script(redeem, [(0, sig)], selector=None))
            ok += 1
        except ss.ScriptError:
            pass
    print("  differential: script root == reference root on %d of %d random signatures" % (ok, samples))


def main(argv):
    samples = int(argv[1]) if len(argv) > 1 else 100
    slope, signer_icept, _ = units_report(samples)
    decomposition_check(slope, signer_icept)
    differential_report(samples)
    bytes_report()
    limits_report()


if __name__ == "__main__":
    main(sys.argv)
