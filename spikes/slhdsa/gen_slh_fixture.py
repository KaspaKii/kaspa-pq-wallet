#!/usr/bin/env python3
"""Build the SLH-DSA spike cases and write the engine-conformance fixture.

    python3 spikes/slhdsa/gen_slh_fixture.py <rusty-kaspa>/crypto/txscript/tests

writes fixture_slh.rs and slh_fixture/*.bin there. Keys are generated fresh
in memory on every run (slhdsa.SigningKey, os.urandom) and dropped when the
process exits: the fixture holds public keys, signatures and transactions
only, never SK.seed or SK.prf. Every run therefore produces new signatures;
the tests assert outcomes and that the engine's script units equal this
model's prediction, not fixed numbers. The fixed vectors are NIST's public
ACVP sigVer cases (kat/).

Copyright (c) 2026 KiiLabs.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, ROOT, os.path.join(ROOT, "spikes", "wots")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import slhdsa as sd                     # noqa: E402
import slh_script as ss                 # noqa: E402
import gen_wots_fixture as gw           # noqa: E402  the WOTS spike's spend shape, reused
from wallet import pqvault as pv        # noqa: E402

P = ss.P
TXID, OTHER_TXID = gw.TXID, gw.OTHER_TXID
OUTPOINT_INDEX, INPUT_AMOUNT = gw.OUTPOINT_INDEX, gw.INPUT_AMOUNT
OUTS, OUTS_BUMP = gw.OUTS, gw.OUTS_BUMP
RECOVERY_LOCK_TIME = gw.RECOVERY_LOCK_TIME
KAT_FILE = os.path.join(HERE, "kat", "acvp-sha2-128s-sigver.json")

# (K, N, signing slots). 3-of-3 is the size edge: it is run and measured,
# and M1 reports how close it comes to the limits.
POLICIES = [(1, 3, [1]), (2, 3, [0, 2]), (3, 3, [0, 1, 2])]


def ctx(outputs=OUTS, txid=TXID, lock_time=0):
    return ss.TxContext(txid, OUTPOINT_INDEX, INPUT_AMOUNT, outputs, lock_time=lock_time)


class Case(object):
    pass


def _flip(b, at):
    b = bytearray(b)
    b[at] ^= 0x01
    return bytes(b)


def _field_offset(kind, idx=0):
    """Byte offset of a signature field (FIPS 205 figures 14 to 17)."""
    n = P.n
    if kind == "R":
        return 0
    if kind == "fors_auth":                       # tree idx, auth[3]
        return n + idx * (1 + P.a) * n + (1 + 3) * n
    if kind == "top_auth":                        # layer d-1, auth[0]
        return n + P.k * (1 + P.a) * n + (P.d - 1) * (P.len + P.hp) * n + P.len * n
    raise ValueError(kind)


def wrong_digit(pk, m, sig):
    """Layer 0, the first chain whose digit is below 15: replace its value
    with the next one, which anyone can compute from the valid signature. It
    claims a digit one higher; the checksum must stop it."""
    pk_seed, pk_root = pk[:P.n], pk[P.n:]
    s = sd.Signature.from_bytes(P, sig)
    mp = sd.pure_message(m)
    md, idx_tree, idx_leaf = sd.split_digest(P, sd.h_msg(P, s.r, pk_seed, pk_root, mp))
    hs = sd.Hasher(P, pk_seed)
    adrs = sd.Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(sd.FORS_TREE)
    adrs.set_keypair(idx_leaf)
    m0 = sd.fors_pk_from_sig(hs, s.fors, md, adrs)
    digits = sd.wots_digits(P, m0)
    i = next(i for i, a in enumerate(digits) if a < P.w - 1)
    adrs = sd.Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(sd.WOTS_HASH)
    adrs.set_keypair(idx_leaf)
    adrs.set_chain(i)
    wsig = list(s.ht[0][0])
    wsig[i] = sd.chain(hs, wsig[i], digits[i], 1, adrs)
    s.ht[0] = (wsig, s.ht[0][1])
    return s.to_bytes()


def truncated_unlock(redeem, entries):
    """The first signer's WOTS_0 item 0 one byte short."""
    s = bytearray()
    for v, (slot, sig) in reversed(list(enumerate(entries))):
        for name, data in ss.signer_items(sig):
            if v == 0 and name == "w0.0":
                data = data[:-1]
            s += ss.push(data)
        s += ss.ws.num(slot)
    s.append(ss.ws.OP_1)
    s += ss.push(redeem)
    return bytes(s)


def build_case(k, n, signing):
    keys = [sd.SigningKey() for _ in range(n)]
    recovery_preimage = os.urandom(32)
    pol = ss.Policy(k, [x.pk for x in keys], pv.sha256(recovery_preimage), RECOVERY_LOCK_TIME)
    redeem = ss.redeem_script(pol)
    m = pol.message(TXID, OUTPOINT_INDEX, INPUT_AMOUNT, OUTS)
    m_bump = pol.message(TXID, OUTPOINT_INDEX, INPUT_AMOUNT, OUTS_BUMP)

    def unlock(entries):
        return ss.unlock_script(redeem, entries)

    good = [(s, keys[s].sign(m)) for s in signing]
    # The fee-bump re-sign: the same keys sign again. SLH-DSA keeps no state,
    # so this is the normal case, not a hazard.
    bump = [(s, keys[s].sign(m_bump)) for s in signing] if k < 3 else None

    c = Case()
    c.label = "SLH-DSA-128s K=%d N=%d" % (k, n)
    c.k, c.n, c.signing = k, n, signing
    c.redeem = redeem
    c.unlock = unlock(good)
    c.unlock_bump = unlock(bump) if bump else b""
    c.path_b = ss.unlock_path_b(recovery_preimage, redeem)

    s0, sig0 = good[0]
    neg = [
        ("wrong_digit", unlock([(s0, wrong_digit(keys[s0].pk, m, sig0))] + good[1:])),
        ("flipped_R", unlock([(s0, _flip(sig0, _field_offset("R")))] + good[1:])),
        ("fors_auth_bit", unlock([(s0, _flip(sig0, _field_offset("fors_auth", 5)))] + good[1:])),
        ("top_auth_bit", unlock([(s0, _flip(sig0, _field_offset("top_auth")))] + good[1:])),
        ("truncated_item", truncated_unlock(redeem, good)),
        ("out_of_range_slot", unlock([(n, sig0)] + good[1:])),
    ]
    free = [x for x in range(n) if x not in signing]
    if free:
        claimed = sorted([(free[0], sig0)] + good[1:])
    else:
        claimed = [(good[0][0], good[1][1]), (good[1][0], good[0][1])] + good[2:]
    neg.append(("wrong_slot_claimed", unlock(claimed)))
    if k >= 2:
        neg.append(("k_minus_1_signatures", unlock(good[:-1])))
        neg.append(("duplicate_slot", unlock([good[0]] * k)))
    c.negatives = neg
    # Model prediction and self-check: the valid spend passes, every negative fails.
    ex = ss.run_p2sh(ctx(), redeem, c.unlock)
    c.units, c.max_depth = ex.units, ex.max_depth
    c.budget = ss.covering_budget(c.units)
    for name, u in neg:
        try:
            ss.run_p2sh(ctx(), redeem, u)
        except ss.ScriptError:
            continue
        raise SystemExit("%s: negative %s SPENT in the model" % (c.label, name))
    for key in keys:
        key.drop_secrets()
    return c


def build_kat():
    """NIST ACVP SLH-DSA-SHA2-128s sigVer cases as engine probes: each
    published signature over its own message, verified by the same signer
    block the vault uses. Wrong-length signatures are skipped (the fixed
    witness layout cannot carry them). Public test data, no keys."""
    with open(KAT_FILE) as f:
        kat = json.load(f)
    out = []
    for g in kat["groups"]:
        for t in g["tests"]:
            b = bytes.fromhex
            sig = b(t["signature"])
            if len(sig) != P.sig_bytes:
                continue
            if g["signatureInterface"] == "internal":
                mp = b(t["message"])
            else:
                mp = sd.pure_message(b(t["message"]), b(t["context"]))
            redeem = ss.probe_redeem(b(t["pk"]), mp)
            unlock = ss.unlock_script(redeem, [(0, sig)], selector=None)
            try:
                units = ss.run_p2sh(ctx(), redeem, unlock).units
                model_ok = True
            except ss.ScriptError:
                units, model_ok = 0, False
            if model_ok != t["testPassed"]:
                raise SystemExit("ACVP tcId %d: model %s, NIST %s" % (t["tcId"], model_ok, t["testPassed"]))
            out.append((t["tcId"], g["signatureInterface"], t["testPassed"], redeem, unlock, units))
    return out


DIFFERENTIAL_PROBES = 12


def random_probe():
    """Random PK, M' and signature bytes; the reference computes the root
    they lead to, and the script must reach the same value."""
    pk = os.urandom(2 * P.n)
    mp = sd.pure_message(os.urandom(32))
    sig = os.urandom(P.sig_bytes)
    return pk, mp, sig, sd.root_from_sig(P, mp, sig, pk)


def build_differential():
    """Differential probes: random, invalid signatures, compared with the
    reference implementation's computed root instead of PK.root. The last
    entry is a negative: the first probe's unlock against a redeem that
    expects a root with one bit flipped."""
    out = []
    for _ in range(DIFFERENTIAL_PROBES):
        pk, mp, sig, root = random_probe()
        redeem = ss.differential_probe_redeem(pk, mp, root)
        unlock = ss.unlock_script(redeem, [(0, sig)], selector=None)
        out.append((redeem, unlock, ss.run_p2sh(ctx(), redeem, unlock).units, pk, mp, root))
    redeem0, unlock0, _, pk, mp, root = out[0]
    bad = ss.differential_probe_redeem(pk, mp, _flip(root, 0))
    bad_unlock = bytes(unlock0[:len(unlock0) - len(ss.push(redeem0))]) + ss.push(bad)
    return [(r, u, n) for r, u, n, _, _, _ in out], (bad, bad_unlock)


def _rs_bytes(b):
    return "[" + ", ".join("0x%02x" % x for x in b) + "]"


def _rs_outs(outs):
    return "[" + ", ".join("(%d, &%s, %d)" % (v, _rs_bytes(s), a) for v, s, a in outs) + "]"


def write_fixture(test_dir, cases, kats, diffs):
    bindir = os.path.join(test_dir, "slh_fixture")
    os.makedirs(bindir, exist_ok=True)

    def blob(name, data):
        with open(os.path.join(bindir, name), "wb") as f:
            f.write(data)
        return 'include_bytes!("slh_fixture/%s")' % name

    out = [
        "//! GENERATED by spikes/slhdsa/gen_slh_fixture.py. Public data only:",
        "//! scripts, signatures and transactions from throwaway in-memory keys,",
        "//! and NIST ACVP sigVer vectors.",
        "#![allow(dead_code)]",
        "",
        "pub struct Case {",
        "    pub label: &'static str,",
        "    pub k: usize,",
        "    pub n: usize,",
        "    pub redeem: &'static [u8],",
        "    pub unlock: &'static [u8],",
        "    pub unlock_bump: &'static [u8],",
        "    pub path_b: &'static [u8],",
        "    pub negatives: &'static [(&'static str, &'static [u8])],",
        "    pub predicted_units: u64,",
        "    pub predicted_max_depth: usize,",
        "}",
        "",
        "pub struct Kat {",
        "    pub tc_id: u32,",
        "    pub interface: &'static str,",
        "    pub passed: bool,",
        "    pub redeem: &'static [u8],",
        "    pub unlock: &'static [u8],",
        "    pub predicted_units: u64,",
        "}",
        "",
        "pub struct Diff {",
        "    pub redeem: &'static [u8],",
        "    pub unlock: &'static [u8],",
        "    pub predicted_units: u64,",
        "}",
        "",
        "pub const TXID: [u8; 32] = %s;" % _rs_bytes(TXID),
        "pub const OTHER_TXID: [u8; 32] = %s;" % _rs_bytes(OTHER_TXID),
        "pub const OUTPOINT_INDEX: u32 = %d;" % OUTPOINT_INDEX,
        "pub const INPUT_AMOUNT: u64 = %d;" % INPUT_AMOUNT,
        "pub const RECOVERY_LOCK_TIME: u64 = %d;" % RECOVERY_LOCK_TIME,
        "pub const OUTS: [(u16, &[u8], u64); 2] = %s;" % _rs_outs(OUTS),
        "pub const OUTS_BUMP: [(u16, &[u8], u64); 2] = %s;" % _rs_outs(OUTS_BUMP),
        "",
        "pub const KATS: &[Kat] = &[",
    ]
    for tc, iface, passed, redeem, unlock, units in kats:
        out.append('    Kat { tc_id: %d, interface: "%s", passed: %s, redeem: %s, unlock: %s, predicted_units: %d },'
                   % (tc, iface, "true" if passed else "false",
                      blob("kat%d_redeem.bin" % tc, redeem), blob("kat%d_unlock.bin" % tc, unlock), units))
    out += ["];", "", "pub const DIFFS: &[Diff] = &["]
    probes, (bad_redeem, bad_unlock) = diffs
    for di, (redeem, unlock, units) in enumerate(probes):
        out.append("    Diff { redeem: %s, unlock: %s, predicted_units: %d },"
                   % (blob("d%d_redeem.bin" % di, redeem), blob("d%d_unlock.bin" % di, unlock), units))
    out += ["];",
            "pub const DIFF_BAD_REDEEM: &[u8] = %s;" % blob("d_bad_redeem.bin", bad_redeem),
            "pub const DIFF_BAD_UNLOCK: &[u8] = %s;" % blob("d_bad_unlock.bin", bad_unlock)]
    out += ["", "pub const CASES: &[Case] = &["]
    for ci, c in enumerate(cases):
        tag = "c%d" % ci
        negs = ", ".join('("%s", %s)' % (name, blob("%s_%s.bin" % (tag, name), u))
                         for name, u in c.negatives)
        out += [
            "    Case {",
            '        label: "%s",' % c.label,
            "        k: %d," % c.k,
            "        n: %d," % c.n,
            "        redeem: %s," % blob(tag + "_redeem.bin", c.redeem),
            "        unlock: %s," % blob(tag + "_unlock.bin", c.unlock),
            "        unlock_bump: %s," % (blob(tag + "_unlock_bump.bin", c.unlock_bump) if c.unlock_bump else "&[]"),
            "        path_b: %s," % blob(tag + "_path_b.bin", c.path_b),
            "        negatives: &[%s]," % negs,
            "        predicted_units: %d," % c.units,
            "        predicted_max_depth: %d," % c.max_depth,
            "    },",
        ]
    out += ["];", ""]
    with open(os.path.join(test_dir, "fixture_slh.rs"), "w") as f:
        f.write("\n".join(out))


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    cases = [build_case(*p) for p in POLICIES]
    kats = build_kat()
    diffs = build_differential()
    write_fixture(argv[1], cases, kats, diffs)
    for c in cases:
        print("%-22s redeem %6d B  unlock %6d B  model units %8d  budget %4d  depth %3d"
              % (c.label, len(c.redeem), len(c.unlock), c.units, c.budget, c.max_depth))
    for tc, iface, passed, redeem, unlock, units in kats:
        print("ACVP tcId %3d %-8s NIST %-5s model units %8d  unlock %6d B"
              % (tc, iface, passed, units, len(unlock)))
    print("differential probes: %d random signatures, model units %s"
          % (len(diffs[0]), ", ".join(str(u) for _, _, u in diffs[0])))


if __name__ == "__main__":
    main(sys.argv)
