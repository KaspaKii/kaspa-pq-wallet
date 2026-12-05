#!/usr/bin/env python3
"""Build the WOTS spike cases and write the engine-conformance fixture.

    python3 spikes/wots/gen_wots_fixture.py <rusty-kaspa>/crypto/txscript/tests

writes fixture_wots.rs and wots_fixture/*.bin there. Keys are generated fresh
in memory on every run (lmots.OneTimeKey, lmots.LmsTree, os.urandom) and
dropped when the process exits: the fixture holds public keys, signatures and
transactions only, never a private chain value or a seed. Every run therefore
produces new signatures; the tests assert outcomes and that the engine's
script units equal this model's prediction, not fixed numbers. The one fixed
vector is RFC 8554's published Test Case 2 signature (kat/, public values).

Copyright (c) 2026 KiiLabs.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import lmots                        # noqa: E402
import wots_script as ws            # noqa: E402
from wallet import pqvault as pv    # noqa: E402

KAS = pv.SOMPI_PER_KAS

# One vault UTXO, two outputs, the shape the journal fragment enforces.
TXID = pv.sha256(b"kii wots spike: vault outpoint")
OTHER_TXID = pv.sha256(b"kii wots spike: second deposit, same address")
OUTPOINT_INDEX = 1
INPUT_AMOUNT = 10 * KAS
DEST_P2PK = bytes([0x20]) + pv.sha256(b"kii wots spike: payee") + bytes([0xAC])
NEXT_VAULT_P2SH = bytes([pv.OP_BLAKE2B, 0x20]) + pv.sha256(b"kii wots spike: next vault") + bytes([pv.OP_EQUAL])
ATTACKER_P2PK = bytes([0x20]) + pv.sha256(b"kii wots spike: attacker") + bytes([0xAC])
OUTS = [(0, DEST_P2PK, 3 * KAS), (0, NEXT_VAULT_P2SH, INPUT_AMOUNT - 3 * KAS - KAS // 5)]
# The fee-bump re-sign: same payment, 0.1 KAS more fee. A second signature.
OUTS_BUMP = [(0, DEST_P2PK, 3 * KAS), (0, NEXT_VAULT_P2SH, INPUT_AMOUNT - 3 * KAS - 3 * KAS // 10)]
ATTACK_OUTS = [(0, ATTACKER_P2PK, INPUT_AMOUNT - KAS // 2), (0, ATTACKER_P2PK, KAS // 4)]
RECOVERY_LOCK_TIME = 1_000          # DAA score, below LOCK_TIME_THRESHOLD

FORGERY_TRIALS = 1 << 14

# (hash, K, N, signing slots, LMS height). Height 0 is one bare one-time key
# per slot; K=4 is the stack-limit probe; height > 0 is an LMS tree per slot.
POLICIES = [("sha256", k, n, slots, h) for (k, n, slots, h) in (
    (1, 3, [1], 0),
    (2, 3, [0, 2], 0),
    (3, 3, [0, 1, 2], 0),
    (4, 4, [0, 1, 2, 3], 0),
    (1, 3, [1], 5),
    (2, 3, [0, 2], 5),
    (3, 3, [0, 1, 2], 5),
    (2, 3, [0, 2], 10),
)]

KAT_FILE = os.path.join(HERE, "kat", "rfc8554-tc2-top.json")


def ctx(outputs=OUTS, txid=TXID, lock_time=0):
    return ws.TxContext(txid, OUTPOINT_INDEX, INPUT_AMOUNT, outputs, lock_time=lock_time)


class Case(object):
    pass


def _entry(e, slot=None, c=None, ys=None, q=None, path=None):
    """Copy of a signer entry (slot, C, ys[, q, path]) with fields replaced."""
    out = list(e)
    for idx, v in ((0, slot), (1, c), (2, ys), (3, q), (4, path)):
        if v is not None:
            out[idx] = v
    return tuple(out)


def build_case(hash_name, k, n, signing, height=0):
    """One policy with fresh throwaway keys, every unlock the tests need, and
    the model's prediction for the valid spend."""
    if height:
        signers = [lmots.LmsTree(hash_name, height) for _ in range(n)]
        slots = [(t.ident, t.root) for t in signers]
    else:
        signers = [lmots.OneTimeKey(hash_name) for _ in range(n)]
        slots = [(key.ident, key.key) for key in signers]
    recovery_preimage = os.urandom(32)
    pol = ws.Policy(hash_name, k, slots, pv.sha256(recovery_preimage),
                    RECOVERY_LOCK_TIME, height)
    redeem = ws.redeem_script(pol)
    m = pol.message(TXID, OUTPOINT_INDEX, INPUT_AMOUNT, OUTS)
    m_bump = pol.message(TXID, OUTPOINT_INDEX, INPUT_AMOUNT, OUTS_BUMP)
    m_attack = pol.message(TXID, OUTPOINT_INDEX, INPUT_AMOUNT, ATTACK_OUTS)

    def sign(s, msg):
        if height:
            q, c, ys, path = signers[s].sign(msg)
            return (s, c, ys, q, path)
        return (s,) + signers[s].sign(msg)

    def unlock(entries):
        return ws.unlock_script(redeem, entries)

    good = [sign(s, m) for s in signing]
    # The fee-bump re-sign. Bare keys: an unsafe second signature on the same
    # key. LMS: the next leaf, which is the safe way to sign again.
    if height:
        bump = [sign(s, m_bump) for s in signing]
    else:
        bump = [(s,) + signers[s].unsafe_sign_again(m_bump) for s in signing]

    c = Case()
    c.label = "%s K=%d N=%d%s" % (hash_name, k, n, " h=%d" % height if height else "")
    c.hash_name, c.k, c.n, c.signing, c.height = hash_name, k, n, signing, height
    c.policy, c.redeem = pol, redeem
    c.unlock = unlock(good)
    c.unlock_bump = unlock(bump)
    c.path_b = ws.unlock_path_b(recovery_preimage, redeem)

    neg = []
    # A chain value one step ahead: anyone can compute it from a valid
    # signature, and it claims a digit one higher. The checksum must stop it.
    e0 = good[0]
    s0, c0, ys0 = e0[:3]
    q0 = e0[3] if height else lmots.Q_ONE_TIME
    ident0 = signers[s0].ident
    a = lmots.signature_digits(hash_name, ident0, m, c0, q0)
    i = next(i for i in range(lmots.P) if a[i] < lmots.MAX_DIGIT)
    ahead = list(ys0)
    ahead[i] = lmots.chain(hash_name, ident0, q0, i, ys0[i], a[i], a[i] + 1)
    neg.append(("wrong_digit", unlock([_entry(e0, ys=ahead)] + good[1:])))
    flipped = bytes([c0[0] ^ 0x01]) + c0[1:]
    neg.append(("flipped_randomizer", unlock([_entry(e0, c=flipped)] + good[1:])))
    neg.append(("out_of_range_slot", unlock([_entry(e0, slot=n)] + good[1:])))
    # A valid signature presented under another slot's key.
    free = [x for x in range(n) if x not in signing]
    if free:
        claimed = sorted([_entry(e0, slot=free[0])] + good[1:], key=lambda e: e[0])
    else:
        claimed = [_entry(good[1], slot=good[0][0]), _entry(good[0], slot=good[1][0])] + good[2:]
    neg.append(("wrong_slot_claimed", unlock(claimed)))
    if k >= 2:
        neg.append(("k_minus_1_signatures", unlock(good[:-1])))
        neg.append(("duplicate_slot", unlock([good[0]] * k)))
    if height:
        path0 = e0[4]
        bad_path = list(path0)
        bad_path[1] = bytes([path0[1][0] ^ 0x01]) + path0[1][1:]
        lms_neg = [
            ("wrong_leaf_index", _entry(e0, q=(q0 + 1) % (1 << height))),
            ("noncanonical_leaf_index", _entry(e0, q=q0 | (1 << 16))),
            ("leaf_index_out_of_range", _entry(e0, q=q0 + (1 << height))),
            ("path_tampered", _entry(e0, path=bad_path)),
            ("path_truncated", _entry(e0, path=path0[:-1])),
        ]
        neg += [(name, unlock([e] + good[1:])) for name, e in lms_neg]
    c.negatives = neg

    # Key reuse: an attacker holding two signatures on each signing key (for
    # LMS, on one leaf an unsafe signer reused) grinds randomizers for its own
    # outputs.
    forged = []
    c.forgery = []
    for e, eb in zip(good, bump):
        s = e[0]
        if height:
            q = e[3]
            _, cb, ysb, _ = signers[s].unsafe_sign_leaf_again(q, m_bump)
            ident, key = signers[s].ident, signers[s].leaves[q].key
        else:
            q, cb, ysb = lmots.Q_ONE_TIME, eb[1], eb[2]
            ident, key = signers[s].ident, signers[s].key
        leaked = [(e[1], e[2], m), (cb, ysb, m_bump)]
        fc, fys, reached, ok = lmots.best_forgery(
            hash_name, ident, key, m_attack, leaked, FORGERY_TRIALS, q)
        if ok:
            raise SystemExit("reuse forgery SUCCEEDED in %d trials for slot %d: "
                             "the bounded test cannot assert failure" % (FORGERY_TRIALS, s))
        floor = lmots.reuse_floor([lmots.signature_digits(hash_name, ident, mm, cc, q)
                                   for cc, _, mm in leaked])
        c.forgery.append((s, reached, lmots.reuse_success_probability(floor)))
        forged.append(_entry(e, c=fc, ys=fys))
    c.unlock_forged = unlock(forged)

    try:
        ex = ws.run_p2sh(ctx(), redeem, c.unlock)
        c.expect = "Spend"
        c.units, c.max_depth = ex.units, ex.max_depth
    except ws.ScriptError as err:
        if "StackSizeExceeded" not in str(err):
            raise
        c.expect = "StackLimit"
        c.units, c.max_depth = 0, 0
    c.budget = ws.covering_budget(c.units)
    for signer in signers:               # drop the private chain values now
        if height:
            signer.drop_secrets()
        else:
            del signer._x
    return c


def build_kat():
    """RFC 8554 Appendix F Test Case 2, top level, as an engine probe: the
    published LMS signature over the published message, verified by the same
    signer block the vault uses. Public test data, no keys."""
    with open(KAT_FILE) as f:
        kat = json.load(f)
    b = bytes.fromhex
    pol = ws.Policy("sha256", 1, [(b(kat["I"]), b(kat["root"]))], bytes(32), 0, kat["height"])
    redeem = ws.probe_redeem(pol, b(kat["message_pub1"]))
    path = [b(p) for p in kat["path"]]
    entry = (0, b(kat["C"]), [b(y) for y in kat["y"]], kat["q"], path)
    bad_path = list(path)
    bad_path[4] = bytes([path[4][0] ^ 0x01]) + path[4][1:]
    c = Case()
    c.redeem = redeem
    c.unlock = ws.unlock_script(redeem, [entry], selector=None)
    c.unlock_tampered = ws.unlock_script(redeem, [_entry(entry, path=bad_path)], selector=None)
    c.units = ws.run_p2sh(ctx(), redeem, c.unlock).units
    return c


def build_all():
    return [build_case(*p) for p in POLICIES]


def _rs_bytes(b):
    return "[" + ", ".join("0x%02x" % x for x in b) + "]"


def _rs_outs(outs):
    return "[" + ", ".join("(%d, &%s, %d)" % (v, _rs_bytes(s), a) for v, s, a in outs) + "]"


def write_fixture(test_dir, cases, kat):
    bindir = os.path.join(test_dir, "wots_fixture")
    os.makedirs(bindir, exist_ok=True)

    def blob(name, data):
        with open(os.path.join(bindir, name), "wb") as f:
            f.write(data)
        return 'include_bytes!("wots_fixture/%s")' % name

    out = [
        "//! GENERATED by spikes/wots/gen_wots_fixture.py. Public data only:",
        "//! scripts, signatures and transactions from throwaway in-memory keys.",
        "#![allow(dead_code)]",
        "",
        "pub enum Expect { Spend, StackLimit }",
        "",
        "pub struct Case {",
        "    pub label: &'static str,",
        "    pub k: usize,",
        "    pub n: usize,",
        "    pub height: usize,",
        "    pub expect: Expect,",
        "    pub redeem: &'static [u8],",
        "    pub unlock: &'static [u8],",
        "    pub unlock_bump: &'static [u8],",
        "    pub unlock_forged: &'static [u8],",
        "    pub path_b: &'static [u8],",
        "    pub negatives: &'static [(&'static str, &'static [u8])],",
        "    pub predicted_units: u64,",
        "    pub predicted_max_depth: usize,",
        "    pub forgery: &'static [(usize, usize, f64)],",
        "}",
        "",
        "pub const TXID: [u8; 32] = %s;" % _rs_bytes(TXID),
        "pub const OTHER_TXID: [u8; 32] = %s;" % _rs_bytes(OTHER_TXID),
        "pub const OUTPOINT_INDEX: u32 = %d;" % OUTPOINT_INDEX,
        "pub const INPUT_AMOUNT: u64 = %d;" % INPUT_AMOUNT,
        "pub const RECOVERY_LOCK_TIME: u64 = %d;" % RECOVERY_LOCK_TIME,
        "pub const OUTS: [(u16, &[u8], u64); 2] = %s;" % _rs_outs(OUTS),
        "pub const OUTS_BUMP: [(u16, &[u8], u64); 2] = %s;" % _rs_outs(OUTS_BUMP),
        "pub const ATTACK_OUTS: [(u16, &[u8], u64); 2] = %s;" % _rs_outs(ATTACK_OUTS),
        "",
        "/// RFC 8554 Appendix F, Test Case 2, top-level signature, as an engine probe.",
        "pub const KAT_REDEEM: &[u8] = %s;" % blob("kat_redeem.bin", kat.redeem),
        "pub const KAT_UNLOCK: &[u8] = %s;" % blob("kat_unlock.bin", kat.unlock),
        "pub const KAT_UNLOCK_TAMPERED: &[u8] = %s;" % blob("kat_unlock_tampered.bin", kat.unlock_tampered),
        "pub const KAT_PREDICTED_UNITS: u64 = %d;" % kat.units,
        "",
        "pub const CASES: &[Case] = &[",
    ]
    for ci, c in enumerate(cases):
        tag = "c%d" % ci
        negs = ", ".join('("%s", %s)' % (name, blob("%s_%s.bin" % (tag, name), u))
                         for name, u in c.negatives)
        forg = ", ".join("(%d, %d, %r)" % (s, r, p) for s, r, p in c.forgery)
        out += [
            "    Case {",
            '        label: "%s",' % c.label,
            "        k: %d," % c.k,
            "        n: %d," % c.n,
            "        height: %d," % c.height,
            "        expect: Expect::%s," % c.expect,
            "        redeem: %s," % blob(tag + "_redeem.bin", c.redeem),
            "        unlock: %s," % blob(tag + "_unlock.bin", c.unlock),
            "        unlock_bump: %s," % blob(tag + "_unlock_bump.bin", c.unlock_bump),
            "        unlock_forged: %s," % blob(tag + "_unlock_forged.bin", c.unlock_forged),
            "        path_b: %s," % blob(tag + "_path_b.bin", c.path_b),
            "        negatives: &[%s]," % negs,
            "        predicted_units: %d," % c.units,
            "        predicted_max_depth: %d," % c.max_depth,
            "        forgery: &[%s]," % forg,
            "    },",
        ]
    out += ["];", ""]
    with open(os.path.join(test_dir, "fixture_wots.rs"), "w") as f:
        f.write("\n".join(out))


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    cases = build_all()
    kat = build_kat()
    write_fixture(argv[1], cases, kat)
    for c in cases:
        print("%-23s %-10s redeem %6d B  unlock %6d B  model units %8d  depth %3d"
              % (c.label, c.expect, len(c.redeem), len(c.unlock), c.units, c.max_depth))
    print("%-23s %-10s redeem %6d B  unlock %6d B  model units %8d"
          % ("RFC 8554 TC2 probe", "Spend", len(kat.redeem), len(kat.unlock), kat.units))


if __name__ == "__main__":
    main(sys.argv)
