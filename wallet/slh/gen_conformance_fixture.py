#!/usr/bin/env python3
"""Build the SLH-DSA vault engine-conformance fixture from the product code.

    python3 wallet/slh/gen_conformance_fixture.py <rusty-kaspa>/crypto/txscript/tests

writes fixture_slh_vault.rs and slh_vault_fixture/*.bin there, consumed by
wallet/conformance/slh_vault_conformance.rs. Every script comes from the
product: the descriptor from wallet.slh.vault.new_descriptor, the redeem from
wallet.slh.vault.redeem_script, the honest unlock from
wallet.slh.vault.assemble_spend (which builds it with spend_unlock), the
Path B unlock from wallet.pqvault.unlock_script_path_b and the recovery from
wallet.slh.vault.build_recovery.

Keys are wallet.slh.fips205.SigningKey(), generated fresh in memory on every
run and dropped when the process exits: the fixture holds public keys,
signatures and transactions only. The Path B preimage is the descriptor's
fresh os.urandom recovery secret, used only inside the fixture's Path B
unlock and never printed. Every run therefore produces new signatures; the
tests assert outcomes, and that the engine's script units equal the Python
model's (wallet.slh.engine via wallet.slh.script.run_p2sh), not fixed numbers.

Copyright (c) 2026 KiiLabs.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from wallet import kaspa_address                    # noqa: E402
from wallet import pqvault as pv                    # noqa: E402
from wallet.slh import engine as eng                # noqa: E402
from wallet.slh import fips205 as sd                # noqa: E402
from wallet.slh import script as sc                 # noqa: E402
from wallet.slh import vault as V                   # noqa: E402

FP = sd.SHA2_128S
SOMPI = V.SOMPI
TXID = bytes(range(32))
OTHER_TXID = bytes(range(32, 64))                  # a second deposit to the same address
OUTPOINT_INDEX = 1
INPUT_AMOUNT = 100 * SOMPI
OUT0_AMOUNT = 60 * SOMPI
HORIZON = 650_000_000                               # DAA domain
RECOVERY_MAX_FEE = pv.DEFAULT_RECOVERY_MAX_FEE      # 1 KAS, the shipped default
MAX_SPEND_FEE = V.DEFAULT_MAX_SPEND_FEE             # 5 KAS, the shipped default
SPEND_DEST = bytes([0xAA, 0x20]) + b"\xc0" * 32 + bytes([0x87])   # standard P2SH
RECOVERY_DEST = bytes([0xAA, 0x20]) + b"\xd0" * 32 + bytes([0x87])
OTHER_DEST = bytes([0xAA, 0x20]) + b"\xe0" * 32 + bytes([0x87])
RECOVERY_ADDRESS = kaspa_address.encode_p2sh_address(b"\xd0" * 32, "testnet")
OUT1_SCRIPT_FLIP_AT = 10                            # V4: the byte of output 1's script flipped

# (K, N, signing slots), as the spike ran them. 3-of-3 needs allow_k3.
POLICIES = [(1, 3, [1]), (2, 3, [0, 2]), (3, 3, [0, 1, 2])]


class Case(object):
    pass


def checked(vp, redeem, outputs, txid=TXID):
    """What check_request returns, built from the policy directly."""
    c = V.Checked()
    c.vp, c.redeem = vp, redeem
    c.spk = pv.p2sh_script_public_key(redeem)[0]
    c.txid, c.index, c.amount = txid, OUTPOINT_INDEX, INPUT_AMOUNT
    c.outputs = outputs
    c.fee = INPUT_AMOUNT - sum(a for _, _, a in outputs)
    c.message = vp.message(txid, OUTPOINT_INDEX, INPUT_AMOUNT, outputs)
    return c


def model(outputs, txid=TXID, lock_time=0, n_inputs=1):
    return eng.TxContext(txid, OUTPOINT_INDEX, INPUT_AMOUNT, outputs,
                         lock_time=lock_time, n_inputs=n_inputs)


def model_fails(what, ctx, redeem, unlock):
    try:
        sc.run_p2sh(ctx, redeem, unlock)
    except eng.ScriptError:
        return
    raise SystemExit("%s SPENT in the model" % what)


def _flip(b, at):
    b = bytearray(b)
    b[at] ^= 0x01
    return bytes(b)


def wrong_digit(pk, m, sig):
    """Layer 0, the first chain whose digit is below w-1: replace its value
    with the next one, which anyone can compute from the valid signature. It
    claims a digit one higher; the checksum must stop it. Ported from
    spikes/slhdsa/gen_slh_fixture.py onto wallet.slh.fips205."""
    pk_seed, pk_root = pk[:FP.n], pk[FP.n:]
    s = sd.Signature.from_bytes(FP, sig)
    mp = sd.pure_message(m)
    md, idx_tree, idx_leaf = sd.split_digest(FP, sd.h_msg(FP, s.r, pk_seed, pk_root, mp))
    hs = sd.Hasher(FP, pk_seed)
    adrs = sd.Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(sd.FORS_TREE)
    adrs.set_keypair(idx_leaf)
    m0 = sd.fors_pk_from_sig(hs, s.fors, md, adrs)
    digits = sd.wots_digits(FP, m0)
    i = next(i for i, a in enumerate(digits) if a < FP.w - 1)
    adrs = sd.Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(sd.WOTS_HASH)
    adrs.set_keypair(idx_leaf)
    adrs.set_chain(i)
    wsig = list(s.ht[0][0])
    wsig[i] = sd.chain(hs, wsig[i], digits[i], 1, adrs)
    s.ht[0] = (wsig, s.ht[0][1])
    return s.to_bytes()


def quorum(keys, pks, signing, c):
    """K fresh hedged signatures over c, verified by the product's own checks."""
    files = [V.signature_file(c, s, pks[s], keys[s].sign(c.message)) for s in signing]
    return V.select_entries(c, files), files


def build_case(k, n, signing):
    keys = sorted((sd.SigningKey() for _ in range(n)), key=lambda x: x.pk)
    pks = [x.pk for x in keys]
    desc = V.new_descriptor(k, pks, HORIZON, RECOVERY_ADDRESS, RECOVERY_MAX_FEE,
                            MAX_SPEND_FEE, allow_k3=(k == 3))
    vp = V.policy_from(desc)
    redeem = V.redeem_script(vp)
    vault_spk = pv.p2sh_script_public_key(redeem)[0]
    if vp.recovery_spk != pv.spk_to_bytes(0, RECOVERY_DEST):
        raise SystemExit("recovery destination did not round-trip through its address")

    cs = Case()
    cs.label = "SLH-DSA-128s %d-of-%d" % (k, n)
    cs.k, cs.n, cs.redeem = k, n, redeem

    # V1, V2, M1: the honest spend, as pq vault spend assembles it.
    fee = V.propose_fee(desc)
    cs.outs = [(0, SPEND_DEST, OUT0_AMOUNT), (0, vault_spk, INPUT_AMOUNT - OUT0_AMOUNT - fee)]
    c = checked(vp, redeem, cs.outs)
    entries, files = quorum(keys, pks, signing, c)
    tx, meta = V.assemble_spend(c, files)
    cs.unlock = bytes.fromhex(tx["inputs"][0]["signatureScript"])
    if cs.unlock != V.spend_unlock(redeem, entries):
        raise SystemExit("assemble_spend unlock differs from spend_unlock")
    cs.units = meta["model_units"]
    cs.covering = eng.covering_budget(cs.units)
    cs.declared = meta["compute_budget"]
    m = pv.transaction_masses(1, [(len(cs.unlock), V.P2SH_SPK_LEN, INPUT_AMOUNT)],
                              [(len(s), a) for _, s, a in cs.outs], budget_units=cs.declared)
    if m != meta["masses"]:
        raise SystemExit("transaction_masses differs from the spend builder's masses")
    cs.masses, cs.fee, cs.slots = m, fee, meta["slots"]

    # V3, V5: unlock-level negatives, each made from the honest signatures.
    def unlock(e):
        return V.spend_unlock(redeem, e)
    s0, sig0 = entries[0]
    neg = [
        ("wrong_digit", unlock([(s0, wrong_digit(pks[s0], c.message, sig0))] + entries[1:])),
        ("flipped_R", unlock([(s0, _flip(sig0, 0))] + entries[1:])),
        ("k_minus_1_signatures", unlock(entries[:-1])),
    ]
    if k >= 2:
        neg.append(("one_signer_twice", unlock([entries[0]] * k)))
    free = [x for x in range(n) if x not in signing]
    if free:
        claimed = sorted([(free[0], sig0)] + entries[1:])
    else:
        claimed = [(entries[0][0], entries[1][1]), (entries[1][0], entries[0][1])] + entries[2:]
    neg.append(("valid_sig_other_slot", unlock(claimed)))
    cs.negatives = neg
    for name, u in neg:
        model_fails("%s %s" % (cs.label, name), model(cs.outs), redeem, u)

    # V4, V6, V9: the honest unlock in a changed transaction.
    o = list(cs.outs)
    o[0] = (0, SPEND_DEST, OUT0_AMOUNT - 1)
    model_fails(cs.label + " V4 amount", model(o), redeem, cs.unlock)
    o = list(cs.outs)
    o[1] = (0, _flip(vault_spk, OUT1_SCRIPT_FLIP_AT), o[1][2])
    model_fails(cs.label + " V4 script", model(o), redeem, cs.unlock)
    model_fails(cs.label + " V6 two inputs", model(cs.outs, n_inputs=2), redeem, cs.unlock)
    model_fails(cs.label + " V9 replay", model(cs.outs, txid=OTHER_TXID), redeem, cs.unlock)

    # V7: quorum-signed spends at the in-script fee cap and one sompi over it.
    cs.cap_outs = [(0, SPEND_DEST, OUT0_AMOUNT),
                   (0, vault_spk, INPUT_AMOUNT - OUT0_AMOUNT - MAX_SPEND_FEE)]
    c_cap = checked(vp, redeem, cs.cap_outs)
    e_cap, _ = quorum(keys, pks, signing, c_cap)
    cs.cap_unlock = V.spend_unlock(redeem, e_cap)
    cs.cap_units, _ = V.measure(c_cap, cs.cap_unlock)
    cs.over_outs = [(0, SPEND_DEST, OUT0_AMOUNT),
                    (0, vault_spk, INPUT_AMOUNT - OUT0_AMOUNT - MAX_SPEND_FEE - 1)]
    c_over = checked(vp, redeem, cs.over_outs)
    e_over, _ = quorum(keys, pks, signing, c_over)
    cs.over_unlock = V.spend_unlock(redeem, e_over)
    model_fails(cs.label + " V7 over cap", model(cs.over_outs), redeem, cs.over_unlock)

    # V8: the bound Path B, as build_recovery makes it, fee at the cap.
    utxo = {"txid": TXID.hex(), "index": OUTPOINT_INDEX, "amount": INPUT_AMOUNT}
    rtx, rmeta = V.build_recovery(desc, utxo, HORIZON + 1, fee=RECOVERY_MAX_FEE)
    cs.path_b = pv.unlock_script_path_b(bytes.fromhex(desc["recovery_secret_hex"]), redeem)
    desc = None
    if bytes.fromhex(rtx["inputs"][0]["signatureScript"]) != cs.path_b or rtx["lockTime"] != HORIZON:
        raise SystemExit("build_recovery differs from unlock_script_path_b")
    pb_outs = [(0, RECOVERY_DEST, INPUT_AMOUNT - RECOVERY_MAX_FEE)]
    cs.pb_units = sc.run_p2sh(model(pb_outs, lock_time=HORIZON), redeem, cs.path_b).units
    if cs.pb_units != rmeta["model_units"]:
        raise SystemExit("build_recovery units differ from the model run")
    cs.pb_declared = rmeta["compute_budget"]
    cs.pb_masses = pv.transaction_masses(1, [(len(cs.path_b), V.P2SH_SPK_LEN, INPUT_AMOUNT)],
                                         [(len(RECOVERY_DEST), INPUT_AMOUNT - RECOVERY_MAX_FEE)],
                                         budget_units=cs.pb_declared)
    if cs.pb_masses != rmeta["masses"]:
        raise SystemExit("transaction_masses differs from build_recovery's masses")
    for what, outs, lt in (
            ("early", pb_outs, HORIZON - 1),
            ("fee over cap", [(0, RECOVERY_DEST, INPUT_AMOUNT - RECOVERY_MAX_FEE - 1)], HORIZON),
            ("other destination", [(0, OTHER_DEST, INPUT_AMOUNT - RECOVERY_MAX_FEE)], HORIZON),
            ("two outputs", [(0, RECOVERY_DEST, INPUT_AMOUNT // 2),
                             (0, OTHER_DEST, INPUT_AMOUNT // 2 - RECOVERY_MAX_FEE)], HORIZON)):
        model_fails(cs.label + " V8 " + what, model(outs, lock_time=lt), redeem, cs.path_b)

    for key in keys:
        key.drop_secrets()
    return cs


def _rs_bytes(b):
    return "[" + ", ".join("0x%02x" % x for x in b) + "]"


def write_fixture(test_dir, cases):
    bindir = os.path.join(test_dir, "slh_vault_fixture")
    os.makedirs(bindir, exist_ok=True)

    def blob(name, data):
        with open(os.path.join(bindir, name), "wb") as f:
            f.write(data)
        return 'include_bytes!("slh_vault_fixture/%s")' % name

    def outs_rs(tag, outs):
        return "[" + ", ".join("(%d, %s, %d)" % (v, blob("%s_%d.bin" % (tag, i), s), a)
                               for i, (v, s, a) in enumerate(outs)) + "]"

    def masses_rs(m):
        return "PyMasses { compute: %d, transient: %d, storage: %d }" % (
            m["compute"], m["transient"], m["storage"])

    out = [
        "//! GENERATED by wallet/slh/gen_conformance_fixture.py from the product",
        "//! code. Public data only: scripts, signatures and transactions from",
        "//! throwaway in-memory keys. Do not edit.",
        "#![allow(dead_code)]",
        "",
        "pub type Outs = [(u16, &'static [u8], u64); 2];",
        "",
        "/// pqvault.transaction_masses for the same transaction shape.",
        "pub struct PyMasses {",
        "    pub compute: u64,",
        "    pub transient: u64,",
        "    pub storage: u64,",
        "}",
        "",
        "pub struct Case {",
        "    pub label: &'static str,",
        "    pub k: usize,",
        "    pub n: usize,",
        "    pub redeem: &'static [u8],",
        "    pub outs: Outs,",
        "    pub unlock: &'static [u8],",
        "    pub model_units: u64,",
        "    pub model_covering_budget: u16,",
        "    pub declared_budget: u16,",
        "    pub py_masses: PyMasses,",
        "    pub negatives: &'static [(&'static str, &'static [u8])],",
        "    pub cap_outs: Outs,",
        "    pub cap_unlock: &'static [u8],",
        "    pub cap_model_units: u64,",
        "    pub over_outs: Outs,",
        "    pub over_unlock: &'static [u8],",
        "    pub path_b: &'static [u8],",
        "    pub path_b_model_units: u64,",
        "    pub path_b_declared_budget: u16,",
        "    pub path_b_py_masses: PyMasses,",
        "}",
        "",
        "pub const TXID: [u8; 32] = %s;" % _rs_bytes(TXID),
        "pub const OTHER_TXID: [u8; 32] = %s;" % _rs_bytes(OTHER_TXID),
        "pub const OUTPOINT_INDEX: u32 = %d;" % OUTPOINT_INDEX,
        "pub const INPUT_AMOUNT: u64 = %d;" % INPUT_AMOUNT,
        "pub const HORIZON: u64 = %d;" % HORIZON,
        "pub const RECOVERY_MAX_FEE: u64 = %d;" % RECOVERY_MAX_FEE,
        "pub const MAX_SPEND_FEE: u64 = %d;" % MAX_SPEND_FEE,
        "pub const RECOVERY_DEST: &[u8] = &%s;" % _rs_bytes(RECOVERY_DEST),
        "pub const OTHER_DEST: &[u8] = &%s;" % _rs_bytes(OTHER_DEST),
        "pub const OUT1_SCRIPT_FLIP_AT: usize = %d;" % OUT1_SCRIPT_FLIP_AT,
        "",
        "pub const CASES: &[Case] = &[",
    ]
    for ci, c in enumerate(cases):
        t = "c%d" % ci
        negs = ", ".join('("%s", %s)' % (name, blob("%s_%s.bin" % (t, name), u))
                         for name, u in c.negatives)
        out += [
            "    Case {",
            '        label: "%s",' % c.label,
            "        k: %d," % c.k,
            "        n: %d," % c.n,
            "        redeem: %s," % blob(t + "_redeem.bin", c.redeem),
            "        outs: %s," % outs_rs(t + "_out", c.outs),
            "        unlock: %s," % blob(t + "_unlock.bin", c.unlock),
            "        model_units: %d," % c.units,
            "        model_covering_budget: %d," % c.covering,
            "        declared_budget: %d," % c.declared,
            "        py_masses: %s," % masses_rs(c.masses),
            "        negatives: &[%s]," % negs,
            "        cap_outs: %s," % outs_rs(t + "_cap_out", c.cap_outs),
            "        cap_unlock: %s," % blob(t + "_cap_unlock.bin", c.cap_unlock),
            "        cap_model_units: %d," % c.cap_units,
            "        over_outs: %s," % outs_rs(t + "_over_out", c.over_outs),
            "        over_unlock: %s," % blob(t + "_over_unlock.bin", c.over_unlock),
            "        path_b: %s," % blob(t + "_path_b.bin", c.path_b),
            "        path_b_model_units: %d," % c.pb_units,
            "        path_b_declared_budget: %d," % c.pb_declared,
            "        path_b_py_masses: %s," % masses_rs(c.pb_masses),
            "    },",
        ]
    out += ["];", ""]
    with open(os.path.join(test_dir, "fixture_slh_vault.rs"), "w") as f:
        f.write("\n".join(out))


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    cases = [build_case(*p) for p in POLICIES]
    write_fixture(argv[1], cases)
    for c in cases:
        print("%-20s slots %-9s redeem %6d B  unlock %6d B  model units %8d  budget %3d (+%d)  "
              "fee %d  path B %6d B %6d units"
              % (c.label, c.slots, len(c.redeem), len(c.unlock), c.units, c.covering,
                 c.declared - c.covering, c.fee, len(c.path_b), c.pb_units))


if __name__ == "__main__":
    main(sys.argv)
