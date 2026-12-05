#!/usr/bin/env python3
"""Step 4: the policy-3 v2 vault on TN10, one subcommand per transaction.

  prove               the real UNVAULT proof, binary run directly, no submission
  unvault             submit that UNVAULT through the wallet's own builder  (expect accepted)
  veto-stripped       a veto paying cold only the smallest relayable amount (expect rejected)
  veto                the bound veto, the wallet's own builder              (expect accepted)
  complete-two-input  COMPLETE with a second staging-address input          (expect rejected)
  complete            COMPLETE, the wallet's own builder                     (expect accepted)

The wallet's tools (`pq vault ...`, wallet/v2/tn10.py) refuse the two negative
cases locally, by design. Here they are built from the same pieces and handed to
the node. Honest transactions are built by the wallet's own functions, with only
the final submission swapped for one that records the node's answer.

  python3 results/2026-10-30-tn10-rehearsal/scripts/step4_v2.py <subcommand> \
      --vault <descriptor> --proposal <proposal> --label <name> [...]

Copyright (c) 2026 KiiLabs.
"""
import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rh                                                    # noqa: E402
from rh import pv, connect, fetch_utxos, kas                 # noqa: E402
from wallet import cli                                       # noqa: E402
from wallet.v2 import tn10 as v2, scripts as S, veto as V    # noqa: E402


def load(a):
    return json.load(open(a.vault)), json.load(open(a.proposal))


def staging_utxos(ws, prop):
    return fetch_utxos(ws, prop["staging_address"])


def via_tool(tool, a, label, expect, ws, spent, created, in_amounts, in_spk_lens):
    """Run a wallet builder with its submission captured, then submit with a record."""
    got = {}
    old = v2._finish
    v2._finish = lambda args, tx, lab: got.setdefault("tx", tx)
    try:
        tool(a)
    finally:
        v2._finish = old
    tx = got["tx"]
    rec = rh.submit(ws, tx, label, expect)
    rec.update(rh.model_of(tx, in_amounts, in_spk_lens))
    if expect == "accepted" and rec["result"] == "ACCEPTED":
        rh.confirm(ws, rec, spent, [(addr, rec["txid"], i) for addr, i in created])
    elif expect == "rejected":
        rh.still_unspent(ws, rec, spent)
    return rec


def tool_args(a, **kw):
    base = dict(vault=a.vault, proposal=a.proposal, node=rh.NODE, submit=True, export_dir=a.export)
    base.update(kw)
    return cli.ns(**base)


def finish(a, record):
    record["all_as_expected"] = all(c["as_expected"] and
                                    (c["expect"] != "accepted" or c.get("confirmed_in_utxo_set"))
                                    and (c["expect"] != "rejected" or c.get("outpoint_still_unspent"))
                                    for c in record["cases"])
    rh.write("step4-%s.json" % a.label, record)


def cmd_prove(a):
    vault, prop = load(a)
    export = os.path.join(cli.PROVER, "proof-export", "rh-%s" % a.label)
    env = dict(v2.prover_env(vault, prop))
    env["PQ_KEYDIR"] = cli.V2_KEYDIR
    env["PQ_EXPORT"] = os.path.relpath(export, cli.PROVER)
    t0 = time.time()
    tail = cli.run([os.path.join(cli.PROVER, "target", "release", "prove_vault_v2_tn10")],
                   cwd=cli.PROVER, env=env, label="prove")
    wall = time.time() - t0
    log = os.path.join(rh.OUT, "logs", "step4-%s-prove.log" % a.label)
    os.makedirs(os.path.dirname(log), exist_ok=True)
    with open(log, "w") as f:
        for line in tail:
            if not re.search(r"seed|secret|mnemonic|private", line, re.I):
                f.write(line + "\n")
    sizes = {n: os.path.getsize(os.path.join(export, n)) for n in sorted(os.listdir(export))}
    rh.write("step4-%s-prove.json" % a.label,
             {"step": "4: v2 UNVAULT proof (%s)" % a.label, "vault": vault["address"],
              "outpoint": "%s:%d" % (prop["vault_outpoint"]["txid"], prop["vault_outpoint"]["index"]),
              "input_sompi": prop["input_amount"], "staging_sompi": prop["staging_amount"],
              "veto_row": prop["veto_index"], "tier_k": prop["required_k"],
              "wall_clock_s_including_process_start": round(wall, 1),
              "export_file_bytes": sizes, "export_dir": os.path.relpath(export, cli.ROOT)})


def cmd_unvault(a):
    vault, prop = load(a)
    vp = v2.vault_params(vault)
    vspk = len(S.vault_spk(vp)[0])
    ws = connect(rh.NODE)
    try:
        op = prop["vault_outpoint"]
        rec = via_tool(v2.cmd_unvault, tool_args(a), "UNVAULT with a real proof (%s)" % a.label,
                       "accepted", ws, [(vault["address"], op["txid"], op["index"])],
                       [(prop["staging_address"], 0)], [prop["input_amount"]], [vspk])
        rec.update(staging_address=prop["staging_address"], staging_sompi=prop["staging_amount"],
                   veto_row=prop["veto_index"], tier_k=prop["required_k"],
                   delay_daa=prop["delay_blocks"])
    finally:
        ws.close()
    finish(a, {"step": "4: v2 UNVAULT (%s)" % a.label, "cases": [rec]})


def cmd_veto_stripped(a):
    vault, prop = load(a)
    sp = v2.staging_params(vault, prop)
    redeem = S.staging_script(sp)
    tid = bytes.fromhex(vault["veto_table_id_hex"])
    secrets = [V.veto_secret(bytes.fromhex(x), tid, prop["veto_index"])
               for x in vault["veto_seeds_hex"]]
    unlock = S.unlock_staging_veto({i: secrets[i] for i in range(vault["veto_m"])}, redeem,
                                   len(secrets))
    cold = bytes.fromhex(vault["cold_spk_hex"])
    ws = connect(rh.NODE)
    try:
        us = staging_utxos(ws, prop)
        if not us:
            raise SystemExit("nothing at the staging address")
        u = us[0]
        spk_len = len(S.p2sh_spk(redeem)[0])

        def relayable(amount):
            tx = v2._tx([v2._in(u["txid"].hex(), u["index"], unlock, 10)],
                        [v2._out(cold, amount)])
            return rh.model_of(tx, [u["amount"]], [spk_len])["model_gate"] == "pass"
        if a.cold_amount:
            amount, what = a.cold_amount, "cold gets %d sompi, the rest is fee" % a.cold_amount
        elif a.over_cap:
            amount = u["amount"] - vault["staging_fee_cap"] - 1
            what = "fee = staging fee cap + 1 sompi"
        else:
            lo, hi = 1, u["amount"] - 1      # smallest amount the local mass gate accepts
            while lo < hi:
                mid = (lo + hi) // 2
                if relayable(mid):
                    hi = mid
                else:
                    lo = mid + 1
            amount, what = lo, "cold gets the smallest amount the local mass gate accepts"
        tx = v2._tx([v2._in(u["txid"].hex(), u["index"], unlock, 10)], [v2._out(cold, amount)])
        rec = rh.submit(ws, tx, "stripped veto: %s" % what, "rejected")
        rec.update(rh.model_of(tx, [u["amount"]], [spk_len]))
        rec.update(staging_utxo="%s:%d" % (u["txid"].hex(), u["index"]),
                   staging_sompi=u["amount"], paid_to_cold_sompi=amount,
                   staging_fee_cap_sompi=vault["staging_fee_cap"])
        rh.still_unspent(ws, rec, [(prop["staging_address"], u["txid"].hex(), u["index"])])
    finally:
        ws.close()
    finish(a, {"step": "4: stripped veto (%s)" % a.label, "cases": [rec]})


def cmd_veto_replay(a):
    """Extra, beyond the brief: staging 1's veto broadcast row 0's secrets. Try them on
    staging 2 with an otherwise honest veto (cold, ordinary fee). Per-staging veto
    secrets (WC-RT-67) say this must fail."""
    vault, prop = load(a)
    sp = v2.staging_params(vault, prop)
    redeem = S.staging_script(sp)
    tid = bytes.fromhex(vault["veto_table_id_hex"])
    secrets = [V.veto_secret(bytes.fromhex(x), tid, a.row) for x in vault["veto_seeds_hex"]]
    unlock = S.unlock_staging_veto({i: secrets[i] for i in range(vault["veto_m"])}, redeem,
                                   len(secrets))
    cold = bytes.fromhex(vault["cold_spk_hex"])
    spk_len = len(S.p2sh_spk(redeem)[0])
    ws = connect(rh.NODE)
    try:
        u = staging_utxos(ws, prop)[0]
        tx = v2._tx([v2._in(u["txid"].hex(), u["index"], unlock, 10)],
                    [v2._out(cold, u["amount"] - v2.SMALL_FEE)])
        rec = rh.submit(ws, tx, "veto of staging row %d using row %d's published secrets"
                        % (prop["veto_index"], a.row), "rejected")
        rec.update(rh.model_of(tx, [u["amount"]], [spk_len]))
        rh.still_unspent(ws, rec, [(prop["staging_address"], u["txid"].hex(), u["index"])])
    finally:
        ws.close()
    finish(a, {"step": "4 (extra): replayed veto secrets (%s)" % a.label, "cases": [rec]})


def cmd_veto(a):
    vault, prop = load(a)
    sp = v2.staging_params(vault, prop)
    spk_len = len(S.p2sh_spk(S.staging_script(sp))[0])
    ws = connect(rh.NODE)
    try:
        u = staging_utxos(ws, prop)[0]
        rec = via_tool(v2.cmd_veto, tool_args(a), "bound veto to cold (%s)" % a.label, "accepted",
                       ws, [(prop["staging_address"], u["txid"].hex(), u["index"])],
                       [(vault["cold_address"], 0)], [u["amount"]], [spk_len])
        rec.update(staging_sompi=u["amount"], cold_address=vault["cold_address"])
    finally:
        ws.close()
    finish(a, {"step": "4: bound veto (%s)" % a.label, "cases": [rec]})


def wait_for_delay(ws, prop):
    while True:
        us = staging_utxos(ws, prop)
        if not us:
            raise SystemExit("nothing at the staging address")
        lock = us[0]["daa"] + prop["delay_blocks"]
        d = rh.daa(ws)
        if d > lock + 2:
            return us, lock
        print("virtual DAA %d, completion at %d: %d to go" % (d, lock, lock - d))
        time.sleep(min(30, max(1, (lock - d) / 11)))


def cmd_complete_two_input(a):
    vault, prop = load(a)
    sp = v2.staging_params(vault, prop)
    redeem = S.staging_script(sp)
    unlock = S.unlock_staging_complete(redeem)
    spk_len = len(S.p2sh_spk(redeem)[0])
    ws = connect(rh.NODE)
    try:
        us, _ = wait_for_delay(ws, prop)
        if len(us) < 2:
            raise SystemExit("need a second UTXO at the staging address, found %d" % len(us))
        u0, u1 = us[0], us[1]
        lock = max(u0["daa"], u1["daa"]) + prop["delay_blocks"]
        while rh.daa(ws) <= lock + 2:      # both inputs past their own delay
            time.sleep(1)
        dests = v2.destinations_of(prop)
        tx = v2._tx([v2._in(u0["txid"].hex(), u0["index"], unlock, 10),
                     v2._in(u1["txid"].hex(), u1["index"], unlock, 10)],
                    [v2._out(spk, amt) for spk, amt in dests], lock_time=lock)
        rec = rh.submit(ws, tx, "two-input COMPLETE (the second input is a small UTXO "
                                "sent to the staging address)", "rejected")
        rec.update(rh.model_of(tx, [u0["amount"], u1["amount"]], [spk_len, spk_len]))
        rec.update(input0="%s:%d" % (u0["txid"].hex(), u0["index"]), input0_sompi=u0["amount"],
                   input1="%s:%d" % (u1["txid"].hex(), u1["index"]), input1_sompi=u1["amount"])
        rh.still_unspent(ws, rec, [(prop["staging_address"], u0["txid"].hex(), u0["index"]),
                                   (prop["staging_address"], u1["txid"].hex(), u1["index"])])
    finally:
        ws.close()
    finish(a, {"step": "4: two-input COMPLETE (%s)" % a.label, "cases": [rec]})


def cmd_complete(a):
    vault, prop = load(a)
    sp = v2.staging_params(vault, prop)
    spk_len = len(S.p2sh_spk(S.staging_script(sp))[0])
    ws = connect(rh.NODE)
    try:
        us, lock = wait_for_delay(ws, prop)
        u = us[0]
        dest_addr = a.dest_address
        rec = via_tool(v2.cmd_complete, tool_args(a),
                       "COMPLETE, honest, single input (%s)" % a.label, "accepted", ws,
                       [(prop["staging_address"], u["txid"].hex(), u["index"])],
                       [(dest_addr, 0)], [u["amount"]], [spk_len])
        rec.update(staging_sompi=u["amount"], completion_lock_time=lock,
                   other_staging_address_utxos=len(us) - 1)
        rec["extra_utxo_untouched"] = (len(us) < 2 or rh.utxo_present(
            ws, prop["staging_address"], us[1]["txid"].hex(), us[1]["index"]))
    finally:
        ws.close()
    finish(a, {"step": "4: COMPLETE (%s)" % a.label, "cases": [rec]})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["prove", "unvault", "veto-stripped", "veto-replay", "veto",
                                    "complete-two-input", "complete"])
    ap.add_argument("--vault", required=True)
    ap.add_argument("--proposal", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--export", default=None)
    ap.add_argument("--dest-address", default=None)
    ap.add_argument("--cold-amount", type=int, default=0,
                    help="veto-stripped: pay cold exactly this many sompi")
    ap.add_argument("--row", type=int, default=0, help="veto-replay: the table row whose secrets to replay")
    ap.add_argument("--over-cap", action="store_true",
                    help="veto-stripped: leave the staging fee cap plus one sompi as fee")
    a = ap.parse_args()
    {"prove": cmd_prove, "unvault": cmd_unvault, "veto-stripped": cmd_veto_stripped, "veto-replay": cmd_veto_replay,
     "veto": cmd_veto, "complete-two-input": cmd_complete_two_input,
     "complete": cmd_complete}[a.cmd](a)


if __name__ == "__main__":
    main()
