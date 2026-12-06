#!/usr/bin/env python3
"""TN10 token-spend runbook: a legacy KCC-20 token out of a PQ token vault.

    python3 -m wallet.tn10.token_runbook <pin|mint|receive|build|prove|attach|submit|mark-done>

  pin      pin a compiled KCC-20 artifact (declared hash and the exact bytes)
  mint     testnet only: a genesis KCC-20 UTXO owned by a token vault, signed
           by the funding wallet
  build    the 2-in/2-out token spend from the node's UTXOs: spend.json
           (tx, meta, the prover's token leg)
  prove    prove_vault_tn10 on the leg (RISC0_DEV_MODE=1 with --dev)
  attach   the proof's unlock on input 0, after checking it proves this spend
  submit   the full gate (kind token, pins, ownership, binding), broadcast,
           then the node's UTXO set must hold the reviewed outputs

The zk spend path is unsound under RISC Zero GHSA-g6qg-9j8p-7j87 (docs/GAPS.md
G12): a token spend rides it, so this is a testnet demonstration, not a safe
token vault. See docs/RUNBOOK-TN10-TOKEN.md.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from wallet.gate import run_gate
from wallet.biometric import require_device_auth, AuthDeviceError
from wallet.auditlog import AuditLog
from wallet.velocity import VelocityLog, VelocityRefuse
from wallet.harden import read_json_limited
from wallet.kcc20 import TokenTemplate, MIN_KCC20_OUTPUT_SOMPI
from wallet.network import Policy
from wallet.pending import PendingJournal
from wallet.pins import TemplatePins
from wallet.token_spend import (
    TokenRefuse,
    attach_token_unlock,
    build_token_spend,
    require_pinned_template,
    script_hash_owner_from_params,
)
from wallet.assets import AssetId, AssetKind, IdentifierType, TokenPosition, loads_inventory, dumps_inventory

DEFAULT_NODE = "ws://127.0.0.1:18210"
# A token spend's fee mass is about 476,000 grams (the 222,668-byte seal and
# the zk input's 2,500 compute units dominate), 0.476 KAS at the 100,000
# sompi/kg relay floor. 0.6 KAS clears it; the build refuses less than the
# floor anyway.
DEFAULT_TOKEN_FEE = 60_000_000
# The token proof measured 44.2 min on testnet-10 on 6 December 2026
# (composite 39.5, compression 4.7) against 26.9 for the slowest KAS proof,
# so the session it starts under has to last longer than cli.PROOF_ALLOWANCE.
TOKEN_PROOF_ALLOWANCE = 3000


def die(msg):
    print("error: %s" % msg, file=sys.stderr)
    raise SystemExit(1)


def _node(a):
    from wallet.tn10.broker import connect
    return connect(getattr(a, "node", None) or os.environ.get("PQ_NODE", DEFAULT_NODE))


def _rpc(ws, method, params):
    from wallet.tn10.broker import _rpc as rpc
    return rpc(ws, method, params)


def _sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _home_short(path):
    """An absolute path, with the home folder written as ~ so a bundle or a
    record does not carry the account name. The loaders expand it back."""
    path = os.path.abspath(path)
    home = os.path.expanduser("~")
    if path == home or path.startswith(home + os.sep):
        return "~" + path[len(home):]
    return path


def load_template(artifact, pins_path):
    """The artifact's template, pinned and with a checked leader ABI, or a
    refusal. An unpinned template refuses here, before anything is built."""
    artifact = os.path.expanduser(artifact)
    pins_path = os.path.expanduser(pins_path) if pins_path else pins_path
    t = TokenTemplate.from_artifact(read_json_limited(artifact))
    if t.template_hash is None:
        die("artifact has no template_hash")
    if t.shape == "legacy" and t.leader_tag is None:
        die("TX_TOKEN_TEMPLATE: the artifact's transfer entry is not the checked "
            "__leader_transfer(State[], sig, byte) shape")
    pins = TemplatePins.load(pins_path)
    try:
        require_pinned_template(pins, t.shape, t.template_hash.hex(), t)
    except TokenRefuse as e:
        die("%s: %s" % (e.code, e))
    return t, pins


def load_vault(desc_path):
    """VaultParams from a token vault's descriptor, rechecked against its
    address: params that derive another address describe another vault."""
    from wallet import kaspa_address
    from wallet import pqvault as pv
    from wallet.tn10.vault_params import params_from
    desc_path = os.path.expanduser(desc_path)
    d = read_json_limited(desc_path)
    p = params_from(d)
    _, h = pv.p2sh_script_public_key(pv.redeem_script(p))
    if kaspa_address.encode_p2sh_address(h, d.get("network", "testnet")) != d["address"]:
        die("descriptor %s does not re-derive its own address" % desc_path)
    if not p.token_spend:
        die("TOKEN_NEEDS_SCHEME_03: %s is not a token vault (pq vault new --token)"
            % d["address"])
    return d, p


def token_address(template, owner, id_type, amount):
    from wallet import kaspa_address
    spk = template.token_spk(owner, id_type, amount, False)
    return kaspa_address.encode_p2sh_address(spk[2:34], "testnet"), spk


def owner_of(address):
    """A destination address as a KCC-20 owner: P2PK is a PUBKEY owner (the
    x-only key), P2SH a SCRIPT_HASH owner (the script hash)."""
    from wallet.kaspa_address import address_to_script_pubkey
    ver, spk = address_to_script_pubkey(address)
    if ver == 0 and len(spk) == 34 and spk[0] == 0x20 and spk[33] == 0xAC:
        return spk[1:33], IdentifierType.PUBKEY
    if ver == 0 and len(spk) == 35 and spk[:2] == b"\xaa\x20" and spk[34] == 0x87:
        return spk[2:34], IdentifierType.SCRIPT_HASH
    die("%s is neither P2PK nor P2SH; a KCC-20 owner is one or the other" % address)


def cmd_pin(a):
    art = read_json_limited(a.artifact)
    t = TokenTemplate.from_artifact(art)
    pins = TemplatePins.load(a.pins)
    th = t.template_hash.hex() if t.template_hash else die("artifact has no template_hash")
    pins.pin(t.shape, a.name, th, len(t.prefix), len(t.suffix),
             notes="pinned from %s (sha256 %s)" % (os.path.basename(a.artifact),
                                                   _sha256_file(a.artifact)),
             template_sha256_hex=t.local_digest().hex())
    digest = pins.save(a.pins, checksum_out=a.checksum)
    print("pinned %s shape=%s hash=%s" % (a.name, t.shape, th))
    print("  template bytes sha256 %s (prefix %d, suffix %d)"
          % (t.local_digest().hex(), len(t.prefix), len(t.suffix)))
    print("wrote %s  checksum %s" % (a.pins, digest))
    return 0


def cmd_mint(a):
    """Testnet only. One genesis KCC-20 output owned by the token vault
    (SCRIPT_HASH of its redeem script), not a minter, with the funding wallet's
    first input authorizing the covenant: covenant_id = H(that outpoint, the
    authorized outputs), which consensus recomputes."""
    from wallet.tn10 import fund
    from wallet.tn10 import sighash as sh
    from wallet import cli
    from wallet.kaspa_address import address_to_script_pubkey
    t, _ = load_template(a.artifact, a.pins)
    d, p = load_vault(a.descriptor)
    if d.get("network", "testnet") != "testnet":
        die("mint is a testnet rehearsal only")
    owner = script_hash_owner_from_params(p)
    taddr, tspk = token_address(t, owner, IdentifierType.SCRIPT_HASH, a.amount)
    secret, _, my_addr = cli.funding_wallet()
    ver, my_spk = address_to_script_pubkey(my_addr)
    ws = _node(a)
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
        ready, _ = fund.spendable(fund.fetch_utxos(ws, my_addr), daa)
        ready = [u for u in ready if not u.get("covenant_id")]
        chosen, got = fund.select(ready, a.carrier_sompi + a.fee_sompi + fund.CHANGE_FLOOR)
        cov = sh.covenant_id(chosen[0]["txid"], chosen[0]["index"],
                             [(0, a.carrier_sompi, 0, tspk)])
        outputs = [(tspk, 0, a.carrier_sompi, (0, cov)),
                   (my_spk, ver, got - a.carrier_sompi - a.fee_sompi)]
        tx = fund.build_signed(secret, my_spk, chosen, outputs, a.fee_sompi)
        rpc_tx = sh.to_rpc(tx)
        rec = {"kind": "kcc20-legacy genesis (testnet-10)",
               "artifact": os.path.basename(a.artifact),
               "artifact_sha256": _sha256_file(a.artifact),
               "template_hash": t.template_hash.hex(),
               "template_bytes_sha256": t.local_digest().hex(),
               "vault": d["address"], "owner_script_hash": owner.hex(),
               "identifier_type": "SCRIPT_HASH", "amount": a.amount, "is_minter": False,
               "token_address": taddr, "token_spk": tspk.hex(),
               "carrier_sompi": a.carrier_sompi, "fee_sompi": a.fee_sompi,
               "authorizing_outpoint": "%s:%d" % (chosen[0]["txid"].hex(), chosen[0]["index"]),
               "covenant_id": cov.hex(), "tx": rpc_tx}
        print("genesis  %d units to %s" % (a.amount, d["address"]))
        print("  token address %s" % taddr)
        print("  covenant id   %s" % cov.hex())
        if not a.submit:
            print("not sent (--submit sends it)")
        else:
            res = _rpc(ws, "submitTransaction", {"transaction": rpc_tx, "allowOrphan": False})
            txid = res.get("transactionId", "")
            rec["txid"] = txid
            print("sent     %s" % txid)
            rec["utxo_check"] = wait_for_outputs(ws, txid, [
                (0, taddr, a.carrier_sompi, cov.hex())])
        with open(a.out, "w") as f:
            json.dump(rec, f, indent=2, sort_keys=True)
        print("wrote %s" % a.out)
    finally:
        ws.close()
    return 0


def wait_for_outputs(ws, txid, want, timeout=60):
    """Poll the node's UTXO set until every (index, address, amount,
    covenant_id) is there under txid. Returns what was found; dies if any is
    missing at the timeout. This is the check that the node holds what was
    reviewed, not just that it said yes."""
    deadline = time.time() + timeout
    while True:
        found, missing = [], []
        for index, addr, amount, cov in want:
            res = _rpc(ws, "getUtxosByAddresses", {"addresses": [addr]})
            entries = res.get("entries", res) if isinstance(res, dict) else res
            hit = None
            for e in entries or []:
                op, ue = e["outpoint"], e["utxoEntry"]
                if op["transactionId"] == txid and int(op["index"]) == index:
                    hit = {"outpoint": "%s:%d" % (txid, index), "address": addr,
                           "amount": int(ue["amount"]),
                           "covenantId": ue.get("covenantId"),
                           "blockDaaScore": int(ue.get("blockDaaScore", 0))}
            if hit and hit["amount"] == amount and (hit["covenantId"] or None) == cov:
                found.append(hit)
            else:
                missing.append((index, addr, amount, cov, hit))
        if not missing:
            for h in found:
                print("  utxo     %s  %d sompi  covenant %s  at %s"
                      % (h["outpoint"], h["amount"], h["covenantId"], h["address"]))
            return found
        if time.time() > deadline:
            die("the node's UTXO set does not hold the reviewed outputs: %r" % (missing,))
        time.sleep(2)


def cmd_receive(a):
    inv_path = "%s.tokens.json" % a.vault
    inv = loads_inventory(open(inv_path).read()) if os.path.exists(inv_path) else None
    if inv is None:
        from wallet.assets import Inventory
        inv = Inventory()
    aid = AssetId(AssetKind.KCC20, template_hash=b"\x00" * 32 if not a.template_hash_hex
                  else bytes.fromhex(a.template_hash_hex),
                  covenant_id=bytes.fromhex(a.cov_id) if a.cov_id else None)
    pos = TokenPosition(aid, a.amount, consensus_secured=True,
                        note="tn10 receive")
    inv.add(pos)
    with open(inv_path, "w") as f:
        f.write(dumps_inventory(inv))
    print("recorded %s units in %s" % (a.amount, inv_path))
    return 0


def build_bundle(descriptor, artifact, pins_path, to, amount, fee_sompi,
                 cov_id_hex=None, node=None):
    """Everything the token spend needs, from the descriptor, the pinned
    artifact and the node: the vault's KAS UTXO (no covenant), the vault's
    token UTXO (with its covenant id), and the spend built over both."""
    t, pins = load_template(artifact, pins_path)
    d, p = load_vault(descriptor)
    owner = script_hash_owner_from_params(p)
    taddr, tspk = token_address(t, owner, IdentifierType.SCRIPT_HASH, amount)
    dest_owner, dest_type = owner_of(to)
    from wallet.tn10 import fund
    ws = _node(argparse.Namespace(node=node))
    try:
        kas = [u for u in fund.fetch_utxos(ws, d["address"]) if not u.get("covenant_id")]
        toks = [u for u in fund.fetch_utxos(ws, taddr) if u.get("covenant_id")]
    finally:
        ws.close()
    if not kas:
        die("vault %s has no KAS UTXO to authorize the spend" % d["address"])
    if cov_id_hex:
        toks = [u for u in toks if u["covenant_id"].hex() == cov_id_hex.lower()]
    if not toks:
        die("no KCC-20 UTXO of %d units owned by %s at %s" % (amount, d["address"], taddr))
    vu, tu = kas[0], toks[0]
    try:
        tx, meta = build_token_spend(
            t, p, tspk, amount, tu["covenant_id"], dest_owner, amount,
            dest_identifier_type=dest_type,
            vault_utxo={"txid": vu["txid"].hex(), "index": vu["index"], "amount": vu["amount"]},
            token_utxo={"txid": tu["txid"].hex(), "index": tu["index"], "amount": tu["amount"]},
            fee_sompi=fee_sompi, pins=pins, network="testnet", vault_address=d["address"])
    except TokenRefuse as e:
        die("%s: %s" % (e.code, e))
    return {"tx": tx, "meta": meta,
            "descriptor": _home_short(descriptor),
            "artifact": _home_short(artifact),
            "pins": _home_short(pins_path),
            "vault_address": d["address"], "token_address": taddr,
            "destination": to}


def cmd_build(a):
    try:
        require_device_auth(min_level="pin")
    except AuthDeviceError as e:
        die("AUTH_DEVICE: %s" % e)
    bundle = build_bundle(a.descriptor, a.artifact, a.pins, a.to, a.amount, a.fee_sompi,
                          cov_id_hex=a.cov_id, node=a.node)
    meta = bundle["meta"]
    with open(a.out, "w") as f:
        json.dump(bundle, f, indent=2, sort_keys=True)
    m = meta["masses"]
    vin = bundle["tx"]["inputs"][0]["previousOutpoint"]
    print("wrote %s" % a.out)
    print("  vault in       %s:%d  %d sompi" % (vin["transactionId"], vin["index"], meta["kas_in"]))
    print("  token in       %s:%d  carrier %d, %d units, covenant %s"
          % (meta["token_txid"], meta["token_index"], meta["token_carrier_sompi"],
             meta["token_amount"], meta["token_cov_id"]))
    print("  out0 token     %d units to %s, carrier %d" % (meta["token_amount"], a.to, meta["out0"]))
    print("  out1 change    %d sompi to the vault, fee %d" % (meta["out1"], meta["fee_sompi"]))
    print("  mass (%s) compute %d, transient %d, storage %d; relay floor %d sompi"
          % (meta["masses_basis"], m["compute"], m["transient"], m["storage"],
             meta["min_relay_fee_sompi"]))
    print("  journal_digest %s" % meta["journal_digest"])
    print("  tx_binding     %s" % meta["tx_binding"])
    print("next: ./pq review %s" % a.out)
    return 0


def prover_env(bundle, export_rel, leg_path):
    tx, meta = bundle["tx"], bundle["meta"]
    o0, o1 = tx["outputs"]
    vin = tx["inputs"][0]["previousOutpoint"]

    def out(o):
        spk = o["scriptPublicKey"]
        return "%d:%s:%d" % (int(spk[:4], 16), spk[4:], int(o["value"]))
    return {"PQ_KEYDIR": "keys/tn10-vault", "PQ_EXPORT": export_rel,
            "PQ_TXID": vin["transactionId"], "PQ_INDEX": str(vin["index"]),
            "PQ_AMOUNT": str(meta["kas_in"]), "PQ_OUT0": out(o0), "PQ_OUT1": out(o1),
            "PQ_TOKEN_LEG": leg_path, "PQ_TOKEN_CARRIER": str(meta["token_carrier_sompi"])}


def cmd_prove(a):
    from wallet import cli
    from wallet.token_spend import require_ready_to_prove
    bundle = read_json_limited(a.spend)
    meta = bundle["meta"]
    try:
        require_ready_to_prove(meta)
    except TokenRefuse as e:
        die("%s: %s" % (e.code, e))
    if not a.dev:
        policy = cli.vault_spend_policy()
        try:
            policy.require_utc_hour()
        except Exception as e:
            die("%s, so nothing was proved" % e)
        cli.require_session_for_proof(policy, allowance=TOKEN_PROOF_ALLOWANCE)
    name = a.export or ("token-%s%s" % (meta["journal_digest"][:12], "-dev" if a.dev else ""))
    export = os.path.join(cli.PROVER, "proof-export", name)
    leg_path = os.path.abspath(a.spend) + ".leg.json"
    with open(leg_path, "w") as f:
        json.dump(meta["token_leg"], f, indent=2, sort_keys=True)
    env = prover_env(bundle, os.path.relpath(export, cli.PROVER), leg_path)
    if a.dev:
        env["RISC0_DEV_MODE"] = "1"
    t0 = time.time()
    tail = cli.run(["cargo", "run", "--release", "--quiet", "--bin", "prove_vault_tn10"],
                   cwd=cli.PROVER, env=env, label="prove")
    print("  prover finished in %.1f min" % ((time.time() - t0) / 60))
    want = "journal_digest = %s" % meta["journal_digest"]
    if want not in "\n".join(tail or []):
        die("the prover committed a different journal than this spend's %s"
            % meta["journal_digest"])
    print("  journal digest matches the build: %s" % meta["journal_digest"])
    if a.dev:
        print("  dev mode: logic check only, no proof and no export written")
    else:
        print("  export %s" % _home_short(export))
    return 0


def cmd_attach(a):
    bundle = read_json_limited(a.spend)
    _, p = load_vault(bundle["descriptor"])
    try:
        tx, masses, min_fee = attach_token_unlock(bundle["tx"], bundle["meta"], a.export, p)
    except TokenRefuse as e:
        die("%s: %s" % (e.code, e))
    bundle["tx"] = tx
    bundle["export_dir"] = _home_short(a.export)
    bundle["meta"]["masses"] = masses
    bundle["meta"]["masses_basis"] = "attached unlock"
    bundle["meta"]["min_relay_fee_sompi"] = min_fee
    with open(a.spend, "w") as f:
        json.dump(bundle, f, indent=2, sort_keys=True)
    print("attached the unlock from %s to %s" % (a.export, a.spend))
    print("  input 0 unlock %d bytes; mass compute %d, transient %d, storage %d; "
          "relay floor %d, fee %d"
          % (len(tx["inputs"][0]["signatureScript"]) // 2, masses["compute"],
             masses["transient"], masses["storage"], min_fee, bundle["meta"]["fee_sompi"]))
    return 0


def cmd_submit(a):
    try:
        sess = require_device_auth(min_level="pin")
    except AuthDeviceError as e:
        die("AUTH_DEVICE: %s" % e)
    if getattr(a, "auth_token", None):
        from wallet.auth import AuthToken, AuthRefuse
        at = AuthToken(a.auth_token_store)
        with open(a.spend, "rb") as f:
            raw = f.read()
        bundle = json.loads(raw)
        msg = bytes.fromhex(bundle["meta"]["message_to_sign"])
        try:
            at.consume(a.auth_token, msg)
        except AuthRefuse as e:
            die("AUTH_REFUSE: %s" % e)
    with open(a.spend) as f:
        bundle = json.load(f)
    tx = bundle["tx"]
    meta = bundle["meta"]
    # The policy `pq vault spend` is gated by (PQ_POLICY, else the shipped
    # one), or the file named. A missing file refuses: Policy.load would
    # otherwise fall back to built-in defaults with no device, hours or
    # velocity rule.
    from wallet import cli
    policy_path = a.policy or cli.spend_policy_path()
    if not os.path.isfile(policy_path):
        die("no spend policy at %s; nothing was sent" % policy_path)
    policy = Policy.load(policy_path)
    t = pins = p = None
    if bundle.get("artifact") and bundle.get("descriptor"):
        t, pins = load_template(bundle["artifact"], bundle["pins"])
        _, p = load_vault(bundle["descriptor"])
    elif not a.dry_run:
        die("the bundle names no artifact and descriptor, so the template pin and the "
            "token ownership cannot be checked; nothing was sent")
    leaving = meta.get("kas_leaving_sompi", meta.get("kas_in"))
    try:
        res = run_gate(tx=tx, meta=meta, policy=policy, network=a.network,
                       pins=pins, template=t, vault_params=p,
                       expected_binding=meta.get("tx_binding"),
                       amount_sompi=leaving, kind="token")
    except Exception as e:
        die("GATE REFUSED: %s" % e)
    for c in res["checks"]:
        print("  ok  %-16s %s" % (c["check"], c.get("detail", "")))
    vel = VelocityLog.for_policy(policy)
    try:
        vel.check(amount_sompi=int(leaving or 0), kind="token")
    except VelocityRefuse as e:
        die("%s" % e)
    audit = AuditLog("audit.jsonl")
    audit.append("gate_ok", {
        "network": a.network,
        "tx_binding": meta.get("tx_binding"),
        "device_level": sess.get("level"),
    })
    if a.dry_run:
        print("gate ok; dry-run, not broadcast")
        return 0
    unlocks = [i.get("signatureScript") for i in tx.get("inputs") or []]
    if len(unlocks) != 2 or not all(unlocks):
        die("both inputs need their unlock (attach the proof first); nothing was sent")
    from wallet import kaspa_address
    o0, o1 = tx["outputs"]
    dest_addr = kaspa_address.encode_p2sh_address(
        bytes.fromhex(o0["scriptPublicKey"][4:])[2:34], "testnet")
    change = kaspa_address.encode_p2sh_address(
        bytes.fromhex(o1["scriptPublicKey"][4:])[2:34], "testnet")
    ws = _node(a)
    try:
        r = _rpc(ws, "submitTransaction", {"transaction": tx, "allowOrphan": False})
        txid = r.get("transactionId", "")
        print("sent     %s" % txid)
        if policy.data.get("require_velocity"):
            vel.record("token", int(leaving or 0), txid)
        found = wait_for_outputs(ws, txid, [
            (0, dest_addr, int(o0["value"]), meta["token_cov_id"]),
            (1, change, int(o1["value"]), None)])
    finally:
        ws.close()
    audit.append("token_spend_sent", {"txid": txid, "tx_binding": meta.get("tx_binding")})
    bundle["submitted"] = {"txid": txid, "utxos": found}
    with open(a.spend, "w") as f:
        json.dump(bundle, f, indent=2, sort_keys=True)
    return 0


def cmd_mark_done(a):
    j = PendingJournal(a.journal)
    j.mark_done(a.op_id, {"txid": a.txid})
    print("marked %s done" % a.op_id)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="token_runbook")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pin = sub.add_parser("pin")
    pin.add_argument("--artifact", required=True)
    pin.add_argument("--name", required=True)
    pin.add_argument("--pins", default="pins.json")
    pin.add_argument("--checksum", default="pins.sha256")
    mn = sub.add_parser("mint")
    mn.add_argument("--artifact", required=True)
    mn.add_argument("--pins", default="pins.json")
    mn.add_argument("--descriptor", required=True, help="the token vault's descriptor")
    mn.add_argument("--amount", type=int, required=True, help="token units")
    mn.add_argument("--carrier-sompi", type=int, default=MIN_KCC20_OUTPUT_SOMPI)
    mn.add_argument("--fee-sompi", type=int, default=1_000_000)
    mn.add_argument("--node", default=None)
    mn.add_argument("--out", default="mint.json")
    mn.add_argument("--submit", action="store_true")
    rc = sub.add_parser("receive")
    rc.add_argument("--vault", required=True)
    rc.add_argument("--amount", type=int, required=True)
    rc.add_argument("--cov-id", default=None)
    rc.add_argument("--template-hash-hex", default=None)
    b = sub.add_parser("build")
    b.add_argument("--descriptor", required=True)
    b.add_argument("--artifact", required=True)
    b.add_argument("--pins", default="pins.json")
    b.add_argument("--to", required=True, help="destination address (P2PK or P2SH)")
    b.add_argument("--amount", type=int, required=True, help="token units (the whole UTXO)")
    b.add_argument("--cov-id", default=None, help="pick the token UTXO with this covenant id")
    b.add_argument("--fee-sompi", type=int, default=DEFAULT_TOKEN_FEE)
    b.add_argument("--node", default=None)
    b.add_argument("--out", default="spend.json")
    pv_ = sub.add_parser("prove")
    pv_.add_argument("--spend", required=True)
    pv_.add_argument("--export", default=None, help="proof-export/<name> (default from the digest)")
    pv_.add_argument("--dev", action="store_true", help="RISC0_DEV_MODE=1 logic check, no real proof")
    at = sub.add_parser("attach")
    at.add_argument("--spend", required=True)
    at.add_argument("--export", required=True)
    sb = sub.add_parser("submit")
    sb.add_argument("--spend", required=True)
    sb.add_argument("--network", default="testnet-10")
    sb.add_argument("--policy", default=None,
                    help="default: PQ_POLICY, else the shipped spend policy")
    sb.add_argument("--node", default=None)
    sb.add_argument("--dry-run", action="store_true")
    sb.add_argument("--auth-token", default=None)
    sb.add_argument("--auth-token-store", default="auth.jsonl")
    md = sub.add_parser("mark-done")
    md.add_argument("--journal", default="pending.jsonl")
    md.add_argument("--op-id", required=True)
    md.add_argument("--txid", default="")
    a = ap.parse_args(argv)
    return {"pin": cmd_pin, "mint": cmd_mint, "receive": cmd_receive, "build": cmd_build,
            "prove": cmd_prove, "attach": cmd_attach, "submit": cmd_submit,
            "mark-done": cmd_mark_done}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
