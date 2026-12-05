#!/usr/bin/env python3
"""TN10 token-spend runbook helper (no keys, no silent broadcast).

    python3 -m wallet.tn10.token_runbook <pin|receive|build|attach|submit|mark-done>

See docs/RUNBOOK-TN10-TOKEN.md.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import argparse
import binascii
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from wallet.gate import run_gate
from wallet.biometric import require_device_auth, AuthDeviceError
from wallet.auditlog import AuditLog
from wallet.velocity import VelocityLog, VelocityRefuse
from wallet.harden import read_json_limited, write_secret_file
from wallet.kcc20 import TokenTemplate
from wallet.network import Policy
from wallet.pending import PendingJournal
from wallet.pins import TemplatePins
from wallet.pqvault import VaultParams
from wallet.tn10.vault_params import v1_shape_kwargs
from wallet.broadcast import tx_binding_digest
from wallet.token_spend import (
    build_final_token_spend,
    build_token_spend,
    script_hash_owner_from_params,
)
from wallet.assets import AssetId, AssetKind, TokenPosition, loads_inventory, dumps_inventory


def die(msg):
    print("error: %s" % msg, file=sys.stderr)
    raise SystemExit(1)


def cmd_pin(a):
    with open(a.artifact) as f:
        art = json.load(f)
    t = TokenTemplate.from_artifact(art)
    pins = TemplatePins.load(a.pins)
    th = t.template_hash.hex() if t.template_hash else die("artifact has no template_hash")
    pins.pin(t.shape, a.name, th, len(t.prefix), len(t.suffix),
             notes="pinned from %s" % a.artifact)
    digest = pins.save(a.pins, checksum_out=a.checksum)
    print("pinned %s shape=%s hash=%s" % (a.name, t.shape, th))
    print("wrote %s  checksum %s" % (a.pins, digest))
    return 0


def cmd_receive(a):
    inv_path = "%s.tokens.json" % a.vault
    inv = loads_inventory(open(inv_path).read()) if os.path.exists(inv_path) else None
    if inv is None:
        from wallet.assets import Inventory
        inv = Inventory()
    aid = AssetId(AssetKind.KCC20, template_hash=b"\x00" * 32 if not a.template_hash_hex
                  else bytes.fromhex(a.template_hash_hex),
                  covenant_id=bytes.fromhex(a.cov_id) if a.cov_id else None)
    # normalize: require template hash if provided
    if a.template_hash_hex:
        aid = AssetId(AssetKind.KCC20,
                      template_hash=bytes.fromhex(a.template_hash_hex),
                      covenant_id=bytes.fromhex(a.cov_id) if a.cov_id else None)
    pos = TokenPosition(aid, a.amount, consensus_secured=True,
                        note="tn10 receive")
    inv.add(pos)
    with open(inv_path, "w") as f:
        f.write(dumps_inventory(inv))
    print("recorded %s units in %s" % (a.amount, inv_path))
    return 0


def _load_vault_params(path):
    with open(path) as f:
        d = json.load(f)
    # descriptor fields used by pipeline.params_from when available
    try:
        from wallet.pipeline import proposal as P  # noqa
        from wallet import cli as _cli
    except Exception:
        pass
    return d


def cmd_build(a):
    try:
        sess = require_device_auth(min_level="pin")
    except AuthDeviceError as e:
        die("AUTH_DEVICE: %s" % e)
    with open(a.descriptor) as f:
        d = read_json_limited(a.descriptor)
    # Minimal VaultParams from descriptor (v1 keys)
    p = VaultParams(
        scheme=0x01,
        pk_hash=bytes.fromhex(d["policy_hash_hex"] if "policy_hash_hex" in d
                              else d.get("pk_hash_hex", d.get("pk_hash", "00" * 32))),
        image_id=bytes.fromhex(d.get("image_id_hex", d.get("image_id", "00" * 32))),
        control_id=bytes.fromhex(d.get("control_id_hex", d.get("control_id", "00" * 32))),
        recovery_hash=bytes.fromhex(d.get("recovery_hash_hex", d.get("recovery_hash", "00" * 32))),
        recovery_lock_time=int(d.get("recovery_lock_daa", 500_000_000)),
        control_id_in_witness=bool(d.get("control_id_in_witness", True)),
        **v1_shape_kwargs(d)                    # WC-RT-65/70: part of the owner hash
    )
    prefix = bytes.fromhex(a.template_prefix_hex)
    suffix = bytes.fromhex(a.template_suffix_hex)
    th = bytes.fromhex(a.template_hash_hex) if a.template_hash_hex else None
    shape = a.shape
    t = TokenTemplate(prefix, suffix, shape=shape, template_hash=th, name=a.template_name)
    pins = TemplatePins.load(a.pins)
    owner = script_hash_owner_from_params(p)
    if shape == "final":
        tin = t.token_spk_final(a.amount, owner, owner_scheme=0x03)
        dest = bytes.fromhex(a.dest_owner)
        tx, meta = build_final_token_spend(
            t, p, tin, a.amount, bytes.fromhex(a.cov_id), dest, a.amount,
            vault_utxo={"txid": a.vault_txid, "index": a.vault_index,
                        "amount": a.vault_amount,
                        "token_txid": a.token_txid or a.vault_txid,
                        "token_index": a.token_index},
            fee_sompi=a.fee_sompi, pins=pins)
    else:
        from wallet.assets import IdentifierType
        tin = t.token_spk(owner, IdentifierType.SCRIPT_HASH, a.amount, False)
        dest = bytes.fromhex(a.dest_owner)
        tx, meta = build_token_spend(
            t, p, tin, a.amount, bytes.fromhex(a.cov_id), dest, a.amount,
            vault_utxo={"txid": a.vault_txid, "index": a.vault_index,
                        "amount": a.vault_amount,
                        "token_txid": a.token_txid or a.vault_txid,
                        "token_index": a.token_index},
            fee_sompi=a.fee_sompi, pins=pins)
    meta["tx_binding"] = tx_binding_digest(tx)
    out = {"tx": tx, "meta": meta, "descriptor": a.descriptor}
    with open(a.out, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print("wrote %s" % a.out)
    print("  journal_digest %s" % meta["journal_digest"])
    print("  tx_binding     %s" % meta["tx_binding"])
    print("next: ./pq review %s" % a.out)
    return 0


def cmd_attach(a):
    with open(a.spend) as f:
        bundle = json.load(f)
    export = a.export
    # Require proof export files to exist
    for n in ("claim", "control_index", "control_digests", "seal", "journal"):
        path = os.path.join(export, n)
        if not os.path.exists(path) and not os.path.exists(path + ".hex"):
            die("missing proof export file %s" % n)
    bundle["export_dir"] = export
    with open(a.spend, "w") as f:
        json.dump(bundle, f, indent=2, sort_keys=True)
    print("attached export %s to %s" % (export, a.spend))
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
    policy = Policy.load(a.policy)
    try:
        run_gate(tx=tx, meta=meta, policy=policy, network=a.network,
                 expected_binding=meta.get("tx_binding"),
                 amount_sompi=meta.get("kas_in"), kind="token")
    except Exception as e:
        die("GATE REFUSED: %s" % e)
    vel = VelocityLog("velocity.jsonl")
    try:
        vel.check(amount_sompi=int(meta.get("kas_in") or 0), kind="token")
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
    die("broadcast is owner-operated. Use the node's submitTransaction with the "
        "signed tx after verify_broadcast; this helper never sends keys or txs.")
    return 1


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
    rc = sub.add_parser("receive")
    rc.add_argument("--vault", required=True)
    rc.add_argument("--amount", type=int, required=True)
    rc.add_argument("--cov-id", default=None)
    rc.add_argument("--template-hash-hex", default=None)
    b = sub.add_parser("build")
    b.add_argument("--descriptor", required=True)
    b.add_argument("--dest-owner", required=True)
    b.add_argument("--amount", type=int, required=True)
    b.add_argument("--cov-id", required=True)
    b.add_argument("--template-prefix-hex", required=True)
    b.add_argument("--template-suffix-hex", required=True)
    b.add_argument("--template-hash-hex", default="")
    b.add_argument("--template-name", default="kcc20")
    b.add_argument("--shape", default="final", choices=("final", "legacy"))
    b.add_argument("--vault-txid", required=True)
    b.add_argument("--vault-index", type=int, default=0)
    b.add_argument("--vault-amount", type=int, required=True)
    b.add_argument("--token-txid", default="")
    b.add_argument("--token-index", type=int, default=0)
    b.add_argument("--fee-sompi", type=int, required=True)
    b.add_argument("--pins", default="pins.json")
    b.add_argument("--out", default="spend.json")
    at = sub.add_parser("attach")
    at.add_argument("--spend", required=True)
    at.add_argument("--export", required=True)
    sb = sub.add_parser("submit")
    sb.add_argument("--spend", required=True)
    sb.add_argument("--network", default="testnet-10")
    sb.add_argument("--policy", default="policy.json")
    sb.add_argument("--dry-run", action="store_true")
    sb.add_argument("--auth-token", default=None)
    sb.add_argument("--auth-token-store", default="auth.jsonl")
    md = sub.add_parser("mark-done")
    md.add_argument("--journal", default="pending.jsonl")
    md.add_argument("--op-id", required=True)
    md.add_argument("--txid", default="")
    a = ap.parse_args(argv)
    return {"pin": cmd_pin, "receive": cmd_receive, "build": cmd_build,
            "attach": cmd_attach, "submit": cmd_submit,
            "mark-done": cmd_mark_done}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
