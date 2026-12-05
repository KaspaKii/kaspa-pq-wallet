#!/usr/bin/env python3
"""TN10 dry-run for the first live spend.

Walks every step of a KAS Path A spend and a Final KCC-20 token spend,
printing the exact commands and writing unsigned payloads under
`tn10-dryrun/`. Never holds keys, never broadcasts.

    python3 -m wallet.tn10.dryrun_spend --network testnet-10
    python3 -m wallet.tn10.dryrun_spend --only kas|token|all

Exit 0 when the checklist is fully printed and artifacts written.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from wallet.network import Policy
from wallet.pins import TemplatePins
from wallet.auditlog import AuditLog
from wallet.velocity import VelocityLog

OUTDIR = "tn10-dryrun"


def hr(title):
    print()
    print("=" * 64)
    print(title)
    print("=" * 64)


def step(n, text, cmd=None):
    print("\n[%s] %s" % (n, text))
    if cmd:
        print("    $ %s" % cmd)


def write_json(path, obj):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
    print("    wrote %s" % path)


def check_env(network):
    hr("0. Environment and policy")
    problems = []
    pol = Policy.load("policy.json")
    print("  policy network      %s" % pol.network)
    print("  mainnet_enabled     %s" % pol.mainnet_enabled)
    print("  require_review_hash %s" % pol.data.get("require_review_hash"))
    print("  require_device_auth %s" % pol.data.get("require_device_auth"))
    if pol.network != network:
        problems.append("policy network %s != requested %s" % (pol.network, network))
    if network == "mainnet" and not pol.mainnet_enabled:
        problems.append("mainnet_enabled is false")
    # node
    node = os.environ.get("PQ_NODE", "http://127.0.0.1:18210")
    print("  node (env PQ_NODE)  %s" % node)
    try:
        import urllib.request
        urllib.request.urlopen(node, timeout=2)
        print("  node HTTP           reachable")
    except Exception as e:
        print("  node HTTP           NOT reachable (%s)" % e)
        problems.append("node not reachable at %s" % node)
    # guest
    guest = os.path.join("wallet", "guest-wallet", "src", "main.rs")
    if os.path.exists(guest):
        g = open(guest).read()
        if "blake2b_256" not in g:
            problems.append("guest missing blake2b_256")
        if "SCHEME_TOKEN" not in g:
            problems.append("guest missing token layout")
        else:
            print("  guest               token layout + blake2b present")
    # pins
    pins = TemplatePins.load("pins.json")
    n = sum(len(x) for x in pins.data.values())
    print("  pins                %d rows" % n)
    if problems:
        print()
        print("  PRECONDITION PROBLEMS:")
        for p in problems:
            print("    - %s" % p)
        print("  Continue for the checklist; fix these before a real broadcast.")
    return problems


def kas_path(network):
    hr("1. KAS Path A (v1 vault), first live spend")
    step("1.1", "Confirm vault is funded and listed",
         "./pq status")
    step("1.2", "Device auth session (policy may require it)",
         "./pq auth unlock --ttl 900 --level pin")
    step("1.3", "Propose / build the rolling spend (2 outputs: pay + change)",
         "./pq vault spend <name> 1 --to <dest> --fee 1")
    step("1.4", "Offline review (policy officer)",
         "./pq review spend.json   # or the proposal JSON the pipeline writes")
    step("1.5", "Collect K ML-DSA-44 signatures over message_to_sign",
         "# sign_proposal / pipeline: keys stay offline")
    step("1.6", "Prove (dev-mode first)",
         "RISC0_DEV_MODE=1 cargo run --release --bin prove_proposal witness.json proof-export/")
    step("1.7", "Rebuild the spend from the receipt export",
         "python3 -m wallet.tn10.build_spend ...   # or ./pq vault spend attach path")
    step("1.8", "Pre-broadcast gate",
         "./pq gate --meta spend.json --tx tx.json --network %s --kind vault" % network)
    step("1.9", "Broadcast (owner-operated) and record",
         "python3 -m wallet.tn10.token_runbook mark-done --op-id kas-1 --txid <txid>")
    step("1.10", "Drill",
         "./pq drill && ./pq status --security")

    write_json(os.path.join(OUTDIR, "kas_checklist.json"), {
        "network": network,
        "steps": [
            "status", "auth unlock", "vault spend", "review", "sign K",
            "prove", "attach", "gate", "broadcast", "drill",
        ],
        "artifacts": ["spend.json", "witness.json", "proof-export/", "tx.json"],
    })


def token_path(network):
    hr("2. Final KCC-20 token spend (scheme 0x03), first live token")
    step("2.1", "Pin the Final KCC-20 template (once)",
         "python3 -m wallet.tn10.token_runbook pin --artifact artifact.json --name kcc20-final-v1")
    step("2.2", "Record the token position after a receive",
         "python3 -m wallet.tn10.token_runbook receive --vault <name> --amount 5 "
         "--cov-id <hex32> --template-hash-hex <hex>")
    step("2.3", "Device auth",
         "./pq auth unlock --ttl 900")
    step("2.4", "Build unsigned token spend",
         "python3 -m wallet.tn10.token_runbook build --descriptor <vault.json> "
         "--dest-owner <hex32> --amount 5 --cov-id <hex32> "
         "--template-prefix-hex <hex> --template-suffix-hex <hex> "
         "--template-hash-hex <hex> --vault-txid <txid> --vault-amount <sompi> "
         "--fee-sompi 1000000 --out spend.json")
    step("2.5", "Offline review: must show bound token_out_spk",
         "./pq review spend.json")
    step("2.6", "Sign message_to_sign (K keys)",
         "# never sign journal_preimage alone")
    step("2.7", "Prove layout 3 guest (blake2b SPK reconstruction)",
         "RISC0_DEV_MODE=1 cargo run --release --bin prove_proposal witness.json proof-export/")
    step("2.8", "Attach export",
         "python3 -m wallet.tn10.token_runbook attach --spend spend.json --export proof-export/")
    step("2.9", "Gate (device auth + review + pins + binding + velocity)",
         "./pq gate --meta spend.json --tx spend.json --network %s --kind token --amount-sompi <kas_in>" % network)
    step("2.10", "Dry-run submit (never auto-broadcasts)",
         "python3 -m wallet.tn10.token_runbook submit --spend spend.json --network %s --dry-run" % network)
    step("2.11", "Owner broadcast, then",
         "python3 -m wallet.tn10.token_runbook mark-done --op-id token-1 --txid <txid>")

    # synthetic meta skeleton (no secrets)
    write_json(os.path.join(OUTDIR, "token_spend_template.json"), {
        "note": "filled by token_runbook build; this is the shape only",
        "meta_keys": [
            "journal_preimage", "journal_digest", "review_text",
            "review_digest", "message_to_sign", "tx_binding",
            "token_shape", "token_in_spk", "token_out_spk", "token_cov_id",
        ],
        "scheme": 3,
        "journal_len": 257,
        "network": network,
    })

    write_json(os.path.join(OUTDIR, "token_checklist.json"), {
        "network": network,
        "refuse_codes": [
            "TOKEN_TEMPLATE_UNPINNED", "TOKEN_REFUSE", "REVIEW_HASH_MISMATCH",
            "TXID_MISMATCH", "POLICY_REFUSE", "VALUE_CAP", "AUTH_DEVICE",
            "VELOCITY", "SIGHASH_NOT_ALL",
        ],
        "never_sign": "journal_preimage alone, only message_to_sign",
    })


def engine_gate():
    hr("3. Engine conformance (before any real value)")
    step("3.1", "Generate token fixture",
         "python3 wallet/gen_token_spend_fixture.py "
         "<rk>/crypto/txscript/tests/fixture_token.rs")
    step("3.2", "Copy and run token suite",
         "cargo test -p kaspa-txscript --test token_spend_conformance -- --nocapture")
    step("3.3", "Run pqvault suite",
         "cargo test -p kaspa-txscript --test pqvault_conformance -- --nocapture")
    step("3.4", "verify-pins",
         "python3 -m wallet.verify_pins")


def main(argv=None):
    ap = argparse.ArgumentParser(description="TN10 first-spend dry-run")
    ap.add_argument("--network", default="testnet-10",
                    choices=("testnet-10", "mainnet"))
    ap.add_argument("--only", default="all", choices=("kas", "token", "all"))
    a = ap.parse_args(argv)

    print("pq TN10 dry-run: unsigned, unbroadcast, no keys")
    os.makedirs(OUTDIR, exist_ok=True)
    problems = check_env(a.network)
    if a.only in ("kas", "all"):
        kas_path(a.network)
    if a.only in ("token", "all"):
        token_path(a.network)
    if a.only == "all":
        engine_gate()

    hr("Done")
    print("Artifacts under ./%s/" % OUTDIR)
    print("Next real actions are owner-operated: fund, sign, prove, broadcast.")
    if problems:
        print("Fix precondition problems first (listed in section 0).")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
