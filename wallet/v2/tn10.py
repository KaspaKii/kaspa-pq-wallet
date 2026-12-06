#!/usr/bin/env python3
"""v2 corporate vault on testnet-10: pin, fund, unvault, complete, veto.

TESTNET-10 ONLY.

The v2 flow has an ordering problem that this module exists to make
unmissable. The vault address commits to the policy hash and the guest image;
the STAGING address commits to the destinations, the delay, the veto set and
the cold script. The proof binds the vault outpoint AND the staging output.
So the order is forced:

    pin the vault  ->  fund it  ->  pin the proposal (which fixes the staging
    address)  ->  prove against the real outpoint  ->  UNVAULT  ->  wait the
    tier's delay  ->  COMPLETE   (or VETO at any point before that)

Any of those artefacts recomputed differently at any later step produces a
different address and an unspendable UTXO, so both the vault and the proposal
are written to disk once and re-read, never recomputed from memory.

  pin       python3 -m wallet.v2.tn10 pin --policy-hash <hex> --cold <addr>
  show      python3 -m wallet.v2.tn10 show
  propose   python3 -m wallet.v2.tn10 propose --to <addr>:<sompi> [--to ...] \
                --proposal-id <id> --memo <text> --valid-window <n>
  env       python3 -m wallet.v2.tn10 env     (prints the prover environment)
  unvault   python3 -m wallet.v2.tn10 unvault --export-dir <dir> [--submit]
  complete  python3 -m wallet.v2.tn10 complete [--submit]
  veto      python3 -m wallet.v2.tn10 veto [--submit]
            python3 -m wallet.v2.tn10 veto --unvault-sigscript <hex> [--submit]
                (a staging nobody showed you: a policy-3 unvault publishes it)

A policy-3 vault (30 Oct, docs/STAGING-BINDING.md) commits its veto table,
cold and fee caps in the policy, takes a fresh veto row per staging, and
publishes the staging script in every unvault. --replace on any submitting
command sends an RBF replacement instead.

Copyright (c) 2026 KiiLabs.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet import pqvault as pv                                   # noqa: E402
from wallet.kaspa_address import address_to_script_pubkey, encode_p2sh_address  # noqa: E402
from wallet.tn10 import sighash as sh                              # noqa: E402
from wallet.tn10.broker import connect, _rpc                       # noqa: E402
from wallet.tn10.fund import fetch_utxos, kas                      # noqa: E402
from wallet.tn10.vault_params import path_b_kwargs, recovery_destination  # noqa: E402
from wallet.v2 import binding as B                                 # noqa: E402
from wallet.v2 import scripts as S                                 # noqa: E402
from wallet.v2 import veto as V                                    # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_VAULT = os.path.join(HERE, "..", "tn10", "keys", "tn10-v2-vault.testnet-only.json")
DEFAULT_PROPOSAL = os.path.join(HERE, "..", "tn10", "keys", "tn10-v2-proposal.testnet-only.json")
NODE = "ws://127.0.0.1:18210"

# Drill ladder. Amounts in sompi; the delays are deliberately short so the
# staging window is minutes on testnet. A real corporate ladder uses hours to
# days, and the delay is what the veto window is made of, so shortening it is
# exactly the thing not to copy into production.
DEFAULT_TIERS = "1000000000000:2:600,10000000000000:3:4320,unbounded:5:17280"

UNVAULT_FEE = 100_000_000        # 1 KAS: the zk spend is ~223 KB and ~474k grams
SMALL_FEE = 1_000_000            # 0.01 KAS for the keyless follow-ups


def _load_json(path):
    with open(path) as fh:
        return json.load(fh)


def parse_tiers(spec):
    out = []
    for t in spec.split(","):
        mx, k, d = t.split(":")
        out.append(B.Tier(B.UNBOUNDED if mx == "unbounded" else int(mx), int(k), int(d)))
    return out


def write_once(path, obj):
    if os.path.exists(path):
        raise SystemExit("refusing to redefine %s (delete it deliberately if you mean to)" % path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")


def vault_params(d):
    return S.VaultParamsV2(
        policy_hash=bytes.fromhex(d["policy_hash_hex"]),
        image_id=bytes.fromhex(d["image_id_hex"]),
        control_id=bytes.fromhex(d["control_id_hex"]),
        recovery_hashes=[bytes.fromhex(x) for x in d["recovery_hashes_hex"]],
        recovery_m=d["recovery_m"],
        recovery_lock_daa=d["recovery_lock_daa"],
        control_id_in_witness=d.get("script_variant") == "control_id_in_witness",
        staging_in_witness=is_v3(d),
        **path_b_kwargs(d)
    )


def is_v3(vault):
    """Policy version 3 (30 Oct, WC-RT-66/67): the policy commits the veto
    table, veto N and M, the table id, cold and two fee caps; each staging
    takes its own row of veto hashes; and the unvault publishes the staging
    script. Absent means the original policy, whose veto hashes are the same
    for every staging."""
    return vault.get("policy_version") == 3


def staging_policy(vault):
    return B.StagingPolicy(
        vault["veto_n"], vault["veto_m"], bytes.fromhex(vault["veto_table_id_hex"]),
        bytes.fromhex(vault["veto_root_hex"]), bytes.fromhex(vault["cold_spk_hex"]),
        vault["unvault_fee_cap"], vault["staging_fee_cap"])


def veto_rows(vault):
    """The vault's veto table. TN10 rebuilds it from the seeds the
    descriptor holds; in production each vetoer publishes its column once
    and keeps its seed."""
    rows = V.rows_from_seeds([bytes.fromhex(x) for x in vault["veto_seeds_hex"]],
                             bytes.fromhex(vault["veto_table_id_hex"]))
    if V.root(rows).hex() != vault["veto_root_hex"]:
        raise SystemExit("veto seeds do not give the descriptor's veto root")
    return rows


def staging_params(vault, prop):
    if not is_v3(vault):
        return S.StagingParams(
            destinations_digest=bytes.fromhex(prop["destinations_digest_hex"]),
            dest_count=len(prop["destinations"]),
            delay_blocks=prop["delay_blocks"],
            veto_hashes=[bytes.fromhex(x) for x in vault["veto_hashes_hex"]],
            veto_m=vault["veto_m"],
            cold_spk=bytes.fromhex(vault["cold_spk_hex"]),
        )
    # WC-RT-67: this staging's own row of the committed table, checked
    # against the root here as the guest will check it.
    k = prop["veto_index"]
    row = [bytes.fromhex(x) for x in prop["veto_hashes_hex"]]
    path = [bytes.fromhex(x) for x in prop["veto_path_hex"]]
    if len(row) != vault["veto_n"] or not V.verify(k, row, path,
                                                   bytes.fromhex(vault["veto_root_hex"])):
        raise SystemExit("the proposal's veto row %d is not in this vault's veto table" % k)
    return S.StagingParams(
        destinations_digest=bytes.fromhex(prop["destinations_digest_hex"]),
        dest_count=len(prop["destinations"]),
        delay_blocks=prop["delay_blocks"],
        veto_hashes=row,
        veto_m=vault["veto_m"],
        cold_spk=bytes.fromhex(vault["cold_spk_hex"]),
        veto_max_fee=vault["staging_fee_cap"],
    )


def next_veto_index(vault, proposal_path):
    """The lowest row no proposal for this vault has used. Reusing a row
    whose veto was broadcast makes that staging vetoable by anyone, so rows
    are never reused, whatever happened to the proposal that took one."""
    used = set()
    folder = os.path.dirname(os.path.abspath(proposal_path))
    for name in os.listdir(folder):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(folder, name)) as f:
                other = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(other, dict) and other.get("vault_address") == vault["address"] \
                and "veto_index" in other:
            used.add(int(other["veto_index"]))
    k = max(used) + 1 if used else 0
    if k >= V.TABLE_SIZE:
        raise SystemExit("this vault has used all %d veto rows; pin a new vault"
                         % V.TABLE_SIZE)
    return k


def destinations_of(prop):
    return [(bytes.fromhex(spk), amt) for spk, amt in prop["destinations"]]


# --------------------------------------------------------------------- pin
def cmd_pin(a):
    tiers = parse_tiers(a.tiers)
    # N here is the POLICY key count (how many ML-DSA signers exist), not
    # the recovery secret count. A tier may not demand more signatures than
    # the policy has keys.
    B.validate_tiers(tiers, a.policy_n)
    rec = [os.urandom(32) for _ in range(a.recovery_n)]
    # WC-RT-67: one seed per vetoer, from which every staging's veto secret
    # is derived (wallet/v2/veto.py). The cli makes them before it asks the
    # prover for the policy, which commits their table's root.
    seeds = ([bytes.fromhex(x) for x in a.veto_seeds] if getattr(a, "veto_seeds", None)
             else [os.urandom(32) for _ in range(a.veto_n)])
    if len(seeds) != a.veto_n:
        raise SystemExit("expected %d veto seeds" % a.veto_n)
    table_id = (bytes.fromhex(a.veto_table_id) if getattr(a, "veto_table_id", None)
                else os.urandom(32))
    cold_ver, cold_script = address_to_script_pubkey(a.cold)
    try:
        policy = B.StagingPolicy(
            a.veto_n, a.veto_m, table_id, V.root(V.rows_from_seeds(seeds, table_id)),
            pv.spk_to_bytes(cold_ver, cold_script),
            getattr(a, "unvault_fee_cap", None) or B.DEFAULT_UNVAULT_FEE_CAP,
            getattr(a, "staging_fee_cap", None) or B.DEFAULT_STAGING_FEE_CAP)
        if B.check_new_staging_policy(
                policy, getattr(a, "allow_bare_key_recovery", False)) != "p2sh":
            print("WARNING: cold is a bare public key, published by every unvault. "
                  "Rehearsal only.")
    except ValueError as e:
        raise SystemExit("staging policy refused: %s" % e)
    # WC-RT-38: the tier ladder IS part of the policy commitment, and the
    # delay it carries is the entire veto window. Storing the ladder next to
    # an opaque policy hash means editing one integer silently sets the veto
    # window to zero, with nothing to catch it: the delay reaches the chain
    # only through the staging script's blake2b hash, which no verifier can
    # invert. So recompute the hash here from the ladder and the keys.
    pk_hashes = [bytes.fromhex(x) for x in _load_json(a.pk_hashes)]
    recomputed = B.policy_hash_v3(tiers, pk_hashes, policy)
    # The prover's own hash, when given, is a cross-check of its
    # implementation; the wallet's recomputation is what the descriptor holds.
    if a.policy_hash and recomputed.hex() != a.policy_hash:
        raise SystemExit(
            "policy hash mismatch: these tiers, keys and veto set give %s, the "
            "prover reported %s. The ladder and the policy must be the same object."
            % (recomputed.hex(), a.policy_hash))
    d = {
        "WARNING": "TESTNET-10 ONLY. Throwaway keys on a networked machine.",
        "network": a.network,
        "script_variant": "control_id_in_witness",
        "tiers": a.tiers,
        "policy_n": a.policy_n,
        "policy_version": 3,
        "policy_hash_hex": recomputed.hex(),
        "pk_hashes_hex": [h.hex() for h in pk_hashes],
        "image_id_hex": a.image_id,
        "control_id_hex": a.control_id,
        "recovery_secrets_hex": [s.hex() for s in rec],
        "recovery_hashes_hex": [pv.sha256(s).hex() for s in rec],
        "recovery_m": a.recovery_m,
        "recovery_lock_daa": a.recovery_lock,
        "veto_seeds_hex": [s.hex() for s in seeds],
        "veto_n": policy.veto_n,
        "veto_m": policy.veto_m,
        "veto_table_id_hex": policy.table_id.hex(),
        "veto_root_hex": policy.veto_root.hex(),
        "cold_address": a.cold,
        "cold_spk_hex": policy.cold_spk.hex(),
        "unvault_fee_cap": policy.unvault_fee_cap,
        "staging_fee_cap": policy.staging_fee_cap,
    }
    # WC-RT-65: RECOVER pays only this. Cold by default: it is already the
    # place this vault trusts with a veto.
    try:
        d.update(recovery_destination(getattr(a, "recovery_to", None) or a.cold,
                                      pv.DEFAULT_RECOVERY_MAX_FEE,
                                      getattr(a, "allow_bare_key_recovery", False)))
    except ValueError as e:
        raise SystemExit("recovery destination refused: %s" % e)
    script, h = S.vault_spk(vault_params(d))
    d["address"] = encode_p2sh_address(h, a.network)
    d["vault_script_bytes"] = len(S.vault_script(vault_params(d)))
    write_once(a.vault, d)
    show_vault(d)


def show_vault(d):
    print("network:        %s" % d["network"])
    print("tiers:          %s  (over %d policy keys)" % (d["tiers"], d.get("policy_n", 5)))
    print("policy_hash:    %s" % d["policy_hash_hex"])
    print("image_id:       %s" % d["image_id_hex"])
    print("script variant: %s" % d.get("script_variant"))
    print("recovery:       %d-of-%d, horizon DAA %d"
          % (d["recovery_m"], len(d["recovery_hashes_hex"]), d["recovery_lock_daa"]))
    if is_v3(d):
        print("veto:           %d-of-%d, a fresh row per staging (root %s...), cold %s"
              % (d["veto_m"], d["veto_n"], d["veto_root_hex"][:16], d["cold_address"]))
        print("fee caps:       unvault %d, veto and complete %d sompi"
              % (d["unvault_fee_cap"], d["staging_fee_cap"]))
    else:
        print("veto:           %d-of-%d, cold %s; LEGACY: one veto set for every "
              "staging, amount unbound (WC-RT-66/67)"
              % (d["veto_m"], len(d["veto_hashes_hex"]), d["cold_address"]))
    print("recovery to:    %s" % d.get("recovery_address",
                                       "UNBOUND, front-runnable (WC-RT-65); roll this vault"))
    print("vault script:   %d bytes" % d["vault_script_bytes"])
    print("VAULT ADDRESS:  %s" % d["address"])


# ---------------------------------------------------------------- propose
def verify_policy(vault):
    """Recompute the policy hash from the recorded ladder and keys. Cheap, and
    it is the only thing standing between an edited descriptor and a veto
    window of zero."""
    tiers = parse_tiers(vault["tiers"])
    pk_hashes = [bytes.fromhex(x) for x in vault["pk_hashes_hex"]]
    if is_v3(vault):
        if "veto_seeds_hex" in vault:
            veto_rows(vault)                    # seeds give the recorded root
        got = B.policy_hash_v3(tiers, pk_hashes, staging_policy(vault)).hex()
    else:
        got = B.policy_hash_v2(tiers, pk_hashes).hex()
    if got != vault["policy_hash_hex"]:
        raise SystemExit("descriptor tampered or stale: tiers and keys give %s, "
                         "it claims %s" % (got, vault["policy_hash_hex"]))
    return tiers


def cmd_propose(a):
    vault = _load_json(a.vault)
    tiers = verify_policy(vault)
    ws = connect(a.node)
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
        utxos = fetch_utxos(ws, vault["address"])
    finally:
        ws.close()
    if not utxos:
        raise SystemExit("fund %s first" % vault["address"])
    u = utxos[0]
    total_in = u["amount"]

    dests = []
    for spec in a.to:
        addr, amt = spec.rsplit(":", 1)
        ver, script = address_to_script_pubkey(addr)
        dests.append((pv.spk_to_bytes(ver, script), int(amt)))
    staging_amt = total_in - UNVAULT_FEE
    dest_total = sum(a for _, a in dests)
    completion_fee = staging_amt - dest_total
    if completion_fee <= 0:
        raise SystemExit("destinations total %d, which leaves no completion fee "
                         "out of the %d staged" % (dest_total, staging_amt))
    if is_v3(vault):
        # WC-RT-66: the guest refuses an unvault or completion fee over the
        # policy's caps, so refuse here, before anyone signs.
        if UNVAULT_FEE > vault["unvault_fee_cap"]:
            raise SystemExit("the unvault fee %d exceeds this vault's cap %d"
                             % (UNVAULT_FEE, vault["unvault_fee_cap"]))
        if completion_fee > vault["staging_fee_cap"]:
            raise SystemExit(
                "the destinations leave %d sompi as completion fee, over this vault's "
                "cap of %d. Add a change destination so the fee is no larger than "
                "the cap." % (completion_fee, vault["staging_fee_cap"]))

    # WC-RT-39: the completion transaction must be gated HERE, before the
    # proposal is written, because the staging script commits to the exact
    # destination amounts. If the completion cannot pay its own relay fee, or
    # its storage mass exceeds the block limit, there is no second chance: the
    # funds reach staging and the only remaining exit is a veto to cold. The
    # completion fee used to be a hard-coded constant, which made that trap
    # reachable with two ordinary 1 KAS destinations.
    tier = B.select_tier(tiers, total_in)
    veto_fields = {}
    if is_v3(vault):
        # WC-RT-67: this staging's own row of the vault's veto table.
        k = next_veto_index(vault, a.proposal)
        rows = veto_rows(vault)
        veto_fields = {"vault_address": vault["address"], "veto_index": k,
                       "veto_hashes_hex": [h.hex() for h in rows[k]],
                       "veto_path_hex": [x.hex() for x in V.path(rows, k)]}
    sp_probe = staging_params(vault, dict(
        veto_fields, destinations_digest_hex=B.outputs_digest(dests).hex(),
        destinations=[[spk.hex(), amt] for spk, amt in dests],
        delay_blocks=tier.delay_blocks))
    probe_unlock = S.unlock_staging_complete(S.staging_script(sp_probe))
    try:
        _, min_completion_fee = pv.gate_spend(
            1, [(len(probe_unlock), len(S.staging_address_spk(sp_probe)[0]), staging_amt)],
            [(len(spk) - 2, amt) for spk, amt in dests],
            completion_fee, budget_units=10)
    except ValueError as e:
        raise SystemExit(
            "these destinations produce a completion transaction that cannot "
            "be broadcast, and the staging script would commit to them "
            "permanently: %s\nReduce the destination total so more is left "
            "for the completion fee, or use fewer and larger destinations "
            "(storage mass is dominated by the smallest output)." % e)
    print("completion fee: %d sompi (minimum %d)" % (completion_fee, min_completion_fee))
    prop = {
        "WARNING": "TESTNET-10 ONLY.",
        "proposal_id": a.proposal_id,
        "memo": a.memo,
        "vault_outpoint": {"txid": u["txid"].hex(), "index": u["index"]},
        "input_amount": total_in,
        "destinations": [[spk.hex(), amt] for spk, amt in dests],
        "destinations_digest_hex": B.outputs_digest(dests).hex(),
        "required_k": tier.k,
        "delay_blocks": tier.delay_blocks,
        "valid_from": daa + a.valid_from_offset,
        "valid_until": daa + a.valid_from_offset + a.valid_window,
        "staging_amount": staging_amt,
        "completion_fee": completion_fee,
        "context_digest_hex": B.context_digest(a.proposal_id, a.memo).hex(),
    }
    prop.update(veto_fields)
    sp = staging_params(vault, prop)
    script, h = S.staging_address_spk(sp)
    prop["staging_script_hex"] = script.hex()
    prop["staging_address"] = encode_p2sh_address(h, vault["network"])
    prop["staging_redeem_bytes"] = len(S.staging_script(sp))
    write_once(a.proposal, prop)
    show_proposal(vault, prop)


def show_proposal(vault, p):
    print("proposal:       %s  (%s)" % (p["proposal_id"], p["memo"]))
    print("vault utxo:     %s:%d  %s" % (p["vault_outpoint"]["txid"], p["vault_outpoint"]["index"],
                                         kas(p["input_amount"])))
    print("tier:           K=%d, delay %d blocks" % (p["required_k"], p["delay_blocks"]))
    print("valid window:   DAA %d .. %d" % (p["valid_from"], p["valid_until"]))
    print("destinations:   %d totalling %s" % (len(p["destinations"]),
                                               kas(sum(a for _, a in p["destinations"]))))
    print("staging:        %s to %s" % (kas(p["staging_amount"]), p["staging_address"]))


def prover_env(vault, p):
    """The environment the v2 prover needs, built in ONE place.

    Every variable here is either folded into the 226-byte journal or fed to
    the staging script the guest rebuilds. A single wrong one is not caught
    until the precompile rejects a ~223 KB transaction that has already been
    broadcast and paid for. Two copies of this list is one copy too many, so
    the CLI calls this rather than keeping its own.
    """
    if is_v3(vault):
        return dict(_prover_env_common(vault, p), **{
            # WC-RT-66/67: the policy's veto configuration, and this
            # staging's row of its table with the path the guest checks.
            "PQ_VETO_N": str(vault["veto_n"]),
            "PQ_VETO_M": str(vault["veto_m"]),
            "PQ_VETO_TABLE_ID": vault["veto_table_id_hex"],
            "PQ_VETO_ROOT": vault["veto_root_hex"],
            "PQ_COLD_SPK": vault["cold_spk_hex"],
            "PQ_UNVAULT_FEE_CAP": str(vault["unvault_fee_cap"]),
            "PQ_STAGING_FEE_CAP": str(vault["staging_fee_cap"]),
            # the guest derives the digest itself and caps the completion fee
            "PQ_DESTS": ",".join("%s:%d" % (spk, amt) for spk, amt in p["destinations"]),
            "PQ_VETO_INDEX": str(p["veto_index"]),
            "PQ_VETO_HASHES": ",".join(p["veto_hashes_hex"]),
            "PQ_VETO_PATH": ",".join(p["veto_path_hex"]),
        })
    # A policy-2 vault: what the guest before 30 Oct read. The rebuilt
    # prover no longer embeds that guest (docs/STAGING-BINDING.md).
    return dict(_prover_env_common(vault, p), **{
        # WC-RT-59: the guest rebuilds the staging script from these and
        # refuses an output that is not its P2SH, so the receipt attests the
        # veto window rather than each signer being trusted to derive it.
        "PQ_DEST_DIGEST": p["destinations_digest_hex"],
        "PQ_DEST_COUNT": str(len(p["destinations"])),
        "PQ_VETO_HASHES": ",".join(vault["veto_hashes_hex"]),
        "PQ_VETO_M": str(vault["veto_m"]),
        "PQ_COLD_SPK": vault["cold_spk_hex"],
    })


def sign_request(vault, p):
    """What an offline v2 signer is handed (HS-1, `sign_proposal sign-v2`):
    the prover's environment plus the policy's key hashes, so the signer
    rebuilds the policy hash, the preimage and the staging script itself
    rather than trusting this machine. Nothing in it is secret: prover_env
    carries no veto seed and no recovery secret, and the veto hashes and
    path are published on chain by the unvault. Policy version 3 only; the
    signer implements no other."""
    if not is_v3(vault):
        raise ValueError("offline v2 signing needs a policy-3 vault")
    return dict(prover_env(vault, p), PQ_PK_HASHES=",".join(vault["pk_hashes_hex"]))


def _prover_env_common(vault, p):
    return {
        "PQ_TIERS": vault["tiers"],
        "PQ_TXID": p["vault_outpoint"]["txid"],
        "PQ_INDEX": str(p["vault_outpoint"]["index"]),
        "PQ_AMOUNT": str(p["input_amount"]),
        "PQ_OUT": "0:%s:%d" % (p["staging_script_hex"], p["staging_amount"]),
        "PQ_VALID_FROM": str(p["valid_from"]),
        "PQ_VALID_UNTIL": str(p["valid_until"]),
        "PQ_PROPOSAL_ID": p["proposal_id"],
        "PQ_MEMO": p["memo"],
    }


def cmd_env(a):
    e = prover_env(_load_json(a.vault), _load_json(a.proposal))
    items = list(e.items())
    for i, (k, v) in enumerate(items):
        quoted = v if re.match(r"^[A-Za-z0-9_,:.-]+$", v) else json.dumps(v)
        print("%s=%s%s" % (k, quoted, " \\" if i < len(items) - 1 else ""))


# ------------------------------------------------------------------ spends
def _rd(d, name):
    with open(os.path.join(d, name + ".hex")) as f:
        return bytes.fromhex(f.read().strip().replace("\n", ""))


def _tx(inputs, outputs, lock_time=0):
    return {"version": 1, "inputs": inputs, "outputs": outputs, "lockTime": lock_time,
            "subnetworkId": "00" * 20, "gas": 0, "payload": "", "mass": 0, "verboseData": None}


def _in(txid_hex, index, sig_script, budget, sequence=0):
    return {"previousOutpoint": {"transactionId": txid_hex, "index": index},
            "signatureScript": sig_script.hex(), "sequence": sequence,
            "sigOpCount": 0, "computeBudget": budget, "verboseData": None}


def _out(spk_bytes_with_ver, amount):
    ver = int.from_bytes(spk_bytes_with_ver[:2], "big")
    return {"value": amount,
            "scriptPublicKey": sh.spk_to_rpc(ver, spk_bytes_with_ver[2:]),
            "verboseData": None, "covenant": None}


def _gate(inputs, outputs, fee, budget):
    """inputs: [(sig_script_len, spk_script_len, amount)]
       outputs: [(spk_script_len, amount)]"""
    try:
        m, min_fee = pv.gate_spend(1, inputs, outputs, fee, budget_units=budget)
    except ValueError as e:
        raise SystemExit("local gate refused this transaction: %s" % e)
    print("mass:           size %d B, compute %d/%d, transient %d/%d, storage %d/%d, fee %d (min %d)"
          % (m["size"], m["compute"], pv.BLOCK_COMPUTE_LIMIT, m["transient"],
             pv.BLOCK_TRANSIENT_LIMIT, m["storage"], pv.BLOCK_STORAGE_LIMIT, fee, min_fee))


def require_open_window(node, p):
    """Refuse an unvault whose proposal window has closed. `valid_until` is in
    the signed journal but no script can enforce it (Kaspa can say not before,
    never not after), so this refusal is the coordinator half the design relies
    on (docs/V2-ARCHITECTURE.md). It binds this tooling only: consensus still
    accepts a transaction submitted by other means, which is what the veto
    window is for."""
    ws = connect(node)
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
    finally:
        ws.close()
    if daa > p["valid_until"]:
        raise SystemExit(
            "the proposal's window closed at DAA %d and the node is at %d, so the "
            "unvault will not be submitted. If nothing is staged from it, delete "
            "the proposal file and propose again; --valid-window sets how long "
            "the next one stays open." % (p["valid_until"], daa))


def cmd_unvault(a):
    vault, p = _load_json(a.vault), _load_json(a.proposal)
    verify_policy(vault)
    vp = vault_params(vault)
    ctx = _load_json(os.path.join(a.export_dir, "v2_context.json"))
    # WC-RT-40: every one of these is folded into the 226-byte journal, so a
    # mismatch in any of them fails inside the precompile AFTER a ~223 KB
    # transaction has been broadcast. The earlier version of this check
    # covered four of them and claimed to cover all.
    for key, want, got in (
            ("policy hash", vault["policy_hash_hex"], ctx["policy_hash_hex"]),
            ("staging script", p["staging_script_hex"], ctx["staging_script_hex"]),
            ("outpoint txid", p["vault_outpoint"]["txid"], ctx["txid_hex"]),
            ("outpoint index", p["vault_outpoint"]["index"], ctx["outpoint_index"]),
            ("input amount", p["input_amount"], ctx["input_amount"]),
            ("staging amount", p["staging_amount"], ctx["staging_amt"]),
            ("staging spk version", 0, ctx["staging_ver"]),
            ("valid from", p["valid_from"], ctx["valid_from"]),
            ("valid until", p["valid_until"], ctx["valid_until"]),
            ("context digest", p["context_digest_hex"], ctx["context_digest_hex"])):
        if want != got:
            raise SystemExit("proof does not match the proposal: %s %r != %r" % (key, got, want))
    if _rd(a.export_dir, "image").hex() != vault["image_id_hex"]:
        raise SystemExit("proof image id does not match the funded vault")
    # WC-RT-62: the control id goes into the WITNESS, so it is not covered by
    # the address and nothing upstream forces the descriptor to agree with the
    # receipt. A wrong one fails inside the precompile after a ~223 KB
    # transaction has been broadcast and paid for. Checked here, where it is
    # free. This is also the good news the witness form was for: the address
    # is unaffected, so correcting the descriptor is the whole fix.
    export_control = _rd(a.export_dir, "control_id").hex()
    if export_control != vault["control_id_hex"]:
        raise SystemExit(
            "control id mismatch: the proof carries %s, the descriptor claims "
            "%s.\nThis vault keeps control_id in the witness, so its address is "
            "NOT affected: set control_id_hex to the proof's value and the same "
            "funds spend normally." % (export_control, vault["control_id_hex"]))

    redeem = S.vault_script(vp)
    unlock = S.unlock_vault_unvault_for(
        vp, _rd(a.export_dir, "claim"),
        int.from_bytes(_rd(a.export_dir, "control_index"), "little"),
        _rd(a.export_dir, "control_digests"), _rd(a.export_dir, "seal"),
        p["valid_from"], p["valid_until"], bytes.fromhex(p["context_digest_hex"]), redeem,
        # S-1: published for the vetoers, who may never see this proposal
        staging_redeem=S.staging_script(staging_params(vault, p)) if vp.staging_in_witness
        else None)
    staging_spk = pv.spk_to_bytes(0, bytes.fromhex(p["staging_script_hex"]))
    budget = pv.compute_budget_units()
    fee = p["input_amount"] - p["staging_amount"]
    _gate([(len(unlock), len(S.vault_spk(vp)[0]), p["input_amount"])],
          [(len(bytes.fromhex(p["staging_script_hex"])), p["staging_amount"])], fee, budget)
    tx = _tx([_in(p["vault_outpoint"]["txid"], p["vault_outpoint"]["index"], unlock, budget)],
             [_out(staging_spk, p["staging_amount"])],
             lock_time=p["valid_from"])
    if a.submit:
        require_open_window(a.node, p)      # a proof can outlast the window
        gate = getattr(a, "gate", None)
        if gate:
            gate(tx)    # S3: the operator's spend policy, from `pq vault unvault`
    return _finish(a, tx, "UNVAULT")


def cmd_complete(a):
    vault, p = _load_json(a.vault), _load_json(a.proposal)
    verify_policy(vault)
    sp = staging_params(vault, p)
    redeem = S.staging_script(sp)
    unlock = S.unlock_staging_complete(redeem)
    dests = destinations_of(p)
    u = _staging_utxo(a, p)
    lock_time = u["daa"] + p["delay_blocks"]
    if a.submit and u["virtual_daa"] <= lock_time:
        # X12: refused here, in one line, rather than by the node in a traceback
        raise SystemExit("the veto window has not elapsed: %d blocks to go, so nothing "
                         "was sent. Re-run after DAA %d."
                         % (lock_time - u["virtual_daa"] + 1, lock_time))
    fee = u["amount"] - sum(amt for _, amt in dests)
    _gate([(len(unlock), len(S.staging_address_spk(sp)[0]), u["amount"])],
          [(len(spk) - 2, amt) for spk, amt in dests], fee, 10)
    print("timelock:       staging born at DAA %d + %d = %d"
          % (u["daa"], p["delay_blocks"], lock_time))
    tx = _tx([_in(u["txid"].hex(), u["index"], unlock, 10)],
             [_out(spk, amt) for spk, amt in dests], lock_time=lock_time)
    return _finish(a, tx, "COMPLETE")


def rogue_staging(vault, unvault_sig_script):
    """Red team S-1: what a vetoer needs to veto a staging nobody showed it,
    read from the unvault's own signature script. Returns (redeem, row,
    staging address). The row is found from the vault's own seeds."""
    redeem = S.staging_redeem_from_unvault(unvault_sig_script)
    tid = bytes.fromhex(vault["veto_table_id_hex"])
    for x in vault["veto_seeds_hex"]:
        k = V.find_row(redeem, bytes.fromhex(x), tid)
        if k is not None:
            break
    else:
        raise SystemExit("that staging script carries none of this vault's veto hashes")
    _, h = S.p2sh_spk(redeem)
    return redeem, k, encode_p2sh_address(h, vault.get("network", "testnet"))


def cmd_veto(a):
    vault = _load_json(a.vault)
    verify_policy(vault)
    if getattr(a, "unvault_sigscript", None):
        # A staging this operator never proposed: the unvault published it.
        if not is_v3(vault):
            raise SystemExit("only a policy-3 vault publishes its staging script")
        redeem, k, staging_address = rogue_staging(
            vault, bytes.fromhex(a.unvault_sigscript))
        p, sp_bound, cap = ({"staging_address": staging_address, "veto_index": k},
                            True, vault["staging_fee_cap"])
        print("staging:        %s, veto row %d (from the unvault's witness)"
              % (staging_address, k))
    else:
        p = _load_json(a.proposal)
        sp = staging_params(vault, p)
        redeem, sp_bound, cap = S.staging_script(sp), sp.bound, sp.veto_max_fee
    if is_v3(vault):
        # WC-RT-67: this staging's own secrets; they veto nothing else.
        tid = bytes.fromhex(vault["veto_table_id_hex"])
        secrets = [V.veto_secret(bytes.fromhex(x), tid, p["veto_index"])
                   for x in vault["veto_seeds_hex"]]
    else:
        secrets = [bytes.fromhex(x) for x in vault["veto_secrets_hex"]]
    chosen = {i: secrets[i] for i in range(vault["veto_m"])}
    unlock = S.unlock_staging_veto(chosen, redeem, len(secrets))
    u = _staging_utxo(a, p)
    cold = bytes.fromhex(vault["cold_spk_hex"])
    fee = SMALL_FEE
    if sp_bound:
        # WC-RT-66: refuse here what the script refuses, before the veto
        # secrets are on the wire.
        try:
            pv.check_recovery_spend(argparse.Namespace(
                recovery_spk=cold, recovery_max_fee=cap),
                u["amount"], [(cold, u["amount"] - fee)])
        except ValueError as e:
            raise SystemExit("refusing before the veto secrets are used: %s" % e)
    _gate([(len(unlock), len(S.p2sh_spk(redeem)[0]), u["amount"])],
          [(len(cold) - 2, u["amount"] - fee)], fee, 10)
    tx = _tx([_in(u["txid"].hex(), u["index"], unlock, 10)],
             [_out(cold, u["amount"] - fee)])
    return _finish(a, tx, "VETO")


RECOVERY_COMPUTE_BUDGET = 10        # the RECOVER branch runs no zk opcode


def held_recovery_secrets(vault):
    """The recovery secrets this descriptor holds, by slot, each checked
    against its hash. X10: once the secrets are with their holders, a
    descriptor holds only those written back by `custody rebuild --into`, and
    RECOVER needs any M of them. Too few is refused before anything is built."""
    held = {}
    for i, x in enumerate(vault.get("recovery_secrets_hex") or []):
        if not x:
            continue
        sec = bytes.fromhex(x)
        if pv.sha256(sec).hex() != vault["recovery_hashes_hex"][i]:
            raise SystemExit("recovery secret %d does not match its own hash" % i)
        held[i] = sec
    if len(held) < vault["recovery_m"]:
        raise SystemExit(
            "this descriptor holds %d of the %d recovery secrets RECOVER needs. Write "
            "them back from their holders' files with:  python3 -m "
            "wallet.tn10.custody rebuild --shares <files> --into <descriptor>"
            % (len(held), vault["recovery_m"]))
    return held


def cmd_recover(a):
    """v2 RECOVER: M-of-N recovery secrets past the absolute horizon, no zk.

    The same argument as v1's Path B. If the consensus verifier ever stops
    accepting these receipts, this branch is the only way out of a funded
    vault, and a branch that has never been executed is a claim rather than a
    hatch. Note what it does NOT do: recovery bypasses the veto set, so
    whoever holds M recovery secrets can move the money without a delay. That
    is the price of having an escape hatch at all, and it is why the horizon
    sits far enough out that a live vault is rolled before it arrives.
    """
    vault = _load_json(a.vault)
    verify_policy(vault)
    vp = vault_params(vault)
    redeem = S.vault_script(vp)
    # WC-RT-33 (v2 half): re-derive rather than trust. Broadcasting against a
    # script that is not the funded one burns the recovery preimages for
    # nothing, and they are single-use in spirit.
    _, h = S.vault_spk(vp)
    derived = encode_p2sh_address(h, vault.get("network", "testnet"))
    if derived != vault["address"]:
        raise SystemExit("re-derived vault address %s != the descriptor's %s"
                         % (derived, vault["address"]))
    held = held_recovery_secrets(vault)                 # X10
    chosen = dict(sorted(held.items())[:vault["recovery_m"]])
    unlock = S.unlock_vault_recover_for(vp, chosen, redeem)

    ws = connect(a.node)
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
        utxos = fetch_utxos(ws, vault["address"])
    finally:
        ws.close()
    horizon = vault["recovery_lock_daa"]
    print("vault:          %s" % vault["address"])
    print("virtual DAA:    %d" % daa)
    print("recovery at:    %d (%s)"
          % (horizon, "reached" if daa > horizon else "%d blocks to go" % (horizon - daa + 1)))
    if not utxos:
        raise SystemExit("no UTXO at the vault address")
    u = utxos[0]
    if len(utxos) > 1:
        print("NOTE:           %d UTXOs here; this recovers the first only, so "
              "re-run until empty" % len(utxos))
    print("utxo:           %s:%d  %s" % (u["txid"].hex(), u["index"], kas(u["amount"])))
    if a.submit and daa <= horizon:
        raise SystemExit("the horizon has not been reached (%d blocks to go); "
                         "consensus would reject this as not-finalized. Re-run "
                         "after DAA %d." % (horizon - daa + 1, horizon + 1))

    dest = a.dest or vault.get("recovery_address")
    if not dest:
        raise SystemExit("this vault's RECOVER is unbound: pass --dest")
    dest_ver, dest_script = address_to_script_pubkey(dest)
    fee = SMALL_FEE
    amount = u["amount"] - fee
    if amount <= 0:
        raise SystemExit("fee exceeds the vault balance")
    # WC-RT-65: refuse here, not after the secrets are on the wire.
    try:
        bound = pv.check_recovery_spend(
            vp, u["amount"], [(pv.spk_to_bytes(dest_ver, dest_script), amount)])
    except ValueError as e:
        raise SystemExit("refusing before the recovery secrets are used: %s" % e)
    if not bound:
        print("WARNING:        this vault's RECOVER binds no output (WC-RT-65); once "
              "broadcast, anyone who sees the secrets can redirect it")
    _gate([(len(unlock), len(S.vault_spk(vp)[0]), u["amount"])],
          [(len(dest_script), amount)], fee, RECOVERY_COMPUTE_BUDGET)
    print("recovering:     %s to %s" % (kas(amount), dest))
    tx = _tx([_in(u["txid"].hex(), u["index"], unlock, RECOVERY_COMPUTE_BUDGET)],
             [_out(pv.spk_to_bytes(dest_ver, dest_script), amount)],
             lock_time=horizon)
    return _finish(a, tx, "RECOVER")


def _staging_utxo(a, p):
    ws = connect(a.node)
    try:
        utxos = fetch_utxos(ws, p["staging_address"])
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
    finally:
        ws.close()
    if not utxos:
        raise SystemExit("no UTXO at the staging address %s" % p["staging_address"])
    print("virtual DAA:    %d" % daa)
    return dict(utxos[0], virtual_daa=daa)


def _node_says(e):
    """The node's own words from a refused RPC, without the envelope."""
    m = re.search(r"'message': '(.*?)'(?:, '|})", str(e))
    text = m.group(1) if m else str(e)
    return re.sub(r"^Rejected transaction [0-9a-f]{64}: ", "", text)


def _finish(a, tx, label):
    if not a.submit:
        print("\nDRY RUN (%s). Pass --submit to broadcast." % label)
        return
    ws = connect(a.node)
    try:
        if getattr(a, "replace", False):
            res = _rpc(ws, "submitTransactionReplacement", {"transaction": tx})
        else:
            res = _rpc(ws, "submitTransaction", {"transaction": tx, "allowOrphan": False})
        print("%s SUBMITTED: %s" % (label, json.dumps(res)))
        return res
    except RuntimeError as e:
        # X12: a refusal from the node is an answer, not a crash. One line.
        said = _node_says(e)
        if "no double spending transaction" in said:
            said += " (nothing is pending to replace: submit without --replace)"
        raise SystemExit("%s refused by the node: %s" % (label, said))
    finally:
        ws.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["pin", "show", "propose", "env", "unvault",
                                    "complete", "veto", "recover"])
    ap.add_argument("--vault", default=DEFAULT_VAULT)
    ap.add_argument("--proposal", default=DEFAULT_PROPOSAL)
    ap.add_argument("--node", default=NODE)
    ap.add_argument("--network", default="testnet")
    ap.add_argument("--tiers", default=DEFAULT_TIERS)
    ap.add_argument("--policy-hash")
    ap.add_argument("--pk-hashes", help="JSON list of the policy pk hashes, "
                                        "written by the prover's policy mode")
    ap.add_argument("--image-id")
    ap.add_argument("--control-id")
    ap.add_argument("--cold")
    ap.add_argument("--recovery-to", help="pin: the only address RECOVER can pay "
                                          "(WC-RT-65); default --cold")
    ap.add_argument("--allow-bare-key-recovery", action="store_true",
                    help="pin: accept a bare public key as the recovery destination")
    ap.add_argument("--policy-n", type=int, default=5)
    ap.add_argument("--recovery-n", type=int, default=3)
    ap.add_argument("--recovery-m", type=int, default=2)
    ap.add_argument("--recovery-lock", type=int, default=536_500_000)
    ap.add_argument("--veto-n", type=int, default=3)
    ap.add_argument("--veto-m", type=int, default=2)
    ap.add_argument("--to", action="append", default=[])
    ap.add_argument("--dest", help="recover: the address to sweep the vault to")
    ap.add_argument("--proposal-id", default="PROP-TN10-0001")
    ap.add_argument("--memo", default="")
    ap.add_argument("--valid-from-offset", type=int, default=0)
    ap.add_argument("--valid-window", type=int, default=200_000)
    ap.add_argument("--export-dir")
    ap.add_argument("--submit", action="store_true")
    ap.add_argument("--replace", action="store_true",
                    help="submit as a replacement (RBF), to raise a pending "
                         "transaction's fee; plain submits refuse a double spend")
    ap.add_argument("--unvault-sigscript",
                    help="veto: the signature script of an unvault you were not "
                         "shown; a policy-3 unvault publishes its staging script")
    a = ap.parse_args()

    if a.cmd == "pin":
        for req in ("policy_hash", "pk_hashes", "image_id", "control_id", "cold"):
            if not getattr(a, req):
                raise SystemExit("pin needs --%s" % req.replace("_", "-"))
        cmd_pin(a)
    elif a.cmd == "show":
        show_vault(_load_json(a.vault))
        if os.path.exists(a.proposal):
            print()
            show_proposal(_load_json(a.vault), _load_json(a.proposal))
    elif a.cmd == "propose":
        if not a.to:
            raise SystemExit("propose needs at least one --to <addr>:<sompi>")
        cmd_propose(a)
    elif a.cmd == "env":
        cmd_env(a)
    elif a.cmd == "unvault":
        if not a.export_dir:
            raise SystemExit("unvault needs --export-dir")
        cmd_unvault(a)
    elif a.cmd == "complete":
        cmd_complete(a)
    elif a.cmd == "recover":
        if not a.dest:
            raise SystemExit("recover needs --dest <address>")
        cmd_recover(a)
    else:
        cmd_veto(a)


if __name__ == "__main__":
    main()
