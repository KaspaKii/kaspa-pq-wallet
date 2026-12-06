#!/usr/bin/env python3
"""`pq vault ...` for the SLH-DSA vault (docs/SLH-DSA-VAULT.md). wallet/cli.py
hands an SLH-DSA descriptor, or `vault new --slh-dsa`, to these functions.
SLH-DSA-SHA2-128s is NIST security category 1. TESTNET-10 ONLY.

No signing key is read here: the networked machine holds public keys, the
descriptor (with the Path B recovery secret, as for every vault) and
signature files.

Copyright (c) 2026 KiiLabs.
"""
import json
import os
import time

from wallet import pqvault as pv
from wallet.slh import vault as V


# A horizon this close is a mistake: Path B would open almost at once (SLH review F4).
MIN_RECOVERY_BLOCKS = 600


def _load_json(path):
    with open(path) as fh:
        return json.load(fh)


def _cli():
    from wallet import cli
    return cli


def request_path(vault_path):
    stem = vault_path[:-len(".testnet-only.json")] if vault_path.endswith(".testnet-only.json") \
        else vault_path[:-5]
    return stem + "-slh-request.json"


def _vault_utxo(cli, d):
    ws = cli.node()
    try:
        us = cli.fetch_utxos(ws, d["address"])
        daa = int(cli._rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
    finally:
        ws.close()
    if not us:
        cli.die("vault %s is empty" % d["address"])
    if len(us) > 1:
        print("note: %d UTXOs at this vault; this spends the first, %s:%d"
              % (len(us), us[0]["txid"].hex(), us[0]["index"]))
    u = us[0]
    return {"txid": u["txid"].hex(), "index": int(u["index"]), "amount": int(u["amount"])}, daa


def cmd_new(a):
    cli = _cli()
    name = a.name or "slh-%d" % int(time.time())
    out = os.path.join(cli.KEYS, "%s.testnet-only.json" % name)
    if os.path.exists(out):
        cli.die("a vault called %r already exists" % name)
    if not a.pubkeys:
        cli.die("--slh-dsa needs --pubkeys: one slh-pubkey.json per signer, from\n"
                "       python3 -m wallet.slh.signer keygen <keydir>   (offline)")
    pks = []
    for p in a.pubkeys:
        rec = _load_json(p)
        if rec.get("kind") != "slh1-pubkey":
            cli.die("%s is not an SLH-DSA public key file" % p)
        pks.append(bytes.fromhex(rec["pk_hex"]))
    ws = cli.node()
    try:
        daa = int(cli._rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
    finally:
        ws.close()
    if a.recovery_blocks <= MIN_RECOVERY_BLOCKS:
        cli.die("--recovery-blocks %d: recovery must open more than %d blocks from now"
                % (a.recovery_blocks, MIN_RECOVERY_BLOCKS))
    horizon = daa + a.recovery_blocks
    recovery_to = a.recovery_to or cli.funding_wallet()[2]
    allow_bare = bool(a.allow_bare_key_recovery) or not a.recovery_to
    try:
        max_spend = cli.amount(a.max_spend_fee)
        cap = V.default_recovery_max_fee(a.k, pks, horizon, recovery_to, max_spend,
                                         allow_bare_key=allow_bare, allow_k3=a.allow_k3)
        d = V.new_descriptor(a.k, pks, horizon, recovery_to, cap, max_spend,
                             allow_bare_key=allow_bare, allow_k3=a.allow_k3)
    except ValueError as e:
        cli.die("vault refused: %s" % e)
    os.makedirs(cli.KEYS, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=2)
        f.write("\n")
    fit = d["fit"]
    print("SLH-DSA vault %s: %d-of-%d %s (NIST category %d)"
          % (name, d["k"], len(d["pubkeys_hex"]), d["param_set"], d["nist_category"]))
    print("address      %s" % d["address"])
    print("policy hash  %s   (every signer records it: --expect-policy)" % d["policy_hash_hex"])
    print("             and the address above: --expect-vault")
    print("redeem       %d B; worst-case spend %d B of signature script, %d B under the cap"
          % (d["redeem_bytes"], fit["unlock"], fit["sig_script_headroom"]))
    print("spend fee    at most %s KAS, in script; relay floor about %s KAS"
          % (V._kas(d["max_spend_fee"]), V._kas(fit["relay_floor_worst"])))
    print("recovery     after DAA %d (%s from now), only to %s"
          % (horizon, cli.human_blocks(a.recovery_blocks), recovery_to))
    print("recovery fee at most %s KAS, in script; its relay floor is about %s KAS"
          % (V._kas(d["recovery_max_fee"]), V._kas(fit["recovery_relay_floor"])))
    print()
    print("BACK UP %s BEFORE FUNDING." % out)
    print("It holds the only copy of the recovery preimage.")


def cmd_propose(a, name, path, d):
    cli = _cli()
    if len(a.to) != 1:
        cli.die("an SLH-DSA vault spend pays one destination and one change output")
    dest, amt = a.to[0].rsplit(":", 1)
    amt = cli.amount(amt)
    utxo, daa = _vault_utxo(cli, d)
    fee = cli.amount(a.fee) if a.fee else V.propose_fee(d)
    change_to = a.change or d["address"]
    change = utxo["amount"] - amt - fee
    if change <= 0:
        cli.die("vault holds %s; %s plus a %s fee leaves no change output"
                % (V._kas(utxo["amount"]), V._kas(amt), V._kas(fee)))
    try:
        req = V.build_request(d, utxo, [(dest, amt), (change_to, change)], fee)
        c = V.check_request(req, d["policy_hash_hex"], d["address"])
    except ValueError as e:
        cli.die("proposal refused: %s" % e)
    out = a.out or request_path(path)
    with open(out, "w") as f:
        json.dump(req, f, indent=1)
        f.write("\n")
    print(c.review)
    if change_to == d["address"]:
        print("note: change returns to this vault, whose recovery opens at DAA %d (now %d)."
              % (d["recovery_lock_daa"], daa))
        print("      To roll to a fresh horizon, --change <new vault address>.")
    print()
    print("wrote %s. Each offline signer runs:" % out)
    print("  python3 -m wallet.slh.signer sign %s <keydir> sig<slot>.json \\"
          % os.path.basename(out))
    print("      --expect-policy <policy hash> --expect-vault <vault address>   (from your key ceremony)")
    print("then here:  pq vault spend %s --sigs sig<a>.json sig<b>.json" % name)


def require_session(cli, policy):
    """S1: the device session, checked before the request is read or the
    operator asked to confirm. No proof follows, so X4's proof allowance does
    not apply; the gate checks the session again just before submit."""
    if not policy.data.get("require_device_auth"):
        return
    from wallet.biometric import require_device_auth, AuthDeviceError
    try:
        require_device_auth(min_level=policy.data.get("min_auth_level", "pin"))
    except AuthDeviceError as e:
        cli.die("AUTH_DEVICE: %s, so nothing was sent" % e)


def leaves_vault(d, c):
    """S1: the value this spend takes out of the vault, for the gate's value
    cap and the velocity log. v1 passes its whole input, since all of it goes
    elsewhere; here change may return to this same vault, which check_request
    pinned (T15), so that output is not counted."""
    from wallet import kaspa_address
    own = kaspa_address.address_to_script_pubkey(d["address"])
    return c.amount - sum(amt for ver, spk, amt in c.outputs if (ver, spk) == own)


def cmd_spend(a, name, path, d):
    cli = _cli()
    if not a.sigs:
        cli.die("an SLH-DSA vault spends with offline signatures:\n"
                "         pq vault propose %s --to <address>:<amount>\n"
                "         (offline) python3 -m wallet.slh.signer sign ...\n"
                "         pq vault spend %s --sigs sig0.json sig2.json" % (name, name))
    # S1: this spend was built and sent with no policy and no gate. It is now
    # held to the policy `pq vault spend` uses for v1 (X2), refused outside the
    # allowed hours (X6) or without a device session before anything else, and
    # gated again just before submit.
    policy = cli.vault_spend_policy()
    from wallet.network import PolicyRefuse
    try:
        policy.require_utc_hour()      # and again at the gate, after the prompt
    except PolicyRefuse as e:
        cli.die("%s: %s, so nothing was sent" % (e.code, e))
    require_session(cli, policy)       # and again at the gate
    rp = a.request or request_path(path)
    req = _load_json(rp)
    try:
        c = V.check_request(req, d["policy_hash_hex"], d["address"])
        sigs = [_load_json(p) for p in a.sigs]
        tx, meta = V.assemble_spend(c, sigs)
    except ValueError as e:
        cli.die("spend refused: %s" % e)
    utxo, _ = _vault_utxo(cli, d)
    if (utxo["txid"], utxo["index"]) != (req["outpoint"]["txid"], req["outpoint"]["index"]):
        cli.die("the vault's UTXO is %s:%d, not the one signed; propose again"
                % (utxo["txid"], utxo["index"]))
    print(c.review)
    m = meta["masses"]
    print("signers  slots %s" % meta["slots"])
    print("script   %d B unlock, %d units in the engine model, budget %d"
          % (meta["unlock_bytes"], meta["model_units"], meta["compute_budget"]))
    print("mass     compute %d/%d, transient %d/%d, storage %d/%d; relay floor %s KAS"
          % (m["compute"], pv.BLOCK_COMPUTE_LIMIT, m["transient"], pv.BLOCK_TRANSIENT_LIMIT,
             m["storage"], pv.BLOCK_STORAGE_LIMIT, V._kas(meta["min_relay_fee"])))
    from wallet.broadcast import tx_binding_digest
    reviewed = tx_binding_digest(tx)   # S1: the transaction the review above shows
    if not a.yes:
        cli.confirm("spend from %s" % name)

    # S1: the gate v1 goes through. Two of its checks are v1-shaped:
    # - The review hash (AUD-02) checks the zk journal's message_to_sign, which
    #   binds the review text into what the guest signs. SLH-DSA signers sign
    #   the journal digest itself, which check_request recomputed from the
    #   outputs this review shows (T1) and every signature was verified over
    #   above. There is no message_to_sign, so the gate skips that one check
    #   for this spend; nothing stands in for it at the gate.
    # - tx_binding is taken when the review is printed, not at the gate as in
    #   v1, so a transaction that changed after the review is refused.
    from wallet.gate import run_gate
    from wallet.network import Policy
    gated = Policy(dict(policy.data, require_review_hash=False), folder=policy.folder)
    out = leaves_vault(d, c)
    try:
        res = run_gate(tx=tx, meta=meta, policy=gated, network="testnet-10",
                       expected_binding=reviewed, amount_sompi=out, kind="vault")
    except Exception as e:
        cli.die("GATE REFUSED: %s" % e)
    for ch in res["checks"]:
        print("  ok  %-16s %s" % (ch["check"], ch.get("detail", "")))

    ws = cli.node()
    try:
        res = cli._rpc(ws, "submitTransaction", {"transaction": tx, "allowOrphan": False})
        print("sent     %s" % res.get("transactionId", res))
        # S1, as X5: counted only once the node has taken it
        if policy.data.get("require_velocity"):
            from wallet.velocity import VelocityLog
            VelocityLog.for_policy(policy).record(
                "vault", out, str(res.get("transactionId", "")))
    finally:
        ws.close()


def cmd_recover(a, name, path, d):
    cli = _cli()
    if a.to and a.to != d["recovery_address"]:
        cli.die("this vault's recovery pays only %s" % d["recovery_address"])
    utxo, daa = _vault_utxo(cli, d)
    try:
        tx, meta = V.build_recovery(d, utxo, daa)
    except ValueError as e:
        cli.die("recovery refused: %s" % e)
    print("recover %s: Path B, %s KAS to %s, fee %s KAS (cap %s), lock time %d"
          % (name, V._kas(utxo["amount"] - meta["fee"]), d["recovery_address"],
             V._kas(meta["fee"]), V._kas(d["recovery_max_fee"]), meta["lock_time"]))
    if not a.yes:
        print("Nothing was broadcast. Re-run with -y to send it (it publishes the preimage).")
        return
    ws = cli.node()
    try:
        res = cli._rpc(ws, "submitTransaction", {"transaction": tx, "allowOrphan": False})
        print("sent     %s" % res.get("transactionId", res))
    finally:
        ws.close()


def drill(name, path, d, daa):
    """`pq drill` for an SLH-DSA vault: the address re-derives from the
    descriptor's public fields, the preimage matches its hash, the horizon."""
    cli = _cli()
    print("vault %s (SLH-DSA, %d-of-%d, NIST category %d)"
          % (name, d["k"], len(d["pubkeys_hex"]), d["nist_category"]))
    try:
        good = V.address(V.policy_from(d)) == d["address"]
    except ValueError as e:
        print("  descriptor refused             %s" % e)
        return False
    print("  address re-derives            %s" % ("ok" if good else "MISMATCH"))
    pre = pv.sha256(bytes.fromhex(d["recovery_secret_hex"])).hex() == d["recovery_hash_hex"]
    print("  recovery preimage matches     %s" % ("ok" if pre else "MISMATCH"))
    left = int(d["recovery_lock_daa"]) - daa
    print("  recovery horizon              %s"
          % ("REACHED, roll this vault" if left <= 0 else cli.human_blocks(left)))
    print("  recovery destination          %s" % d["recovery_address"])
    return good and pre
