#!/usr/bin/env python3
"""Pin one TN10 vault instance: recovery secret, policy, address.

TESTNET-10 ONLY.

The vault address is a P2SH commitment to the redeem script, and the redeem
script commits to the policy hash, the guest image id, the RISC Zero control
id AND the Path B recovery hash, lock time and (from 30 Oct, WC-RT-65) the one
destination Path B may pay. Change any one of them and the address changes. Since the anchor is fund-first (fund the address, then prove
against the outpoint it created), every one of those inputs must be decided
and written down BEFORE funding, and re-read unchanged afterwards.

That is what this file is: it writes a descriptor once and refuses to
silently redefine it later. The recovery secret is generated here by
os.urandom and stored alongside, because a vault whose Path B preimage
nobody holds is not a recoverable vault.

  create  python3 -m wallet.tn10.vault_params create \
              --policy-hash <hex> --export-dir <dir> --recovery-lock <daa> \
              --recovery-address <address>
  show    python3 -m wallet.tn10.vault_params show
  verify  python3 -m wallet.tn10.vault_params verify --export-dir <dir>
          (re-derives the address from a proof export and checks it matches)

Copyright (c) 2026 KiiLabs.
"""
import argparse
import binascii
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet import pqvault as pv  # noqa: E402

DEFAULT_DESC = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "keys", "tn10-vault.testnet-only.json")


def read_hex_file(d, name):
    with open(os.path.join(d, name + ".hex")) as f:
        return binascii.unhexlify(f.read().strip().replace("\n", ""))


# A vault funded before the witness-control_id change has no script_variant
# recorded. Those addresses commit to control_id, so absence MUST mean legacy:
# defaulting the other way would silently derive a different address and make
# an already-funded vault look empty.
VARIANT_IN_SCRIPT = "control_id_in_script"
VARIANT_IN_WITNESS = "control_id_in_witness"


def path_b_kwargs(desc):
    """WC-RT-65: the Path B destination binding a descriptor records, as
    VaultParams keyword arguments. Absent means the original unbound shape,
    by the same rule as script_variant: every vault funded before 30 Oct used
    it, and defaulting the other way would derive a different address for
    money that already exists. Shared with v2 descriptors."""
    has_spk, has_fee = "recovery_spk_hex" in desc, "recovery_max_fee" in desc
    if not (has_spk or has_fee):
        return {}
    if not (has_spk and has_fee):
        raise ValueError("descriptor records half a Path B binding (recovery_spk_hex "
                         "and recovery_max_fee go together), so its address cannot "
                         "be re-derived")
    return {"recovery_spk": bytes.fromhex(desc["recovery_spk_hex"]),
            "recovery_max_fee": int(desc["recovery_max_fee"])}


def v1_shape_kwargs(desc):
    """Every 30 Oct shape change a v1 descriptor records, as VaultParams
    keyword arguments: the Path B binding (WC-RT-65) and the single-input
    Path A (WC-RT-70). Absent means the original shape, for the reason
    path_b_kwargs gives."""
    kw = path_b_kwargs(desc)
    if desc.get("path_a_single_input"):
        kw["single_input_path_a"] = True
    if desc.get("token_spend"):
        # The token branch is in the redeem, so in the address; absent means
        # a vault without it, by the same rule.
        kw["token_spend"] = True
    return kw


def recovery_destination(address, max_fee, allow_bare_key=False):
    """Descriptor fields for a bound Path B paying `address`, after the
    new-vault policy (pv.check_new_recovery_binding): a standard output, a
    cap inside the relay-headroom bounds, and no bare public key unless
    allowed, because the redeem publishes it at the vault's first spend."""
    from wallet.kaspa_address import address_to_script_pubkey
    ver, script = address_to_script_pubkey(address)
    spk = pv.spk_to_bytes(ver, script)
    if pv.check_new_recovery_binding(spk, max_fee, allow_bare_key) != "p2sh":
        print("WARNING: the recovery destination is a bare public key. It becomes "
              "public at this vault's first spend, and only a classical signature "
              "guards it. Rehearsal only.")
    return {"recovery_address": address, "recovery_spk_hex": spk.hex(),
            "recovery_max_fee": max_fee}


def params_from(desc):
    return pv.VaultParams(
        control_id_in_witness=(desc.get("script_variant", VARIANT_IN_SCRIPT)
                               == VARIANT_IN_WITNESS),
        scheme=pv.SCHEME_MLDSA44,
        pk_hash=bytes.fromhex(desc["policy_hash_hex"]),
        image_id=bytes.fromhex(desc["image_id_hex"]),
        control_id=bytes.fromhex(desc["control_id_hex"]),
        recovery_hash=bytes.fromhex(desc["recovery_hash_hex"]),
        recovery_lock_time=int(desc["recovery_lock_daa"]),
        **v1_shape_kwargs(desc)
    )


def load(path=DEFAULT_DESC):
    with open(path) as f:
        return json.load(f)


def create(a):
    if os.path.exists(a.out):
        raise SystemExit("descriptor already exists, refusing to redefine: %s" % a.out)
    # WC-RT-38 (v1 half): recompute the policy hash from the key set rather
    # than accepting an opaque value, so a descriptor cannot claim a policy it
    # does not describe.
    pk_hashes = None
    if a.pk_hashes:
        with open(a.pk_hashes) as fh:
            pk_hashes = [bytes.fromhex(x) for x in json.load(fh)]
        got = pv.policy_hash(a.k, len(pk_hashes), pk_hashes).hex()
        if got != a.policy_hash:
            raise SystemExit("policy hash mismatch: this %d-of-%d key set gives "
                             "%s, not %s" % (a.k, len(pk_hashes), got, a.policy_hash))
    # WC-RT-65: a new vault's Path B pays one pinned destination, decided now
    # because it is part of the address.
    binding = {}
    if not getattr(a, "legacy_unbound_path_b", False):
        if not getattr(a, "recovery_address", None):
            raise SystemExit("create needs --recovery-address: Path B pays only that "
                             "destination (or --legacy-unbound-path-b, which is "
                             "front-runnable and only for reproducing a funded vault)")
        try:
            binding = recovery_destination(
                a.recovery_address,
                getattr(a, "recovery_max_fee", None) or pv.DEFAULT_RECOVERY_MAX_FEE,
                getattr(a, "allow_bare_key_recovery", False))
        except ValueError as e:
            raise SystemExit("recovery destination refused: %s" % e)
    secret = os.urandom(32)
    desc = {
        "WARNING": "TESTNET-10 ONLY. Throwaway keys on a networked machine.",
        "network": a.network,
        "script_variant": VARIANT_IN_SCRIPT if a.legacy_control_id else VARIANT_IN_WITNESS,
        "policy_hash_hex": a.policy_hash,
        # Prefer values handed in directly. Scraping them out of an old proof
        # export pins the vault to whatever verifier that proof was made for,
        # which is exactly the drift the witness-form control_id exists to
        # survive.
        "image_id_hex": (getattr(a, "image_id", None)
                         or read_hex_file(a.export_dir, "image").hex()),
        "control_id_hex": (getattr(a, "control_id", None)
                           or read_hex_file(a.export_dir, "control_id").hex()),
        "recovery_secret_hex": secret.hex(),
        "recovery_hash_hex": pv.sha256(secret).hex(),
        "recovery_lock_daa": a.recovery_lock,
        "pk_hashes_hex": [h.hex() for h in pk_hashes] if pk_hashes else None,
        "k": a.k if pk_hashes else None,
    }
    desc.update(binding)
    if binding:
        # WC-RT-70: Path A takes one input. Part of the 30 Oct shape, so the
        # legacy flag that reproduces an older vault leaves it out too.
        desc["path_a_single_input"] = True
    if getattr(a, "token_spend", False):
        # A token vault: the redeem gains the scheme 0x03 token branch.
        desc["token_spend"] = True
    p = params_from(desc)
    desc["address"] = pv.vault_address(p, a.network)
    desc["redeem_bytes"] = len(pv.redeem_script(p))
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(desc, f, indent=2)
        f.write("\n")
    show(desc)
    print("\nwrote %s (mode 0600)" % a.out)


def show(desc):
    print("network:        %s" % desc["network"])
    print("policy_hash:    %s" % desc["policy_hash_hex"])
    print("image_id:       %s" % desc["image_id_hex"])
    print("control_id:     %s" % desc["control_id_hex"])
    print("recovery_hash:  %s" % desc["recovery_hash_hex"])
    print("recovery_lock:  %s (absolute DAA)" % desc["recovery_lock_daa"])
    if "recovery_spk_hex" in desc:
        print("recovery to:    %s (fee cap %d sompi)"
              % (desc.get("recovery_address", desc["recovery_spk_hex"]),
                 desc["recovery_max_fee"]))
    else:
        print("recovery to:    UNBOUND, front-runnable once broadcast (WC-RT-65); "
              "roll this vault")
    print("script variant: %s" % desc.get("script_variant", VARIANT_IN_SCRIPT))
    if desc.get("token_spend"):
        print("token branch:   yes (scheme 0x03 token spends, selector 2)")
    print("redeem script:  %d bytes" % desc["redeem_bytes"])
    print("VAULT ADDRESS:  %s" % desc["address"])


def verify(a):
    desc = load(a.out)
    with open(os.path.join(a.export_dir, "e2e_context.json")) as fh:
        ctx = json.load(fh)
    problems = []
    if ctx["policy_hash_hex"] != desc["policy_hash_hex"]:
        problems.append("policy hash differs: export %s vs descriptor %s"
                        % (ctx["policy_hash_hex"], desc["policy_hash_hex"]))
    for name, key in (("image", "image_id_hex"), ("control_id", "control_id_hex")):
        got = read_hex_file(a.export_dir, name).hex()
        if got != desc[key]:
            problems.append("%s differs: export %s vs descriptor %s" % (name, got, desc[key]))
    addr = pv.vault_address(params_from(desc), desc["network"])
    if addr != desc["address"]:
        problems.append("re-derived address %s != descriptor %s" % (addr, desc["address"]))
    if desc.get("pk_hashes_hex"):
        pk = [bytes.fromhex(x) for x in desc["pk_hashes_hex"]]
        got = pv.policy_hash(desc["k"], len(pk), pk).hex()
        if got != desc["policy_hash_hex"]:
            problems.append("policy hash does not match the recorded key set: "
                            "%s != %s" % (got, desc["policy_hash_hex"]))
    if problems:
        for p in problems:
            print("MISMATCH: %s" % p)
        raise SystemExit("the proof does not correspond to the funded address")
    print("OK: the proof export matches the funded vault address")
    print("    %s" % desc["address"])
    print("    bound outpoint %s:%d, input %d sompi"
          % (ctx["txid_hex"], ctx["outpoint_index"], ctx["input_amount"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["create", "show", "verify"])
    ap.add_argument("--out", default=DEFAULT_DESC)
    ap.add_argument("--policy-hash")
    ap.add_argument("--export-dir")
    ap.add_argument("--image-id", help="guest image id; read from --export-dir if absent")
    ap.add_argument("--control-id", help="RISC Zero control root; read from "
                                         "--export-dir if absent")
    ap.add_argument("--recovery-lock", type=int, default=470_000_000)
    ap.add_argument("--pk-hashes", help="JSON list of policy pk hashes, written "
                                        "by the prover's policy mode")
    ap.add_argument("--k", type=int, default=2, help="quorum size, for the "
                                                     "policy-hash recomputation")
    ap.add_argument("--network", default="testnet")
    ap.add_argument("--recovery-address",
                    help="the only destination Path B can pay (WC-RT-65)")
    ap.add_argument("--recovery-max-fee", type=int, default=pv.DEFAULT_RECOVERY_MAX_FEE,
                    help="sompi a recovery may leave as fee; anyone who sees the "
                         "preimage can raise the fee this far")
    ap.add_argument("--allow-bare-key-recovery", action="store_true",
                    help="accept a bare public key as the recovery destination "
                         "(rehearsal only: the redeem publishes it)")
    ap.add_argument("--legacy-unbound-path-b", action="store_true",
                    help="the shape before 30 Oct: Path B binds no output and "
                         "Path A accepts a second input. Only for reproducing an "
                         "already-funded vault: a broadcast recovery can be "
                         "redirected by anyone who sees it.")
    ap.add_argument("--token-spend", action="store_true",
                    help="a token vault: the redeem gains the scheme 0x03 token "
                         "branch, so it can authorize a KCC-20 spend")
    ap.add_argument("--legacy-control-id", action="store_true",
                    help="commit control_id in the redeem script (the original "
                         "shape). Only for reproducing an already-funded vault: "
                         "it makes the address unspendable if consensus ever "
                         "changes ALLOWED_CONTROL_ROOT.")
    a = ap.parse_args()
    if a.cmd == "create":
        if not a.policy_hash:
            raise SystemExit("create needs --policy-hash")
        if not (a.export_dir or (a.image_id and a.control_id)):
            raise SystemExit("create needs --export-dir, or both --image-id "
                             "and --control-id")
        create(a)
    elif a.cmd == "show":
        show(load(a.out))
    else:
        if not a.export_dir:
            raise SystemExit("verify needs --export-dir")
        verify(a)


if __name__ == "__main__":
    main()
