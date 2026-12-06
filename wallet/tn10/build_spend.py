#!/usr/bin/env python3
"""Build the keyless Path A vault-spend transaction as an RpcTransaction.

Written from the rusty-kaspa v2.0.0 RPC schema (rpc/core/src/model/tx.rs):
RpcTransaction{version, inputs[], outputs[], lockTime, subnetworkId, gas,
payload, mass}; RpcTransactionInput{previousOutpoint{transactionId,index},
signatureScript(hex), sequence, sigOpCount, computeBudget}; output{value,
scriptPublicKey{version, scriptPublicKey(hex)}}.

The spend is KEYLESS: authorization is the zk receipt in the redeem script,
not any wallet signature. The input's signatureScript is exactly the Path A
unlock produced by pqvault (which conformance test t5 proves the real engine
accepts). The outputs MUST equal the outputs the receipt's journal bound at
proving time, or Path A's in-script reconstruction fails; this builder reads
them from the same e2e_context.json the prover wrote.

Copyright (c) 2026 KiiLabs.
"""
import binascii
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet import pqvault as pv
from wallet.pqvault import p2sh_script_public_key
from wallet.tn10.sighash import spk_to_rpc

SUBNETWORK_NATIVE = "00" * 20
TX_VERSION = 1                 # post-Toccata: input carries compute_budget
# The MEASURED tag-0x21 upper bound (conformance t6). Do not pad this "for
# safety": the declared budget is charged into compute mass at 100 grams per
# unit, and a real Path A spend already sits at roughly 473k of the 500k
# per-block compute limit. Padding to 3000 pushes it over and the transaction
# becomes unminable.
DEFAULT_COMPUTE_BUDGET = pv.compute_budget_units()


def _load_json(path):
    with open(path) as fh:
        return json.load(fh)


def _rd(d, name):
    with open(os.path.join(d, name + ".hex")) as f:
        return binascii.unhexlify(f.read().strip().replace("\n", ""))


def build_vault_params_from_descriptor(export_dir, desc):
    """Build the params from a pinned vault descriptor (wallet/tn10/vault_params.py).

    This is the path that matters for a real spend. The redeem script commits
    to the recovery hash and lock time, so params reconstructed with the
    placeholder recovery values produce a DIFFERENT redeem script, a different
    P2SH, and an unspendable transaction against the funded address. The
    descriptor is the record of what was actually funded."""
    ctx = _load_json(os.path.join(export_dir, "e2e_context.json"))
    if ctx["policy_hash_hex"] != desc["policy_hash_hex"]:
        raise ValueError("proof policy hash %s != descriptor %s"
                         % (ctx["policy_hash_hex"], desc["policy_hash_hex"]))
    image = _rd(export_dir, "image")
    control = _rd(export_dir, "control_id")
    if image.hex() != desc["image_id_hex"] or control.hex() != desc["control_id_hex"]:
        raise ValueError("proof image/control id does not match the funded vault")
    # WC-RT-28: the descriptor records WHICH script shape the funded address
    # used. Ignoring it derives a different redeem script, a different P2SH
    # and an address that simply is not the one holding the money. Absent
    # means legacy, because every vault funded before 5 Aug used that shape.
    # The 30 Oct shape (WC-RT-65, WC-RT-70) follows the same rule.
    from wallet.tn10.vault_params import v1_shape_kwargs
    params = pv.VaultParams(
        scheme=pv.SCHEME_MLDSA44,
        pk_hash=binascii.unhexlify(ctx["policy_hash_hex"]),
        image_id=image,
        control_id=control,
        recovery_hash=binascii.unhexlify(desc["recovery_hash_hex"]),
        recovery_lock_time=int(desc["recovery_lock_daa"]),
        control_id_in_witness=(desc.get("script_variant") == "control_id_in_witness"),
        **v1_shape_kwargs(desc)
    )
    from wallet import kaspa_address
    _, h = pv.p2sh_script_public_key(pv.redeem_script(params))
    derived = kaspa_address.encode_p2sh_address(h, desc.get("network", "testnet"))
    if derived != desc["address"]:
        raise ValueError("re-derived vault address %s != the funded address %s; "
                         "the descriptor and the proof do not describe the same vault"
                         % (derived, desc["address"]))
    return params, ctx


def build_vault_params(export_dir, recovery_hash=None, recovery_lock=470_000_000,
                       control_id_in_witness=True):
    """PLACEHOLDER recovery params: for dry runs and tests only. A real spend
    goes through build_vault_params_from_descriptor, which reproduces the
    params the funded address was actually built from."""
    ctx = _load_json(os.path.join(export_dir, "e2e_context.json"))
    return pv.VaultParams(
        scheme=pv.SCHEME_MLDSA44,
        pk_hash=binascii.unhexlify(ctx["policy_hash_hex"]),
        image_id=_rd(export_dir, "image"),
        control_id=_rd(export_dir, "control_id"),
        recovery_hash=recovery_hash or pv.sha256(b"REPLACE-with-real-per-roll-recovery-secret"),
        recovery_lock_time=recovery_lock,
        control_id_in_witness=control_id_in_witness,
    ), ctx


def build_spend_tx(export_dir, params, ctx, compute_budget=DEFAULT_COMPUTE_BUDGET,
                   utxo_amount=None, vault_address="", network="testnet", memo=""):
    """Return (rpc_tx_dict, meta). Outputs are the journal-bound outputs from
    ctx (they must match the proof). utxo_amount defaults to input_amount from
    ctx; the fee is (utxo_amount - sum(outputs)) and must be > 0."""
    redeem = pv.redeem_script(params)
    claim = _rd(export_dir, "claim")
    control_index = struct.unpack("<I", _rd(export_dir, "control_index"))[0]
    control_digests = _rd(export_dir, "control_digests")
    seal = _rd(export_dir, "seal")
    # _for, not the raw helper: it takes the control_id placement from the
    # params AND rechecks the redeem, which is what catches a builder that has
    # drifted from the script shape the address commits to (WC-RT-28).
    sig_script = pv.unlock_script_path_a_for(params, claim, control_index,
                                             control_digests, seal, redeem)

    # wRPC JSON encodes ScriptPublicKey as ONE compact hex string (u16 version
    # big-endian, then the script), not a struct. Optional fields are emitted
    # explicitly as null because serde only defaults a field marked
    # #[serde(default)], and these are not.
    outputs = [
        {"value": ctx["out0_amt"],
         "scriptPublicKey": spk_to_rpc(ctx["out0_ver"], binascii.unhexlify(ctx["out0_script_hex"])),
         "verboseData": None, "covenant": None},
        {"value": ctx["out1_amt"],
         "scriptPublicKey": spk_to_rpc(ctx["out1_ver"], binascii.unhexlify(ctx["out1_script_hex"])),
         "verboseData": None, "covenant": None},
    ]
    amount_in = utxo_amount if utxo_amount is not None else ctx["input_amount"]
    fee = amount_in - (ctx["out0_amt"] + ctx["out1_amt"])
    if fee <= 0:
        raise ValueError("non-positive fee: outputs exceed input (%d <= %d)"
                         % (amount_in, ctx["out0_amt"] + ctx["out1_amt"]))

    txid_hex = ctx["txid_hex"]
    tx = {
        "version": TX_VERSION,
        "inputs": [{
            "previousOutpoint": {"transactionId": txid_hex, "index": ctx["outpoint_index"]},
            "signatureScript": binascii.hexlify(sig_script).decode(),
            "sequence": 0,
            "sigOpCount": 0,
            "computeBudget": compute_budget,
            "verboseData": None,
        }],
        "outputs": outputs,
        "lockTime": 0,
        "subnetworkId": SUBNETWORK_NATIVE,
        "gas": 0,
        "payload": "",
        "mass": 0,
        "verboseData": None,
    }
    vault_spk_len = len(p2sh_script_public_key(redeem)[0])
    masses, min_fee = pv.gate_spend(
        TX_VERSION,
        [(len(sig_script), vault_spk_len, amount_in)],
        [(len(binascii.unhexlify(ctx["out0_script_hex"])), ctx["out0_amt"]),
         (len(binascii.unhexlify(ctx["out1_script_hex"])), ctx["out1_amt"])],
        fee, budget_units=compute_budget)

    # AUD-39: the v1 spend used to be built and broadcast with no review
    # hash, no gate, no device session and no velocity cap, while the token
    # path got all four. It is now bound like every other spend: the review
    # text is hashed and that digest is bound into what the quorum signs, so
    # a field that moves after approval breaks the build instead of sailing
    # through. Callers still have to RUN the gate (run_gate) before submit;
    # these fields are what make that possible.
    from wallet.review import format_spend_review, review_digest, signed_message
    preimage = pv.journal_preimage(
        params.scheme, params.pk_hash,
        binascii.unhexlify(ctx["txid_hex"]), int(ctx["outpoint_index"]),
        int(amount_in),
        [(pv.spk_to_bytes(ctx["out0_ver"], binascii.unhexlify(ctx["out0_script_hex"])),
          ctx["out0_amt"]),
         (pv.spk_to_bytes(ctx["out1_ver"], binascii.unhexlify(ctx["out1_script_hex"])),
          ctx["out1_amt"])])
    rtext = format_spend_review(
        vault="pq", address=vault_address,
        network=network,
        amount_sompi=amount_in, fee_sompi=fee,
        outputs=[{"amount": ctx["out0_amt"], "spk": ctx["out0_script_hex"]},
                 {"amount": ctx["out1_amt"], "spk": ctx["out1_script_hex"]}],
        memo=memo)
    meta = {"fee_sompi": fee, "sig_script_bytes": len(sig_script),
            "redeem_bytes": len(redeem), "compute_budget": compute_budget,
            "size_bytes": masses["size"], "masses": masses,
            "min_relay_fee_sompi": min_fee,
            "journal_preimage": preimage.hex(),
            "journal_digest": pv.journal_digest(preimage).hex(),
            "review_text": rtext,
            "review_digest": review_digest(rtext).hex(),
            "message_to_sign": signed_message(preimage, rtext).hex(),
            "input_amount": int(amount_in)}
    return tx, meta


def build_spend_from_proposal(export_dir, prop, compute_budget=DEFAULT_COMPUTE_BUDGET,
                              utxo_amount=None):
    """Production path: build the spend from a SpendProposal (source of truth)
    plus the receipt fields in export_dir. Asserts the receipt actually proves
    THIS proposal by matching the exported journal digest to the proposal's,
    so proof and authorized intent cannot diverge.

    Returns (rpc_tx_dict, meta)."""
    from wallet.pipeline import proposal as P
    P.validate(prop)
    want_digest = P.journal_digest_of(prop)
    have_digest = _rd(export_dir, "journal")  # export writes sha256(journal bytes)
    if have_digest != want_digest:
        raise ValueError("receipt does not prove this proposal: journal digest "
                         "%s != %s" % (have_digest.hex(), want_digest.hex()))
    params = P.to_params(prop)
    sp = prop["spend"]
    ctx = {
        "txid_hex": sp["outpoint"]["txid"], "outpoint_index": sp["outpoint"]["index"],
        "input_amount": sp["input_amount"],
        "out0_ver": sp["outputs"][0]["spk_version"], "out0_script_hex": sp["outputs"][0]["spk_hex"],
        "out0_amt": sp["outputs"][0]["amount"],
        "out1_ver": sp["outputs"][1]["spk_version"], "out1_script_hex": sp["outputs"][1]["spk_hex"],
        "out1_amt": sp["outputs"][1]["amount"],
    }
    return build_spend_tx(export_dir, params, ctx, compute_budget, utxo_amount)


def make_output_to_address(address, amount):
    """Helper for a real spend: a single output paying `amount` to a normal
    address (P2PK/P2SH). For a real spend, prove with these outputs so the
    journal binds them, then this builder reproduces them exactly."""
    from wallet import kaspa_address
    ver, spk = kaspa_address.address_to_script_pubkey(address)
    return {"value": amount, "scriptPublicKey": spk_to_rpc(ver, spk),
            "verboseData": None, "covenant": None}


if __name__ == "__main__":
    export_dir = sys.argv[1]
    params, ctx = build_vault_params(export_dir)
    tx, meta = build_spend_tx(export_dir, params, ctx)
    print("fee (sompi):    %d" % meta["fee_sompi"])
    print("sig script:     %d bytes  redeem: %d  compute_budget: %d"
          % (meta["sig_script_bytes"], meta["redeem_bytes"], meta["compute_budget"]))
    print("RpcTransaction (truncated seal):")
    shown = json.loads(json.dumps(tx))
    ss = shown["inputs"][0]["signatureScript"]
    shown["inputs"][0]["signatureScript"] = ss[:64] + "...(%d hex)" % len(ss)
    print(json.dumps(shown, indent=2))
