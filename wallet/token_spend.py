#!/usr/bin/env python3
"""Builders for funding and spending KCC-20 / KCC20-shaped tokens from a PQ vault.

Transaction shapes (docs/MULTI-ASSET.md):

  fund (receive into vault, no Path A):
    in  token inputs (leader + delegates), optional fee KAS
    out token at SCRIPT_HASH(vault) + authorizer KAS at vault + change

  spend (Path A + token transfer, scheme 0x03):
    in0 vault UTXO (Path A unlock)
    in1 token UTXO (transfer leader, owner SCRIPT_HASH(vault))
    out0 token to destination
    out1 KAS change to a fresh vault address

Refuse codes are ValueError subclasses with stable names for the CLI.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import binascii
import struct

from wallet import kcc20 as K
from wallet import ma_journal as MJ
from wallet.ma_journal import spk_serialized
from wallet.assets import (
    AssetId,
    AssetKind,
    IdentifierType,
    TokenPosition,
    vault_script_hash,
)
from wallet.broadcast import require_sighash_all, tx_binding_digest
from wallet.pins import TemplatePins, PinRefuse
from wallet.pqvault import (
    p2sh_script_public_key,
    redeem_script,
    spk_to_bytes,
    unlock_script_token_for,
    VaultParams,
)

# The KCC-20 input (the transfer leader) declares its own compute budget.
# MEASURED in the rusty-kaspa a41a333 engine (txscript equal to the v2.0.1
# testnet node apart from the zk SDK) on the exact 2-in/2-out shape this
# builder emits, with the consensus per-input script unit limit: the leader
# uses 11,186 script units; 0 units declared (9,999 allowed) is refused, 1
# (19,999 allowed) passes. 2 leaves one unit of margin for 100 grams. The
# first builder declared 14,000 (1.4M grams), which no block can hold.
TOKEN_INPUT_COMPUTE_BUDGET = 2
# The vault is input 0 and the token input 1 (ma_journal_reconstruction_fragment
# and token_path_fragment hold this); the KCC-20 SCRIPT_HASH owner check reads
# tx.inputs[witness], so the witness is the vault's index.
VAULT_INPUT_INDEX = 0
TOKEN_INPUT_INDEX = 1
from wallet.review import (
    format_spend_review,
    review_digest,
    signed_message,
    verify_review,
)


class TokenRefuse(ValueError):
    code = "TOKEN_REFUSE"


class TokenNeedsScheme03(TokenRefuse):
    code = "TOKEN_NEEDS_SCHEME_03"


class TokenTemplateRefused(TokenRefuse):
    code = "TX_TOKEN_TEMPLATE"


class TokenForeignStranded(TokenRefuse):
    code = "TOKEN_FOREIGN_STRANDED"


class TokenMinterNotVault(TokenRefuse):
    code = "TOKEN_MINTER_NOT_VAULT"


class TokenExtendedState(TokenRefuse):
    code = "TOKEN_TEMPLATE_EXTENDED"


class TokenKrc20NotPq(TokenRefuse):
    code = "TOKEN_KRC20_NOT_PQ"


class TokenUnpinned(TokenRefuse):
    code = "TOKEN_TEMPLATE_UNPINNED"


def script_hash_owner_from_params(params: VaultParams) -> bytes:
    return vault_script_hash(redeem_script(params))


def receive_position(template: K.Kcc20Template, amount: int,
                     vault_params: VaultParams, outpoints=None,
                     is_minter=False, covenant_id=None) -> TokenPosition:
    """Describe a token holding at the vault (after a normal transfer-in)."""
    if template.kind == AssetKind.KCC20_MINTER:
        raise TokenMinterNotVault("controllers are tracked, not received as balances")
    kind = template.kind or AssetKind.KCC20
    if not kind.pq_spendable:
        raise TokenRefuse("%s is not a vault balance" % kind.value)
    if is_minter:
        # minter branches can sit at an address but Path A will not spend them
        pass
    owner = script_hash_owner_from_params(vault_params)
    aid = AssetId(kind, template_hash=template.template_hash,
                  covenant_id=covenant_id)
    return TokenPosition(aid, amount, outpoints=outpoints,
                         owner_identifier=owner,
                         identifier_type=IdentifierType.SCRIPT_HASH,
                         is_minter=is_minter,
                         consensus_secured=True)


def build_fund_token(template: K.Kcc20Template, amount: int,
                     vault_params: VaultParams, token_utxos,
                     fee_sompi, authorizer_sompi=None):
    """Build an unsigned funding tx that parks `amount` tokens at the vault.

    token_utxos: list of dicts {txid, index, amount, owner_pubkey_or_none}
    All token inputs must share one PUBKEY owner (the depositor).
    Returns (tx_dict, meta). Does not sign; depositor supplies transfer sigs.
    """
    if template.kind == AssetKind.KCC20_MINTER:
        raise TokenMinterNotVault()
    total = sum(int(u["amount"]) for u in token_utxos)
    if total < amount or amount <= 0:
        raise TokenRefuse("token inputs %d do not cover amount %d" % (total, amount))
    vault_spk, _vh = p2sh_script_public_key(redeem_script(vault_params))
    owner = script_hash_owner_from_params(vault_params)
    out0_spk = template.token_spk(owner, IdentifierType.SCRIPT_HASH, amount, False)
    if authorizer_sompi is None:
        authorizer_sompi = K.MIN_KCC20_OUTPUT_SOMPI
    outputs = [
        {"value": K.MIN_KCC20_OUTPUT_SOMPI,
         "scriptPublicKey": _spk_hex(out0_spk),
         "covenant": "token", "verboseData": None},
        {"value": int(authorizer_sompi),
         "scriptPublicKey": _spk_hex(vault_spk),
         "covenant": None, "verboseData": None},
    ]
    change = total - amount
    if change > 0:
        # caller attaches a change output via token transfer newStates; we
        # only book the primary escrow + authorizer here.
        pass
    meta = {
        "fee_sompi": int(fee_sompi),
        "token_amount": int(amount),
        "token_change": int(change),
        "authorizer_sompi": int(authorizer_sompi),
        "vault_owner": owner.hex(),
    }
    inputs = [{
        "previousOutpoint": {"transactionId": u["txid"], "index": u["index"]},
        "signatureScript": "",
        "sequence": 0,
        "sigOpCount": 0,
        "computeBudget": 14_000,
        "verboseData": None,
    } for u in token_utxos]
    tx = {
        "version": 1,
        "inputs": inputs,
        "outputs": outputs,
        "lockTime": 0,
        "subnetworkId": "0000000000000000000000000000000000000000",
        "gas": 0,
        "payload": "",
        "mass": 0,
        "verboseData": None,
    }
    return tx, meta


def build_token_spend(template: K.Kcc20Template,
                      vault_params: VaultParams,
                      token_in_spk: bytes,
                      token_amount_in: int,
                      token_cov_id: bytes,
                      dest_owner: bytes,
                      dest_amount: int,
                      dest_identifier_type=IdentifierType.SCRIPT_HASH,
                      vault_utxo=None,
                      new_vault_params: VaultParams = None,
                      export_dir=None,
                      fee_sompi=None,
                      compute_budget=2500,
                      pins: TemplatePins = None,
                      review_text: str = None,
                      token_utxo=None,
                      token_compute_budget=TOKEN_INPUT_COMPUTE_BUDGET,
                      network="testnet", vault_address=""):
    """Build the scheme-0x03 Path A token spend from a token vault (a v1
    vault created with the token branch, `pq vault new --token`).

    vault_utxo: {txid, index, amount}, the vault's KAS UTXO (input 0)
    token_utxo: {txid, index, amount}, the KCC-20 UTXO the vault owns
                (input 1); amount is its KAS carrier, which the outputs
                spend too, so it is not left to the fee
    export_dir: proof export; without it input 0 has no unlock yet and the
                mass gate runs on the modelled seal size (attach_token_unlock
                reruns it on the real one)
    new_vault_params: where the KAS change goes; defaults to the same vault

    Returns (tx_dict, meta). meta['journal_preimage'] is what the quorum
    signs and the guest commits; meta['token_leg'] is the leg the prover
    reads (PQ_TOKEN_LEG); meta['tx_binding'] is checked again at submit.
    """
    if template.kind == AssetKind.KCC20_MINTER:
        raise TokenMinterNotVault()
    if template.shape != "legacy":
        raise TokenRefuse("build_token_spend is the legacy four-field shape; "
                          "use build_final_token_spend for Final KCC-20")
    if dest_amount <= 0:
        raise TokenRefuse("dest_amount must be positive")
    if dest_amount != token_amount_in:
        raise TokenRefuse("v1 delivers the full escrow only (no partial token spend)")
    if not getattr(vault_params, "token_spend", False):
        raise TokenNeedsScheme03(
            "this vault has no token branch (create it with `pq vault new --token`); "
            "its Path A rebuilds the KAS journal only and cannot authorize a token")
    K.require_non_minter_delivery(False)
    require_sighash_all(0x01)
    if pins is not None:
        if template.template_hash is None:
            raise TokenUnpinned("template hash required before spend")
        require_pinned_template(pins, "legacy", template.template_hash.hex(), template)
    require_vault_owned_token_in(template, vault_params, token_in_spk, token_amount_in)

    dest_spk = template.token_spk(dest_owner, dest_identifier_type,
                                  dest_amount, False)
    new_params = new_vault_params or vault_params
    change_spk, _ = p2sh_script_public_key(redeem_script(new_params))
    if vault_utxo is None:
        raise TokenRefuse("vault_utxo required")
    token_utxo = _require_token_utxo(token_utxo)
    kas_in = int(vault_utxo["amount"])
    carrier_in = int(token_utxo["amount"])
    out0_val = K.MIN_KCC20_OUTPUT_SOMPI
    if fee_sompi is None:
        raise TokenRefuse("fee_sompi required")
    fee_sompi = int(fee_sompi)
    if fee_sompi <= 0:
        raise TokenRefuse("fee must be positive")
    # The token's carrier comes in on input 1 and goes out on output 0, so the
    # change is the vault's KAS less the fee. Leaving the carrier out of this
    # sum (as the first builder did) hands it to the miner.
    out1_val = kas_in + carrier_in - out0_val - fee_sompi
    if out1_val <= 0:
        raise TokenRefuse("vault KAS cannot cover the fee")

    dest_ser = spk_serialized(dest_spk, 0)
    change_ser = spk_serialized(change_spk, 0)
    tin_ser = spk_serialized(token_in_spk, 0)
    outputs = [(dest_ser, out0_val), (change_ser, out1_val)]
    cov_id = bytes(token_cov_id)
    if len(cov_id) != 32:
        raise TokenRefuse("token covenant id must be 32 bytes")
    if cov_id == bytes(32):
        raise TokenRefuse("a zero covenant id is plain KAS, not a token")
    txid_b = _txid_bytes(vault_utxo["txid"])
    policy = bytes(vault_params.pk_hash)
    preimage = MJ.journal_preimage(
        policy,
        txid_b,
        int(vault_utxo["index"]),
        kas_in,
        tin_ser,
        dest_ser,
        cov_id,
        outputs,
    )
    MJ.verify_token_spend_binding(
        policy,
        txid_b,
        int(vault_utxo["index"]),
        kas_in,
        tin_ser,
        dest_ser,
        cov_id,
        outputs,
        template,
        dest_owner,
        dest_amount,
        is_minter=False,
        dest_identifier_type=dest_identifier_type,
    )

    owner = script_hash_owner_from_params(vault_params)
    input_state = K.encode_legacy_state(owner, IdentifierType.SCRIPT_HASH,
                                        token_amount_in, False)
    token_sig = template.leader_transfer_sig_script(
        input_state, [(dest_owner, dest_identifier_type, dest_amount, False)],
        witness=VAULT_INPUT_INDEX)
    vault_sig = _unlock_from_export(export_dir, vault_params) if export_dir else b""
    tx, masses, min_fee = _assemble_token_spend(
        vault_params, vault_utxo, token_utxo, vault_sig, token_sig, token_in_spk,
        dest_spk, change_spk, cov_id, out0_val, out1_val, fee_sompi,
        compute_budget, token_compute_budget)

    rtext = review_text
    if rtext is None:
        rtext = format_spend_review(
            vault="token", address=vault_address, network=network,
            amount_sompi=kas_in, fee_sompi=fee_sompi,
            outputs=[{"amount": out0_val, "spk": dest_ser.hex()},
                     {"amount": out1_val, "spk": change_ser.hex()}],
            token={"shape": "legacy", "amount": dest_amount,
                   "dest": dest_owner.hex(),
                   "template": (template.template_hash.hex() if template.template_hash else "")})
    rdig = review_digest(rtext)
    msg = signed_message(preimage, rtext)
    meta = {
        "journal_preimage": preimage.hex(),
        "journal_digest": MJ.journal_digest(preimage).hex(),
        "review_text": rtext,
        "review_digest": rdig.hex(),
        "message_to_sign": msg.hex(),
        "fee_sompi": fee_sompi,
        "token_amount": int(dest_amount),
        "token_shape": "legacy",
        "token_cov_id": cov_id.hex(),
        "token_in_spk": tin_ser.hex(),
        "token_out_spk": dest_ser.hex(),
        "token_txid": _txid_hex(token_utxo["txid"]),
        "token_index": int(token_utxo["index"]),
        "token_carrier_sompi": carrier_in,
        "kas_in": kas_in,
        # What the vault's KAS holdings lose: the delivery carrier plus the
        # fee (the change comes back). The token value cap and the velocity
        # window are counted on this.
        "kas_leaving_sompi": out0_val + fee_sompi,
        "out0": out0_val,
        "out1": out1_val,
        "scheme": MJ.JOURNAL_VERSION_SCHEME_TOKEN,
        "compute_budgets": [int(compute_budget), int(token_compute_budget)],
        "masses": masses,
        "masses_basis": "attached unlock" if vault_sig else "modelled seal",
        "min_relay_fee_sompi": min_fee,
        "token_leg": token_leg(template, tin_ser, dest_ser, cov_id, dest_owner,
                               dest_identifier_type, dest_amount),
        "tx_binding": tx_binding_digest(tx),
    }
    return tx, meta


def refuse_krc20_spend(*args, **kwargs):
    raise TokenKrc20NotPq(
        "KRC-20 is indexer-only and cannot be PQ-authorized; "
        "use the optional indexer key path (not implemented as a vault spend)")


def require_device_if_policy(policy=None):
    if policy is None:
        return None
    if policy.data.get("require_device_auth"):
        from wallet.biometric import require_device_auth, AuthDeviceError
        try:
            return require_device_auth(min_level=policy.data.get("min_auth_level", "pin"))
        except AuthDeviceError as e:
            raise TokenRefuse("AUTH_DEVICE: %s" % e)
    return None


def require_pinned_template(pins: TemplatePins, shape: str, template_hash_hex: str,
                            template=None):
    try:
        pins.require_pinned(shape, template_hash_hex, template=template)
    except PinRefuse as e:
        raise TokenUnpinned(str(e))


def require_vault_owned_token_in(template, vault_params, token_in_spk, amount,
                                 already_serialized=False):
    """AUD-04: the escrow must be this vault's SCRIPT_HASH token of `amount`.

    AUD-38: the caller states whether `token_in_spk` is raw or already the
    version-prefixed serialization. This used to be inferred from the leading
    bytes, which is exactly the guess the inference was meant to avoid.
    """
    owner = script_hash_owner_from_params(vault_params)
    if template.shape == "final":
        want = template.token_spk_final(amount, owner, owner_scheme=K.OWNER_P2SH)
    else:
        want = template.token_spk(owner, IdentifierType.SCRIPT_HASH, amount, False)
    want = spk_serialized(want, 0)
    got = (bytes(token_in_spk) if already_serialized
           else spk_serialized(bytes(token_in_spk), 0))
    if want != got:
        raise TokenRefuse(
            "token_in_spk is not this vault's escrow for amount %d" % int(amount))


def require_ready_to_prove(meta: dict, review_text: str = None):
    """AUD-02: refuse to prove unless review is bound into message_to_sign."""
    if not meta.get("message_to_sign"):
        raise TokenRefuse("meta lacks message_to_sign; rebuild the spend")
    jp = bytes.fromhex(meta["journal_preimage"])
    rtext = review_text if review_text is not None else meta.get("review_text")
    if not rtext:
        raise TokenRefuse("meta lacks review_text")
    expect = signed_message(jp, rtext)
    if expect != bytes.fromhex(meta["message_to_sign"]):
        raise TokenRefuse("message_to_sign is not bound to this journal and review")
    if meta.get("review_digest"):
        verify_review(jp, rtext, bytes.fromhex(meta["review_digest"]))
    # AUD-23: the review the officer reads must name the delivery SPK that
    # the journal actually binds (token_out_spk), or a swapped dest display
    # would still pass.
    tos = meta.get("token_out_spk")
    if tos:
        from wallet.review import canonical_hex
        if canonical_hex(tos) not in canonical_hex(rtext):
            raise TokenRefuse(
                "review does not show the bound token_out_spk (AUD-23)")
    return expect


def build_final_token_spend(template: K.TokenTemplate,
                            vault_params: VaultParams,
                            token_in_spk: bytes,
                            token_amount_in: int,
                            token_cov_id: bytes,
                            dest_owner: bytes,
                            dest_amount: int,
                            dest_owner_scheme=K.OWNER_P2SH,
                            vault_utxo=None,
                            new_vault_params: VaultParams = None,
                            export_dir=None,
                            fee_sompi=None,
                            compute_budget=2500,
                            pins: TemplatePins = None,
                            review_text: str = None,
                            token_utxo=None,
                            token_sig_script: bytes = b"",
                            token_compute_budget=TOKEN_INPUT_COMPUTE_BUDGET):
    """Final KCC-20 (six-field) spend, journal scheme 0x03.

    Same tx shape as the legacy builder: vault + token in, token + change out,
    with the same covenant continuation on output 0 and the token carrier in
    the change. Delivery SPK uses Final state (amount, owner, owner_scheme,
    borrow disabled, zero guard, zero extension).

    This wallet has no encoder for a Final template's transfer entry, so
    input 1's unlock is the caller's (token_sig_script). Without one the
    transaction is built for review and proving only: meta['broadcastable']
    is False and submit refuses it.
    """
    if template.shape != "final":
        raise TokenRefuse("build_final_token_spend requires a final-shape template")
    if pins is not None and template.template_hash is not None:
        require_pinned_template(pins, "final", template.template_hash.hex(), template)
    elif pins is not None:
        raise TokenUnpinned("template hash required before spend")
    if dest_amount <= 0 or dest_amount != token_amount_in:
        raise TokenRefuse("v1 delivers the full escrow only")
    if not getattr(vault_params, "token_spend", False):
        raise TokenNeedsScheme03(
            "this vault has no token branch (create it with `pq vault new --token`); "
            "its Path A rebuilds the KAS journal only and cannot authorize a token")
    require_sighash_all(0x01)
    require_vault_owned_token_in(template, vault_params, token_in_spk, token_amount_in)
    # Final KCC-20 has no isMinter flag; minting is a separate controller path.
    dest_spk = template.token_spk_final(
        dest_amount, dest_owner, owner_scheme=dest_owner_scheme,
        borrow_scheme=K.BORROW_DISABLED)
    new_params = new_vault_params or vault_params
    change_spk, _ = p2sh_script_public_key(redeem_script(new_params))
    if vault_utxo is None:
        raise TokenRefuse("vault_utxo required")
    token_utxo = _require_token_utxo(token_utxo)
    kas_in = int(vault_utxo["amount"])
    carrier_in = int(token_utxo["amount"])
    out0_val = K.MIN_KCC20_OUTPUT_SOMPI
    if fee_sompi is None:
        raise TokenRefuse("fee_sompi required")
    fee_sompi = int(fee_sompi)
    if fee_sompi <= 0:
        raise TokenRefuse("fee must be positive")
    out1_val = kas_in + carrier_in - out0_val - fee_sompi
    if out1_val <= 0:
        raise TokenRefuse("vault KAS cannot cover the fee")
    dest_ser = spk_serialized(dest_spk, 0)
    change_ser = spk_serialized(change_spk, 0)
    tin_ser = spk_serialized(token_in_spk, 0)
    outputs = [(dest_ser, out0_val), (change_ser, out1_val)]
    cov_id = bytes(token_cov_id)
    if len(cov_id) != 32 or cov_id == bytes(32):
        raise TokenRefuse("token covenant id must be 32 non-zero bytes")
    txid_b = _txid_bytes(vault_utxo["txid"])
    policy = bytes(vault_params.pk_hash)
    preimage = MJ.journal_preimage(
        policy, txid_b, int(vault_utxo["index"]), kas_in,
        tin_ser, dest_ser, cov_id, outputs)
    rtext = review_text
    if rtext is None:
        rtext = format_spend_review(
            vault="token", address="", network="testnet",
            amount_sompi=kas_in, fee_sompi=fee_sompi,
            outputs=[{"amount": out0_val, "spk": dest_ser.hex()},
                     {"amount": out1_val, "spk": change_ser.hex()}],
            token={"shape": "final", "amount": dest_amount,
                   "dest": dest_owner.hex(), "template": (template.template_hash.hex() if template.template_hash else "")})
    rdig = review_digest(rtext)
    msg = signed_message(preimage, rtext)
    vault_sig = _unlock_from_export(export_dir, vault_params) if export_dir else b""
    token_sig = bytes(token_sig_script or b"")
    tx, masses, min_fee = _assemble_token_spend(
        vault_params, vault_utxo, token_utxo, vault_sig, token_sig, token_in_spk,
        dest_spk, change_spk, cov_id, out0_val, out1_val, fee_sompi,
        compute_budget, token_compute_budget)
    meta = {
        "journal_preimage": preimage.hex(),
        "journal_digest": MJ.journal_digest(preimage).hex(),
        "review_text": rtext,
        "review_digest": rdig.hex(),
        "message_to_sign": msg.hex(),
        "fee_sompi": fee_sompi,
        "token_amount": int(dest_amount),
        "token_shape": "final",
        "token_cov_id": cov_id.hex(),
        "token_in_spk": tin_ser.hex(),
        "token_out_spk": dest_ser.hex(),
        "token_txid": _txid_hex(token_utxo["txid"]),
        "token_index": int(token_utxo["index"]),
        "token_carrier_sompi": carrier_in,
        "kas_in": kas_in,
        "kas_leaving_sompi": out0_val + fee_sompi,
        "out0": out0_val,
        "out1": out1_val,
        "scheme": MJ.JOURNAL_VERSION_SCHEME_TOKEN,
        "compute_budgets": [int(compute_budget), int(token_compute_budget)],
        "masses": masses,
        "masses_basis": "attached unlock" if vault_sig else "modelled seal",
        "min_relay_fee_sompi": min_fee,
        "broadcastable": bool(token_sig),
        "tx_binding": tx_binding_digest(tx),
    }
    return tx, meta


def verify_final_spend_review(meta: dict, review_text: str):
    return verify_review(bytes.fromhex(meta["journal_preimage"]),
                         review_text, bytes.fromhex(meta["review_digest"]))


def _txid_bytes(txid):
    if isinstance(txid, (bytes, bytearray)):
        b = bytes(txid)
        if len(b) == 32:
            return b
        return bytes.fromhex(txid.decode() if isinstance(txid, bytes) else txid)
    h = txid[2:] if txid.startswith("0x") else txid
    return bytes.fromhex(h)


def _txid_hex(txid):
    if isinstance(txid, (bytes, bytearray)):
        return bytes(txid).hex()
    return txid


def _spk_hex(spk: bytes) -> str:
    # wRPC compact form: version u16 BE (0) || script
    return binascii.hexlify(spk_to_bytes(0, spk)).decode()


def _unlock_from_export(export_dir, params: VaultParams) -> bytes:
    """Input 0's unlock from a prove_vault_tn10 export (the .hex files it
    writes): the token branch, selector 2, never Path A's selector 1."""
    claim = _rd_hex(export_dir, "claim")
    control_index = struct.unpack("<I", _rd_hex(export_dir, "control_index"))[0]
    control_digests = _rd_hex(export_dir, "control_digests")
    seal = _rd_hex(export_dir, "seal")
    return unlock_script_token_for(params, claim, control_index,
                                   control_digests, seal, redeem_script(params))


# The vault unlock does not exist until the proof does, but the fee and the
# change are fixed before it (the journal binds both), so the mass gate at
# build time runs on a MODELLED unlock: the real one is these fixed-size
# fields. Every v1 succinct seal exported on this prover is 222,668 bytes and
# every control_digests 256 (measured across the testnet-10 proof exports).
# attach_token_unlock reruns the gate on the real unlock and refuses a
# mismatch.
MODELLED_SEAL_BYTES = 222_668
MODELLED_CONTROL_DIGESTS_BYTES = 256


def modelled_vault_unlock(vault_params) -> bytes:
    return unlock_script_token_for(vault_params, bytes(32), 0,
                                   bytes(MODELLED_CONTROL_DIGESTS_BYTES),
                                   bytes(MODELLED_SEAL_BYTES),
                                   redeem_script(vault_params))


def _require_token_utxo(token_utxo):
    """The KCC-20 UTXO: its outpoint and its KAS carrier. There is no default
    outpoint: an invented one builds a transaction the node cannot find."""
    if not token_utxo:
        raise TokenRefuse("token_utxo {txid, index, amount} required: the KCC-20 "
                          "UTXO's outpoint and KAS carrier")
    txid = _txid_bytes(token_utxo["txid"])
    if len(txid) != 32 or txid == bytes(32):
        raise TokenRefuse("token_utxo txid must be a real 32-byte id")
    if int(token_utxo.get("amount", 0)) <= 0:
        raise TokenRefuse("token_utxo amount is its KAS carrier and must be positive")
    return {"txid": txid, "index": int(token_utxo["index"]),
            "amount": int(token_utxo["amount"])}


def _rpc_input(txid, index, sig_script, budget):
    return {"previousOutpoint": {"transactionId": _txid_hex(txid), "index": int(index)},
            "signatureScript": binascii.hexlify(sig_script).decode(),
            "sequence": 0, "sigOpCount": 0,
            "computeBudget": int(budget), "verboseData": None}


def _assemble_token_spend(vault_params, vault_utxo, token_utxo, vault_sig, token_sig,
                          token_in_spk, dest_spk, change_spk, cov_id, out0_val,
                          out1_val, fee_sompi, compute_budget, token_compute_budget):
    """The 2-in/2-out token spend as an RpcTransaction, gated for mass and
    fee. Output 0 carries the covenant continuation: authorized by input 1,
    the token input, under the token's own covenant id. Returns
    (tx, masses, min_relay_fee)."""
    from wallet.pqvault import gate_spend
    from wallet.tn10.sighash import covenant_to_rpc
    tx = {
        "version": 1,
        "inputs": [
            _rpc_input(vault_utxo["txid"], vault_utxo["index"], vault_sig, compute_budget),
            _rpc_input(token_utxo["txid"], token_utxo["index"], token_sig, token_compute_budget),
        ],
        "outputs": [
            {"value": out0_val, "scriptPublicKey": _spk_hex(dest_spk),
             "verboseData": None,
             "covenant": covenant_to_rpc((TOKEN_INPUT_INDEX, cov_id))},
            {"value": out1_val, "scriptPublicKey": _spk_hex(change_spk),
             "verboseData": None, "covenant": None},
        ],
        "lockTime": 0,
        "subnetworkId": "0000000000000000000000000000000000000000",
        "gas": 0,
        "payload": "",
        "mass": 0,
        "verboseData": None,
    }
    vault_spk, _ = p2sh_script_public_key(redeem_script(vault_params))
    vault_len = len(vault_sig) if vault_sig else len(modelled_vault_unlock(vault_params))
    try:
        masses, min_fee = gate_spend(
            1,
            [(vault_len, len(vault_spk), int(vault_utxo["amount"])),
             (len(token_sig), len(token_in_spk), int(token_utxo["amount"]), True)],
            [(len(dest_spk), out0_val, True), (len(change_spk), out1_val)],
            fee_sompi, budget_units=[int(compute_budget), int(token_compute_budget)])
    except ValueError as e:
        raise TokenRefuse("TX_MASS: %s" % e)
    return tx, masses, min_fee


def token_leg(template, token_in_ser, token_out_ser, cov_id, dest_owner,
              dest_identifier_type, dest_amount):
    """host::binding::TokenLeg, what prove_vault_tn10 reads from PQ_TOKEN_LEG.
    The guest rebuilds the delivery script from the template pieces and the
    delivery fields, and refuses to commit a journal whose token_out_spk is
    anything else (AUD-30)."""
    if template.shape != "legacy":
        raise TokenRefuse("the prover leg is wired for the legacy shape here")
    return {
        "token_in_spk_hex": bytes(token_in_ser).hex(),
        "token_out_spk_hex": bytes(token_out_ser).hex(),
        "token_cov_id_hex": bytes(cov_id).hex(),
        "tmpl_prefix_hex": template.prefix.hex(),
        "tmpl_suffix_hex": template.suffix.hex(),
        "dest_owner_hex": bytes(dest_owner).hex(),
        "dest_id_type": int(IdentifierType(dest_identifier_type).value),
        "dest_amount_le_hex": struct.pack("<q", int(dest_amount)).hex(),
        "dest_is_minter": 0,
        "state_shape": 2,
    }


def attach_token_unlock(tx, meta, export_dir, vault_params):
    """Put the proof's unlock on input 0, after checking the proof is for
    THIS spend: the export's journal digest must equal the one the build
    bound, and its image and control ids the vault's. The binding digest and
    the mass gate are rerun on the result. Returns the new tx."""
    import copy
    import os
    have = _rd_hex(export_dir, "journal")
    if have.hex() != meta["journal_digest"]:
        raise TokenRefuse("PROOF_MISMATCH: the proof's journal digest %s is not this "
                          "spend's %s" % (have.hex(), meta["journal_digest"]))
    if _rd_hex(export_dir, "image") != bytes(vault_params.image_id):
        raise TokenRefuse("PROOF_MISMATCH: proof image id is not the vault's")
    if _rd_hex(export_dir, "control_id") != bytes(vault_params.control_id):
        raise TokenRefuse("PROOF_MISMATCH: proof control id is not the vault's")
    with open(os.path.join(export_dir, "e2e_context.json")) as f:
        import json
        ctx = json.load(f)
    if int(ctx.get("journal_layout", 1)) != MJ.JOURNAL_VERSION_SCHEME_TOKEN:
        raise TokenRefuse("PROOF_MISMATCH: proof is journal layout %s, not the token "
                          "layout 3" % ctx.get("journal_layout", 1))
    if tx_binding_digest(tx) != meta["tx_binding"]:
        raise TokenRefuse("TXID_MISMATCH: transaction drifted after build")
    vault_sig = _unlock_from_export(export_dir, vault_params)
    out = copy.deepcopy(tx)
    out["inputs"][VAULT_INPUT_INDEX]["signatureScript"] = vault_sig.hex()
    if tx_binding_digest(out) != meta["tx_binding"]:
        raise TokenRefuse("TXID_MISMATCH: attaching the unlock moved a bound field")
    from wallet.pqvault import gate_spend
    vin, tin = out["inputs"]
    o0, o1 = out["outputs"]
    vault_spk, _ = p2sh_script_public_key(redeem_script(vault_params))
    try:
        masses, min_fee = gate_spend(
            1,
            [(len(vault_sig), len(vault_spk), int(meta["kas_in"])),
             (len(bytes.fromhex(tin["signatureScript"])), len(bytes.fromhex(meta["token_in_spk"])) - 2,
              int(meta["token_carrier_sompi"]), True)],
            [(len(bytes.fromhex(o0["scriptPublicKey"])) - 2, int(o0["value"]), True),
             (len(bytes.fromhex(o1["scriptPublicKey"])) - 2, int(o1["value"]))],
            int(meta["fee_sompi"]),
            budget_units=[int(vin["computeBudget"]), int(tin["computeBudget"])])
    except ValueError as e:
        raise TokenRefuse("TX_MASS: %s" % e)
    return out, masses, min_fee


def _rd_hex(export_dir, name):
    import os
    path = os.path.join(export_dir, name + ".hex")
    if not os.path.isfile(path):
        raise TokenRefuse("PROOF_EXPORT: %s has no %s.hex (a dev-mode run exports "
                          "nothing; attach needs a real proof's export)" % (export_dir, name))
    with open(path) as f:
        return binascii.unhexlify(f.read().strip().replace("\n", ""))
