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
from wallet.broadcast import require_sighash_all
from wallet.harden import require_hex32
from wallet.pins import TemplatePins, PinRefuse
from wallet.pqvault import (
    p2sh_script_public_key,
    redeem_script,
    spk_to_bytes,
    unlock_script_path_a_for,
    VaultParams,
)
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
                      review_text: str = None):
    """Build the scheme-0x03 Path A token spend.

    vault_utxo: {txid, index, amount}
    export_dir: proof export (claim, control_index, control_digests, seal, journal)
    new_vault_params: rolling change vault; defaults to vault_params (same address
    only if recovery params identical, but prefer a fresh instance).

    Returns (tx_dict, meta) with meta['journal_preimage'] for the prover.
    """
    if template.kind == AssetKind.KCC20_MINTER:
        raise TokenMinterNotVault()
    if dest_amount <= 0:
        raise TokenRefuse("dest_amount must be positive")
    if dest_amount != token_amount_in:
        raise TokenRefuse("v1 delivers the full escrow only (no partial token spend)")
    K.require_non_minter_delivery(False)
    require_sighash_all(0x01)
    if pins is not None:
        if template.template_hash is None:
            raise TokenUnpinned("template hash required before spend")
        require_pinned_template(pins, "legacy", template.template_hash.hex())
    require_vault_owned_token_in(template, vault_params, token_in_spk, token_amount_in)

    dest_spk = template.token_spk(dest_owner, dest_identifier_type,
                                  dest_amount, False)
    new_params = new_vault_params or vault_params
    change_spk, _ = p2sh_script_public_key(redeem_script(new_params))
    if vault_utxo is None:
        raise TokenRefuse("vault_utxo required")
    kas_in = int(vault_utxo["amount"])
    out0_val = K.MIN_KCC20_OUTPUT_SOMPI
    if fee_sompi is None:
        raise TokenRefuse("fee_sompi required")
    fee_sompi = int(fee_sompi)
    if fee_sompi <= 0:
        raise TokenRefuse("fee must be positive")
    out1_val = kas_in - out0_val - fee_sompi
    if out1_val < 0:
        raise TokenRefuse("vault KAS cannot cover token carrier and fee")

    dest_ser = spk_serialized(dest_spk, 0)
    change_ser = spk_serialized(change_spk, 0)
    tin_ser = spk_serialized(token_in_spk, 0)
    outputs = [(dest_ser, out0_val), (change_ser, out1_val)]
    cov_id = bytes(token_cov_id)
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

    if export_dir:
        sig_script = _unlock_from_export(export_dir, vault_params)
    else:
        sig_script = b""

    tx = {
        "version": 1,
        "inputs": [
            {
                "previousOutpoint": {"transactionId": vault_utxo["txid"],
                                     "index": int(vault_utxo["index"])},
                "signatureScript": binascii.hexlify(sig_script).decode() if sig_script else "",
                "sequence": 0,
                "sigOpCount": 0,
                "computeBudget": int(compute_budget),
                "verboseData": None,
            },
            {
                "previousOutpoint": {"transactionId": _txid_hex(vault_utxo.get("token_txid", "00" * 32)),
                                     "index": int(vault_utxo.get("token_index", 0))},
                "signatureScript": "",
                "sequence": 0,
                "sigOpCount": 0,
                "computeBudget": 14_000,
                "verboseData": None,
            },
        ],
        "outputs": [
            {"value": out0_val, "scriptPublicKey": _spk_hex(dest_spk),
             "covenant": "token", "verboseData": None},
            {"value": out1_val, "scriptPublicKey": _spk_hex(change_spk),
             "covenant": None, "verboseData": None},
        ],
        "lockTime": 0,
        "subnetworkId": "0000000000000000000000000000000000000000",
        "gas": 0,
        "payload": "",
        "mass": 0,
        "verboseData": None,
    }
    rtext = review_text
    if rtext is None:
        rtext = format_spend_review(
            vault="token", address="", network="testnet",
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
        "token_cov_id": cov_id.hex(),
        "token_in_spk": tin_ser.hex(),
        "token_out_spk": dest_ser.hex(),
        "kas_in": kas_in,
        "out0": out0_val,
        "out1": out1_val,
        "scheme": MJ.JOURNAL_VERSION_SCHEME_TOKEN,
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


def require_pinned_template(pins: TemplatePins, shape: str, template_hash_hex: str):
    try:
        pins.require_pinned(shape, template_hash_hex)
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
                            review_text: str = None):
    """Final KCC-20 (six-field) spend, journal scheme 0x03.

    Same tx shape as the legacy builder: vault + token in, token + change out.
    Delivery SPK uses Final state (amount, owner, owner_scheme, borrow
    disabled, zero guard, zero extension).
    """
    if template.shape != "final":
        raise TokenRefuse("build_final_token_spend requires a final-shape template")
    if pins is not None and template.template_hash is not None:
        require_pinned_template(pins, "final", template.template_hash.hex())
    elif pins is not None:
        raise TokenUnpinned("template hash required before spend")
    if dest_amount <= 0 or dest_amount != token_amount_in:
        raise TokenRefuse("v1 delivers the full escrow only")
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
    kas_in = int(vault_utxo["amount"])
    out0_val = K.MIN_KCC20_OUTPUT_SOMPI
    if fee_sompi is None:
        raise TokenRefuse("fee_sompi required")
    fee_sompi = int(fee_sompi)
    if fee_sompi <= 0:
        raise TokenRefuse("fee must be positive")
    out1_val = kas_in - out0_val - fee_sompi
    if out1_val < 0:
        raise TokenRefuse("vault KAS cannot cover token carrier and fee")
    dest_ser = spk_serialized(dest_spk, 0)
    change_ser = spk_serialized(change_spk, 0)
    tin_ser = spk_serialized(token_in_spk, 0)
    outputs = [(dest_ser, out0_val), (change_ser, out1_val)]
    cov_id = bytes(token_cov_id)
    txid_b = _txid_bytes(vault_utxo["txid"])
    policy = bytes(vault_params.pk_hash)
    preimage = MJ.journal_preimage(
        policy, txid_b, int(vault_utxo["index"]), kas_in,
        tin_ser, dest_ser, cov_id, outputs)
    require_sighash_all(0x01)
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
        "kas_in": kas_in,
        "out0": out0_val,
        "out1": out1_val,
        "scheme": MJ.JOURNAL_VERSION_SCHEME_TOKEN,
    }
    sig_script = _unlock_from_export(export_dir, vault_params) if export_dir else b""
    tx = {
        "version": 1,
        "inputs": [
            {"previousOutpoint": {"transactionId": vault_utxo["txid"],
                                  "index": int(vault_utxo["index"])},
             "signatureScript": binascii.hexlify(sig_script).decode() if sig_script else "",
             "sequence": 0, "sigOpCount": 0,
             "computeBudget": int(compute_budget), "verboseData": None},
            {"previousOutpoint": {"transactionId": _txid_hex(vault_utxo.get("token_txid", "00" * 32)),
                                  "index": int(vault_utxo.get("token_index", 0))},
             "signatureScript": "", "sequence": 0, "sigOpCount": 0,
             "computeBudget": 14_000, "verboseData": None},
        ],
        "outputs": [
            {"value": out0_val, "scriptPublicKey": _spk_hex(dest_spk),
             "covenant": "token", "verboseData": None},
            {"value": out1_val, "scriptPublicKey": _spk_hex(change_spk),
             "covenant": None, "verboseData": None},
        ],
        "lockTime": 0,
        "subnetworkId": "0000000000000000000000000000000000000000",
        "gas": 0, "payload": "", "mass": 0, "verboseData": None,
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
    import os

    def rd(name):
        with open(os.path.join(export_dir, name), "rb") as f:
            return f.read()
    claim = rd("claim")
    control_index = struct.unpack("<I", rd("control_index"))[0]
    control_digests = rd("control_digests")
    seal = rd("seal")
    redeem = redeem_script(params)
    return unlock_script_path_a_for(params, claim, control_index,
                                    control_digests, seal, redeem)
