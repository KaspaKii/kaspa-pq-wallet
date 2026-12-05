#!/usr/bin/env python3
"""Multi-asset journal binding, scheme 0x03 (token spend).

Fixed 257-byte preimage. Every variable-length component is hashed to 32
bytes before concatenation (injective; same discipline as v0.1 and v2).

Must agree byte-for-byte with:
  - wallet/guest-wallet/src/main.rs (and prover/methods/guest-wallet)
  - the on-chain Path A reconstruction fragment (pqvault / token path)

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import hashlib

from wallet.pqvault import (
    scriptnum_encode,
    sha256,
    spk_to_bytes,
)

JOURNAL_VERSION_SCHEME_TOKEN = 0x03
JOURNAL_LEN_MA = 257

# Layout
#   scheme(1) || policy_hash(32) || outpoint_txid(32)
#   || SHA256(SN(outpoint_index))(32)
#   || SHA256(SN(vault_kas_in))(32)
#   || SHA256(token_in_spk)(32)
#   || SHA256(token_out_spk)(32)
#   || SHA256(token_cov_id)(32)
#   || outputs_digest(32)


def spk_serialized(spk: bytes, version: int = 0) -> bytes:
    """What OpTxInputSpk / OpTxOutputSpk push: u16 BE version || script.

    AUD-27: the journal must hash this serialization, not the bare script,
    or Python will not match the on-chain fragment or the guest.

    AUD-38: this always serializes. It used to infer from the leading bytes
    whether the argument was already serialized, and a bare script starting
    OP_0 OP_0 is indistinguishable from a version-0 prefix, so it was hashed
    unprefixed. Pass the raw script here. To assert that bytes are already
    the serialization, use require_spk_serialized().
    """
    return spk_to_bytes(int(version), bytes(spk))


def require_spk_serialized(b: bytes) -> bytes:
    """Assert b is already the version-prefixed serialization.

    AUD-38: the caller states this, it is not inferred. This is a sanity
    check only, because a bare script that begins like a version prefix
    cannot be told apart from the real thing by content alone; the contract
    is on the caller.
    """
    b = bytes(b)
    if len(b) < 3:
        raise ValueError("spk must be version-prefixed serialization (AUD-27)")
    ver = (b[0] << 8) | b[1]
    if ver not in (0, 1):
        raise ValueError("spk version must be 0 or 1 (AUD-27)")
    return b


def outputs_digest(outputs):
    """outputs: list of (spk_serialized_bytes, amount) exactly 2 entries.

    spk bytes MUST already be OpTxOutputSpk serialization (version||script).
    """
    if len(outputs) != 2:
        raise ValueError("token-spend journal has exactly 2 outputs")
    ob = b""
    for spk_bytes, amount in outputs:
        if not isinstance(spk_bytes, (bytes, bytearray)):
            raise TypeError("spk must be bytes")
        require_spk_serialized(spk_bytes)
        ob += sha256(bytes(spk_bytes)) + sha256(scriptnum_encode(int(amount)))
    return sha256(ob)


def journal_preimage(policy_hash: bytes, outpoint_txid: bytes, outpoint_index: int,
                     vault_kas_in: int, token_in_spk: bytes, token_out_spk: bytes,
                     token_cov_id: bytes, outputs) -> bytes:
    """Build the 257-byte multi-asset journal preimage."""
    if len(policy_hash) != 32 or len(outpoint_txid) != 32 or len(token_cov_id) != 32:
        raise ValueError("policy_hash, outpoint_txid and token_cov_id must be 32 bytes")
    if not token_in_spk or not token_out_spk:
        raise ValueError("token spks must be non-empty")
    token_in_spk = bytes(token_in_spk)
    token_out_spk = bytes(token_out_spk)
    require_spk_serialized(token_in_spk)
    require_spk_serialized(token_out_spk)
    od = outputs_digest(outputs)
    pre = (bytes([JOURNAL_VERSION_SCHEME_TOKEN])
           + bytes(policy_hash)
           + bytes(outpoint_txid)
           + sha256(scriptnum_encode(int(outpoint_index)))
           + sha256(scriptnum_encode(int(vault_kas_in)))
           + sha256(bytes(token_in_spk))
           + sha256(bytes(token_out_spk))
           + sha256(bytes(token_cov_id))
           + od)
    if len(pre) != JOURNAL_LEN_MA:
        raise ValueError("journal preimage is %d bytes, expected %d"
                         % (len(pre), JOURNAL_LEN_MA))
    return pre


def journal_digest(preimage: bytes) -> bytes:
    return sha256(preimage)


def expected_token_out_spk(template, dest_owner: bytes, dest_amount: int,
                           is_minter: bool = False,
                           identifier_type=None) -> bytes:
    """Guest-side reconstruction of the delivery SPK.

    Final templates use Final six-field state (AUD-08, guest layout 3).
    Legacy templates use the four-field layout.
    """
    from wallet.assets import IdentifierType
    shape = getattr(template, "shape", "legacy")
    if shape == "final":
        from wallet.kcc20 import OWNER_P2SH, BORROW_DISABLED
        raw = template.token_spk_final(
            int(dest_amount), dest_owner,
            owner_scheme=OWNER_P2SH, borrow_scheme=BORROW_DISABLED)
    else:
        it = (IdentifierType.SCRIPT_HASH if identifier_type is None
              else IdentifierType(identifier_type))
        raw = template.token_spk(dest_owner, it, int(dest_amount), is_minter)
    return spk_serialized(raw, 0)


def verify_token_spend_binding(policy_hash, outpoint_txid, outpoint_index,
                               vault_kas_in, token_in_spk, token_out_spk,
                               token_cov_id, outputs, template,
                               dest_owner, dest_amount, is_minter=False,
                               dest_identifier_type=None):
    """What the guest must check in addition to building the preimage.

    Returns the preimage on success. Raises ValueError on any mismatch.
    """
    from wallet.kcc20 import require_non_minter_delivery
    require_non_minter_delivery(is_minter)
    want = expected_token_out_spk(template, dest_owner, dest_amount,
                                  is_minter=False,
                                  identifier_type=dest_identifier_type)
    if want != token_out_spk:
        raise ValueError("token_out_spk does not encode the authorized delivery")
    if not token_cov_id or token_cov_id == b"\x00" * 32:
        raise ValueError("token_cov_id must be non-zero")
    return journal_preimage(policy_hash, outpoint_txid, outpoint_index,
                            vault_kas_in, token_in_spk, token_out_spk,
                            token_cov_id, outputs)


# --- injectivity helpers (property tests use these) ---

def _sha32(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


assert _sha32(b"") == sha256(b"")
