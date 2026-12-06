#!/usr/bin/env python3
"""KCC-20 token shapes: Final (KCC-20 v1 six-field) and legacy four-field.

Final KCC-20 (kaspanet/kccs kcc-0020.md, Status: Final) state, field order:

    amount:               int      (8-byte LE signed-magnitude payload)
    owner:                byte[32]
    owner_scheme:         byte     (KCC-2 scheme)
    borrow_scheme:        byte
    borrow_guard:         byte[32]
    extension_commitment: byte[32]

State encoding is PushExplicit per field (KCC-1 3.7.1): OP_0 for empty,
otherwise length-based data push. A one-byte 0x01 is `01 01`, not OP_1.

Legacy four-field (silverscript kcc20.sil / pre-standard):

    ownerIdentifier, identifierType, amount, isMinter

Both remain supported so a vault can hold either shape. New vaults should
prefer Final. Template hashes are pinned in wallet/pins.py.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import enum
import struct

from wallet.assets import IdentifierType

OP_DATA_MAX = 0x4B
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_0 = 0x00

MIN_KCC20_OUTPUT_SOMPI = 200_000_000  # 2 KAS carrier floor

# KCC-2 owner schemes (authority scheme bytes)
OWNER_P2PK_SCHNORR = 0x00
OWNER_P2PKH_SCHNORR = 0x01
OWNER_P2PKH_ECDSA = 0x02
OWNER_P2SH = 0x03
OWNER_COVENANT_ID = 0x04

# KCC-20 borrow schemes
BORROW_DISABLED = 0x00
BORROW_AMOUNT_THRESHOLD = 0x01
BORROW_SCHNORR = 0x02
BORROW_HASH_CHAIN = 0x03

FINAL_STATE_FIELDS = (
    "amount", "owner", "owner_scheme", "borrow_scheme",
    "borrow_guard", "extension_commitment",
)
LEGACY_STATE_FIELDS = (
    "ownerIdentifier", "identifierType", "amount", "isMinter",
)

# Final transfer dispatch tags (kcc-0020 conformance vectors)
TAG_TRANSFER_FINAL = bytes.fromhex("79c71c23")
TAG_TRANSFER_DELEGATOR_FINAL = bytes.fromhex("fd3ef14a")


class TokenShapeError(ValueError):
    code = "TX_TOKEN_TEMPLATE"


class TokenStateError(ValueError):
    code = "TOKEN_STATE"


def push_explicit(data: bytes) -> bytes:
    """KCC-1 PushExplicit: OP_0 for empty, else length-based push."""
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n <= OP_DATA_MAX:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data
    return bytes([OP_PUSHDATA4]) + struct.pack("<I", n) + data


def parse_pushes(script: bytes):
    out = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if op == OP_0:
            out.append(b"")
            continue
        if 1 <= op <= OP_DATA_MAX:
            ln = op
        elif op == OP_PUSHDATA1:
            if i >= n:
                raise TokenStateError("truncated PUSHDATA1")
            ln = script[i]
            i += 1
        elif op == OP_PUSHDATA2:
            if i + 1 >= n:
                raise TokenStateError("truncated PUSHDATA2")
            ln = struct.unpack_from("<H", script, i)[0]
            i += 2
        elif op == OP_PUSHDATA4:
            if i + 3 >= n:
                raise TokenStateError("truncated PUSHDATA4")
            ln = struct.unpack_from("<I", script, i)[0]
            i += 4
        elif op == 0x51:  # OP_1 may appear in legacy PushMinimal args, not state
            out.append(b"\x01")
            continue
        elif op == 0x4F:  # OP_1NEGATE
            out.append(b"\x81")
            continue
        else:
            raise TokenStateError("not push-only at offset %d (op=0x%02x)" % (i - 1, op))
        if i + ln > n:
            raise TokenStateError("push overruns script")
        out.append(bytes(script[i:i + ln]))
        i += ln
    return out


# ------------------------------------------------------------- Final KCC-20

def encode_final_state(amount: int, owner: bytes, owner_scheme: int,
                       borrow_scheme: int, borrow_guard: bytes,
                       extension_commitment: bytes) -> bytes:
    if len(owner) != 32:
        raise TokenStateError("owner must be 32 bytes")
    if len(borrow_guard) != 32:
        raise TokenStateError("borrow_guard must be 32 bytes")
    if len(extension_commitment) != 32:
        raise TokenStateError("extension_commitment must be 32 bytes")
    if amount < 0 or amount > 0x7FFFFFFFFFFFFFFF:
        raise TokenStateError("amount out of int range")
    os_ = int(owner_scheme) & 0xFF
    bs = int(borrow_scheme) & 0xFF
    if bs not in (BORROW_DISABLED, BORROW_AMOUNT_THRESHOLD, BORROW_SCHNORR, BORROW_HASH_CHAIN):
        raise TokenStateError("unknown borrow_scheme 0x%02x" % bs)
    amt = struct.pack("<q", int(amount))
    return (push_explicit(amt)
            + push_explicit(bytes(owner))
            + push_explicit(bytes([os_]))
            + push_explicit(bytes([bs]))
            + push_explicit(bytes(borrow_guard))
            + push_explicit(bytes(extension_commitment)))


def decode_final_state(state_script: bytes):
    pushes = parse_pushes(state_script)
    if len(pushes) != 6:
        raise TokenStateError("Final KCC-20 state must be 6 pushes, got %d" % len(pushes))
    amt_b, owner, os_b, bs_b, guard, ext = pushes
    if len(amt_b) != 8:
        raise TokenStateError("amount must be 8-byte signed-magnitude")
    if len(owner) != 32 or len(guard) != 32 or len(ext) != 32:
        raise TokenStateError("owner/guard/extension must be 32 bytes")
    if len(os_b) != 1 or len(bs_b) != 1:
        raise TokenStateError("scheme bytes must be 1 byte")
    amount = struct.unpack("<q", amt_b)[0]
    return {
        "amount": int(amount),
        "owner": bytes(owner),
        "owner_scheme": os_b[0],
        "borrow_scheme": bs_b[0],
        "borrow_guard": bytes(guard),
        "extension_commitment": bytes(ext),
    }


# ----------------------------------------------------------- legacy 4-field

def encode_legacy_state(owner_identifier: bytes, identifier_type, amount: int,
                        is_minter: bool) -> bytes:
    if len(owner_identifier) != 32:
        raise TokenStateError("ownerIdentifier must be 32 bytes")
    it = IdentifierType(identifier_type)
    if amount < 0 or amount > 0x7FFFFFFFFFFFFFFF:
        raise TokenStateError("amount out of range")
    return (push_explicit(owner_identifier)
            + push_explicit(bytes([it.value]))
            + push_explicit(struct.pack("<q", int(amount)))
            + push_explicit(bytes([1 if is_minter else 0])))


def decode_legacy_state(state_script: bytes):
    pushes = parse_pushes(state_script)
    if len(pushes) != 4:
        raise TokenStateError("legacy state must be 4 pushes, got %d" % len(pushes))
    owner, it_b, amt_b, minter_b = pushes
    if len(owner) != 32 or len(it_b) != 1 or len(amt_b) != 8:
        raise TokenStateError("bad legacy field widths")
    if len(minter_b) != 1 or minter_b[0] not in (0, 1):
        raise TokenStateError("isMinter must be 0 or 1")
    return {
        "ownerIdentifier": bytes(owner),
        "identifierType": IdentifierType(it_b[0]),
        "amount": int(struct.unpack("<q", amt_b)[0]),
        "isMinter": bool(minter_b[0]),
    }


# --------------------------------------------------------------- templates

# ------------------------------------------------- leader transfer sigscript

def push_canonical(data: bytes) -> bytes:
    """ScriptBuilder::add_data (rusty-kaspa crypto/txscript/src/script_builder.rs,
    the a41a333 revision silverscript v1.0.0 builds against): empty is OP_0,
    one byte 0x01..0x10 is OP_1..OP_16, one byte 0x81 is OP_1NEGATE, anything
    else (one byte 0x00 included) is a length-based push. Sigscript arguments
    use this; runtime state uses push_explicit."""
    data = bytes(data)
    if len(data) == 1 and 1 <= data[0] <= 16:
        return bytes([0x50 + data[0]])
    if data == b"\x81":
        return bytes([0x4F])
    return push_explicit(data)


# The legacy kcc20.sil leader entry (silverscript v1.0.0 compiler output):
# __leader_transfer(State[] newStates, sig s, byte witness).
LEGACY_LEADER_ENTRY = "__leader_transfer"
LEGACY_LEADER_PARAMS = (("newStates", "dynamic_array"), ("s", "sig"), ("witness", "byte"))
LEGACY_FIELD_KINDS = (("ownerIdentifier", "fixed_bytes", 32), ("identifierType", "byte", None),
                      ("amount", "int", None), ("isMinter", "bool", None))
SIG_LEN = 65


class TokenTemplate(object):
    """A checked token template: prefix, suffix, shape, optional declared hash."""

    def __init__(self, prefix: bytes, suffix: bytes, shape: str = "legacy",
                 template_hash: bytes = None, name: str = "KCC20", kind=None,
                 leader_tag: bytes = None):
        if not prefix or not suffix:
            raise TokenShapeError("prefix and suffix must be non-empty")
        if shape not in ("final", "legacy", "draft"):
            raise TokenShapeError("shape must be 'final', 'legacy' or 'draft'")
        self.prefix = bytes(prefix)
        self.suffix = bytes(suffix)
        self.shape = shape
        self.name = name
        self.template_hash = bytes(template_hash) if template_hash is not None else None
        # Optional AssetKind (KCC20 / KTT / KCC_OTHER / KCC20_MINTER)
        self.kind = kind
        # Dispatch tag of the transfer leader entry, read from a checked ABI
        # artifact. None means this template cannot build its own unlock.
        self.leader_tag = bytes(leader_tag) if leader_tag is not None else None
        if self.leader_tag is not None and len(self.leader_tag) != 4:
            raise TokenShapeError("dispatch tag must be 4 bytes")

    def local_digest(self) -> bytes:
        """SHA-256 over u64 LE len(prefix) || prefix || u64 LE len(suffix) ||
        suffix. The artifact's own template_hash is blake3, which this wallet
        does not carry, so a pin also records this digest of the exact bytes
        and a template whose bytes moved is refused even if it still declares
        the pinned hash."""
        import hashlib
        return hashlib.sha256(struct.pack("<Q", len(self.prefix)) + self.prefix
                              + struct.pack("<Q", len(self.suffix)) + self.suffix).digest()

    def leader_transfer_sig_script(self, input_state: bytes, new_states, witness: int,
                                   sig: bytes = None) -> bytes:
        """Unlock for a legacy KCC-20 UTXO spent as the transfer leader:
        encode_contract_covenant_decl_sig_script (silverscript-abi v1.0.0) for
        __leader_transfer, then the push of the UTXO's own redeem script.

        new_states: [(owner32, identifier_type, amount, is_minter)] in output
        order. Each State field goes as ONE canonical push of the fields of
        every new state concatenated (owners 32 bytes each, types 1, amounts
        8-byte fixed ScriptNum, minters 1), then the 65-byte sig, the witness
        byte, the 4-byte dispatch tag. A SCRIPT_HASH owner is authorized by
        tx.inputs[witness] carrying P2SH(owner); the sig is not checked on that
        branch but the ABI still takes 65 bytes, so zeros go there."""
        if self.shape != "legacy":
            raise TokenShapeError("leader transfer encoder is for the legacy shape")
        if self.leader_tag is None:
            raise TokenShapeError("template has no checked ABI: load it with from_artifact")
        if not new_states:
            raise TokenStateError("a transfer needs at least one new state")
        decode_legacy_state(input_state)      # the input state must parse
        owners = types = amounts = minters = b""
        for owner, it, amount, minter in new_states:
            if len(owner) != 32:
                raise TokenStateError("ownerIdentifier must be 32 bytes")
            if amount < 0 or amount > 0x7FFFFFFFFFFFFFFF:
                raise TokenStateError("amount out of range")
            owners += bytes(owner)
            types += bytes([IdentifierType(it).value])
            amounts += struct.pack("<q", int(amount))
            minters += bytes([1 if minter else 0])
        sig = bytes(SIG_LEN) if sig is None else bytes(sig)
        if len(sig) != SIG_LEN:
            raise TokenStateError("sig must be 65 bytes")
        if not 0 <= int(witness) <= 0xFF:
            raise TokenStateError("witness is one byte")
        out = b"".join(push_canonical(x) for x in (owners, types, amounts, minters))
        out += push_canonical(sig) + push_canonical(bytes([int(witness)]))
        out += push_canonical(self.leader_tag)
        return out + push_canonical(self.redeem_script(input_state))

    def redeem_script(self, state_script: bytes) -> bytes:
        return self.prefix + state_script + self.suffix

    def spk_bytes(self, state_script: bytes) -> bytes:
        import hashlib
        redeem = self.redeem_script(state_script)
        h = hashlib.blake2b(redeem, digest_size=32).digest()
        return bytes([0xAA, 0x20]) + h + bytes([0x87])  # OP_BLAKE2B OP_DATA_32 OP_EQUAL

    def token_spk_final(self, amount, owner, owner_scheme=OWNER_P2SH,
                        borrow_scheme=BORROW_DISABLED,
                        borrow_guard=None, extension_commitment=None) -> bytes:
        if self.shape != "final":
            raise TokenShapeError("not a Final KCC-20 template")
        bg = borrow_guard if borrow_guard is not None else b"\x00" * 32
        ec = extension_commitment if extension_commitment is not None else b"\x00" * 32
        st = encode_final_state(amount, owner, owner_scheme, borrow_scheme, bg, ec)
        return self.spk_bytes(st)

    def token_spk_legacy(self, owner_identifier, identifier_type, amount: int,
                         is_minter: bool = False) -> bytes:
        if self.shape != "legacy":
            raise TokenShapeError("not a legacy KCC-20 template")
        st = encode_legacy_state(owner_identifier, identifier_type, amount, is_minter)
        return self.spk_bytes(st)

    def token_spk(self, owner_identifier, identifier_type=None, amount=0,
                  is_minter: bool = False) -> bytes:
        """Back-compat: legacy four-field delivery SPK."""
        return self.token_spk_legacy(owner_identifier, identifier_type, amount, is_minter)

    @staticmethod
    def from_artifact(artifact: dict) -> "TokenTemplate":
        """Classify a silverscript/KCC-1 ABI artifact into final or legacy."""
        contracts = artifact.get("contracts") or {}
        if len(contracts) != 1:
            raise TokenShapeError("artifact must hold one contract")
        name, contract = next(iter(contracts.items()))
        fields = (contract.get("runtime_state") or {}).get("fields") or []
        names = [f.get("name") for f in fields]
        if names == list(FINAL_STATE_FIELDS):
            shape = "final"
        elif names == list(LEGACY_STATE_FIELDS):
            shape = "legacy"
        else:
            raise TokenShapeError("unsupported state layout: %s" % (names,))
        compiled = contract.get("compiled") or {}
        bytecode = compiled.get("bytecode")
        span = compiled.get("state_span") or {}
        if not bytecode:
            raise TokenShapeError("artifact has no bytecode")
        raw = _as_bytes(bytecode)
        off = int(span.get("offset", 0))
        ln = int(span.get("len", 0))
        if ln <= 0 or off + ln > len(raw):
            raise TokenShapeError("bad state_span")
        th = compiled.get("template_hash")
        thb = bytes.fromhex(th) if isinstance(th, str) else th
        tag = _legacy_leader_tag(contract) if shape == "legacy" else None
        return TokenTemplate(raw[:off], raw[off + ln:], shape=shape,
                             template_hash=thb, name=name, leader_tag=tag)


def _legacy_leader_tag(contract):
    """The transfer leader's dispatch tag, only if the artifact's ABI is the
    exact shape leader_transfer_sig_script encodes. Anything else returns
    None, and that template then cannot build an unlock (fail closed)."""
    kinds = [(f.get("name"), (f.get("type") or {}).get("kind"),
              (f.get("type") or {}).get("len"))
             for f in (contract.get("runtime_state") or {}).get("fields") or []]
    if tuple(kinds) != LEGACY_FIELD_KINDS:
        return None
    if (contract.get("cov_decl_to_abi") or {}).get("transfer") != LEGACY_LEADER_ENTRY:
        return None
    entry = (contract.get("entries") or {}).get(LEGACY_LEADER_ENTRY) or {}
    params = entry.get("params") or []
    got = tuple((p.get("name"), (p.get("type") or {}).get("kind")) for p in params)
    if got != LEGACY_LEADER_PARAMS:
        return None
    item = (params[0].get("type") or {}).get("item") or {}
    if item.get("kind") != "struct" or item.get("name") != "State":
        return None
    tag = entry.get("dispatch_tag")
    try:
        tag = bytes.fromhex(tag)
    except (TypeError, ValueError):
        return None
    return tag if len(tag) == 4 else None


def _as_bytes(v):
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str):
        h = v[2:] if v.startswith("0x") else v
        try:
            return bytes.fromhex(h)
        except ValueError:
            return v.encode("utf-8")
    if isinstance(v, list):
        return bytes(v)
    raise TokenShapeError("cannot read bytecode as bytes")


def require_non_minter_legacy(is_minter: bool):
    if is_minter:
        raise TokenStateError("delivery must not carry isMinter")


def require_final_no_mint_via_borrow(decoded: dict):
    """Borrowed receive may raise amount but never change owner/ext (KCC-20 §5)."""
    # placeholder for builder-side checks; see token_spend.final_transfer
    return True


# Back-compat aliases used by earlier multi-asset code
Kcc20Template = TokenTemplate
TokenTemplateError = TokenShapeError
encode_kcc20_state = encode_legacy_state
decode_kcc20_state = decode_legacy_state


def decode_kcc20_state_tuple(state_script: bytes):
    d = decode_legacy_state(state_script)
    return (d["ownerIdentifier"], d["identifierType"], d["amount"], d["isMinter"])


def require_non_minter_delivery(is_minter: bool):
    require_non_minter_legacy(is_minter)


def require_script_hash_owner(identifier_type):
    if IdentifierType(identifier_type) != IdentifierType.SCRIPT_HASH:
        raise TokenStateError("vault-held tokens must be SCRIPT_HASH owned")
