#!/usr/bin/env python3
"""pqvault: wallet core script layer for the Kaspa PQ self-custody vault.

Stdlib only. Implements, byte-exactly against rusty-kaspa master (Aug 2026,
post-Toccata rules) and RISC Zero 3.0.5:

  - Kaspa ScriptNum minimal encoding (mirror of data_stack.rs serialize_i64)
  - minimal data pushes (OpData1..75 / OpPushData1/2/4)
  - the v0.1 journal binding layout (fixed 161 bytes, injective by construction)
  - RISC Zero tagged_struct / SystemState / Output / ReceiptClaim digest math
    (mirror of risc0-binfmt 3.0.5), so the wallet can precompute the exact
    claim digest the tag-0x21 precompile will assert
  - Path A (zk spend) + Path B (timelocked hash-preimage recovery) redeem
    script assembly with source-confirmed opcode bytes
  - P2SH script public key (blake2b-256) and unlocking script assembly
  - the mass / fee model with source-confirmed constants

Design decisions encoded here (see docs/WALLET-CORE_v0.1.md):
  - Journal preimage uses only fixed-width components (variable-length fields
    are individually SHA-256 hashed before concatenation), so the encoding is
    injective: no field-boundary malleability.
  - The locking script RECONSTRUCTS the journal from KIP-10 introspection
    values and constants; the spender never supplies journal bytes, so there
    is nothing to parse and nothing to forge.
  - Path B uses OpCheckLockTimeVerify with an ABSOLUTE DAA-score horizon,
    refreshed on every vault roll (each roll creates a fresh redeem script).
    CSV only validates the input's sequence field on Kaspa, so it is not
    relied on for funds safety pending TN10 verification.
  - Path B pays only a pinned recovery script, one input to one output with
    a capped fee (WC-RT-65), so a broadcast preimage cannot be redirected.

Provenance: opcode bytes, precompile stack order, ScriptNum and mass rules
read from kaspanet/rusty-kaspa master; digest math from risc0-binfmt 3.0.5;
field order cross-checked against KaspaKii/kaspa-pq-zk-bench host::anchor.

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import struct

# ---------------------------------------------------------------- opcodes
# Byte values read from rusty-kaspa crypto/txscript/src/opcodes/mod.rs.
OP_0 = 0x00
OP_DATA_MAX = 0x4B            # direct pushes are 0x01..=0x4b (1..=75 bytes)
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1 = 0x51
OP_2 = 0x52
OP_IF = 0x63
OP_NOTIF = 0x64
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69
OP_NOT = 0x91
OP_TOALTSTACK = 0x6B
OP_FROMALTSTACK = 0x6C
OP_DROP = 0x75
OP_DUP = 0x76
OP_SWAP = 0x7C
OP_CAT = 0x7E
OP_SIZE = 0x82
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_ADD = 0x93
OP_NUMEQUALVERIFY = 0x9D
OP_GREATERTHANOREQUAL = 0xA2
OP_ZKPRECOMPILE = 0xA6
OP_SHA256 = 0xA8
OP_BLAKE2B = 0xAA
OP_CHECKLOCKTIMEVERIFY = 0xB0
OP_CHECKSEQUENCEVERIFY = 0xB1
OP_TX_INPUT_COUNT = 0xB3      # pushes ScriptNum(#inputs)
OP_TX_INPUT_INDEX = 0xB9      # pushes current input index
OP_OUTPOINT_TXID = 0xBA       # pops input idx, pushes 32-byte txid
OP_OUTPOINT_INDEX = 0xBB      # pops input idx, pushes ScriptNum(outpoint idx)
OP_TX_INPUT_AMOUNT = 0xBE     # pops input idx, pushes ScriptNum(amount)
OP_TX_INPUT_SPK = 0xBF        # pops input idx, pushes spk.to_bytes()
OP_TX_OUTPUT_COUNT = 0xB4     # pushes ScriptNum(#outputs)
OP_TX_OUTPUT_AMOUNT = 0xC2    # pops output idx, pushes ScriptNum(amount)
OP_TX_OUTPUT_SPK = 0xC3       # pops output idx, pushes spk.to_bytes()
OP_INPUT_COVENANT_ID = 0xCF   # pops input idx, pushes 32-byte covenant id (zero if none)
OP_OUTPUT_COVENANT_ID = 0xD5  # pops output idx, pushes 32-byte covenant id (zero if none)

ZK_TAG_R0_SUCCINCT = 0x21
HASHFN_POSEIDON2 = 0x01       # only hashfn the tag-0x21 verifier accepts

SCHEME_MLDSA44 = 0x01
SCHEME_FALCON512 = 0x02       # reserved per spec; not default

SELECTOR_TOKEN = 2            # token vault: unlock selector for the token branch

# ------------------------------------------------------------- scriptnum

def scriptnum_encode(v):
    """Kaspa minimal ScriptNum encoding (mirror of serialize_i64).

    Little-endian magnitude, minimal length; if the top byte has bit 0x80
    set, append a sign byte (0x00 for non-negative). Zero encodes as empty.
    Amounts and indices are non-negative; negatives raise (the wallet never
    encodes them, and refusing is safer than silently matching engine
    behavior we do not exercise).
    """
    if v < 0:
        raise ValueError("pqvault only encodes non-negative script numbers")
    if v == 0:
        return b""
    out = bytearray()
    while v > 0:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0x00)
    return bytes(out)


def push_data(data):
    """Minimal canonical data push for the given bytes."""
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data
    return bytes([OP_PUSHDATA4]) + struct.pack("<I", n) + data


def push_number(v):
    return push_data(scriptnum_encode(v))


# ---------------------------------------------------- risc0 digest math

def sha256(b):
    return hashlib.sha256(b).digest()


def tagged_struct(tag, down, data_words):
    """risc0-binfmt tagged_struct (3.0.5): SHA256( SHA256(tag) || digests ||
    u32-LE data words || u16-LE digest count )."""
    buf = sha256(tag.encode())
    for d in down:
        assert len(d) == 32
        buf += d
    for w in data_words:
        buf += struct.pack("<I", w)
    buf += struct.pack("<H", len(down))
    return sha256(buf)


ZERO32 = b"\x00" * 32


def system_state_digest(pc=0, merkle_root=ZERO32):
    return tagged_struct("risc0.SystemState", [merkle_root], [pc])


def output_digest(journal_digest, assumptions=ZERO32):
    return tagged_struct("risc0.Output", [journal_digest, assumptions], [])


def receipt_claim_digest(image_id, journal_digest):
    """The exact claim digest rusty-kaspa's compute_assert_claim recomputes:
    pre = image_id, post = SystemState{pc:0, root:0}, exit = Halted(0),
    input = 0, output = Output{journal_digest, assumptions: 0}.
    tagged_struct field order per receipt_claim.rs: [input, pre, post, output],
    data = [sys_exit, user_exit] = [0, 0] for Halted(0)."""
    return tagged_struct(
        "risc0.ReceiptClaim",
        [ZERO32, image_id, system_state_digest(), output_digest(journal_digest)],
        [0, 0],
    )


# ------------------------------------------------------- journal binding

JOURNAL_LEN = 161

POLICY_TYPE_THRESHOLD = 0x02
MAX_POLICY_KEYS = 8


def policy_hash(k, n, pk_hashes):
    """v0.2 owner commitment: SHA256(0x02 || K || N || pk_hashes...), with
    pk_hashes required sorted and strictly unique (canonical form; the guest
    enforces the same, so a policy has exactly one hash). Single custody is
    the K=N=1 case. Occupies the journal field that v0.1 called pk_hash."""
    if not (1 <= k <= n <= MAX_POLICY_KEYS):
        raise ValueError("need 1 <= K <= N <= %d" % MAX_POLICY_KEYS)
    if len(pk_hashes) != n:
        raise ValueError("expected %d pk hashes" % n)
    if any(len(h) != 32 for h in pk_hashes):
        raise ValueError("pk hashes must be 32 bytes")
    if sorted(pk_hashes) != list(pk_hashes) or len(set(pk_hashes)) != n:
        raise ValueError("pk hashes must be sorted and unique")
    return sha256(bytes([POLICY_TYPE_THRESHOLD, k, n]) + b"".join(pk_hashes))


def journal_preimage(scheme, pk_hash, outpoint_txid, outpoint_index,
                     input_amount, outputs):
    """The v0.1 fixed-width journal binding (161 bytes):

        scheme(1) || pk_hash(32) || outpoint_txid(32)
        || SHA256(SN(outpoint_index))(32) || SHA256(SN(input_amount))(32)
        || outputs_digest(32)

    outputs_digest = SHA256( for each of exactly 2 outputs:
        SHA256(spk_bytes) || SHA256(SN(amount)) )

    Every variable-length component (ScriptNum values, spk bytes) is hashed
    to 32 bytes before concatenation, so the layout is injective and the
    in-script reconstruction needs only OpCat + OpSHA256 on exactly the
    values the introspection opcodes push. The guest commits these same
    161 bytes as its journal.
    """
    assert len(pk_hash) == 32 and len(outpoint_txid) == 32
    assert len(outputs) == 2, "rolling vault txs have exactly 2 outputs"
    ob = b""
    for spk_bytes, amount in outputs:
        ob += sha256(spk_bytes) + sha256(scriptnum_encode(amount))
    pre = (bytes([scheme]) + pk_hash + outpoint_txid
           + sha256(scriptnum_encode(outpoint_index))
           + sha256(scriptnum_encode(input_amount))
           + sha256(ob))
    if len(pre) != JOURNAL_LEN:
        raise ValueError("journal preimage is %d bytes, expected %d" % (len(pre), JOURNAL_LEN))
    return pre


def journal_digest(preimage):
    return sha256(preimage)


# --------------------------------------------------------- vault scripts

# WC-RT-65: the fee a bound Path B leaves for the miner is capped in the redeem
# script, for the life of the UTXO. Anyone who sees the preimage can raise the
# fee up to the cap, so the cap is the cost of a recovery. It is also the
# recovery's only answer to relay policy: Path B is for when Path A, and so
# rolling, is dead, and the default minimum relay fee has risen 100x before
# (1,000 to 100,000 sompi/kg). A bound recovery is about 1,830 grams, a
# minimum relay fee near 183,000 sompi under v2.1.0, so the default cap leaves
# about 550x headroom and the floor about 55x. Bounds apply when a vault is
# CREATED (check_new_recovery_binding), not when one is re-derived, so moving
# them later cannot strand a funded descriptor.
DEFAULT_RECOVERY_MAX_FEE = 100_000_000          # 1 KAS
MIN_RECOVERY_MAX_FEE = 10_000_000               # 0.1 KAS
MAX_RECOVERY_MAX_FEE = 1_000_000_000            # 10 KAS
_I64_SAFE_FEE = 1 << 62                         # out0 + cap stays inside i64


def recovery_binding(recovery_spk, recovery_max_fee):
    """Validate a Path B destination binding structurally. Returns
    (spk, max_fee), or (None, None) for the original unbound shape. Both or
    neither: a cap is never filled in silently, because it is part of the
    address and a default may change. Shared with v2."""
    if recovery_spk is None:
        if recovery_max_fee is not None:
            raise ValueError("recovery_max_fee given without recovery_spk")
        return None, None
    # Compared against what OpTxOutputSpk pushes, which is version-prefixed
    # (the WC-RT-34 trap): a raw script here would make Path B unspendable.
    if len(recovery_spk) < 3:
        raise ValueError("recovery_spk must be spk_to_bytes(version, script)")
    if recovery_max_fee is None:
        raise ValueError("recovery_spk given without recovery_max_fee")
    if not 1 <= recovery_max_fee <= _I64_SAFE_FEE:
        raise ValueError("recovery_max_fee %d out of range" % recovery_max_fee)
    return bytes(recovery_spk), int(recovery_max_fee)


def spk_class(spk):
    """'p2pk', 'p2pk_ecdsa', 'p2sh' or None, for version-prefixed spk bytes:
    the standard output classes the v2.1.0 mempool relays (version 0 only)."""
    if len(spk) < 3 or spk[:2] != b"\x00\x00":
        return None
    s = spk[2:]
    if len(s) == 34 and s[0] == 0x20 and s[-1] == 0xAC:
        return "p2pk"
    if len(s) == 35 and s[0] == 0x21 and s[-1] == 0xAB:
        return "p2pk_ecdsa"
    if len(s) == 35 and s[0] == OP_BLAKE2B and s[1] == 0x20 and s[-1] == OP_EQUAL:
        return "p2sh"
    return None


def check_new_recovery_binding(recovery_spk, recovery_max_fee, allow_bare_key=False):
    """Policy for a binding about to be pinned into a NEW vault address.

    - the destination must be a standard output, or no recovery ever relays
    - a bare public key is refused unless allow_bare_key: the redeem is
      published at the vault's first spend by either path, so that key sits
      on chain for years before the money arrives, guarded by one classical
      signature. A P2SH destination keeps its keys hidden until it is spent.
    - the cap must sit inside the relay-headroom bounds above."""
    recovery_binding(recovery_spk, recovery_max_fee)
    cls = spk_class(recovery_spk)
    if cls is None:
        raise ValueError("recovery destination is not a standard version-0 P2PK or "
                         "P2SH output, so a recovery would never relay")
    if cls != "p2sh" and not allow_bare_key:
        raise ValueError("recovery destination is a bare public key; use a P2SH "
                         "destination, or allow it explicitly for a rehearsal")
    if not MIN_RECOVERY_MAX_FEE <= recovery_max_fee <= MAX_RECOVERY_MAX_FEE:
        raise ValueError("recovery_max_fee %d outside %d..%d sompi"
                         % (recovery_max_fee, MIN_RECOVERY_MAX_FEE, MAX_RECOVERY_MAX_FEE))
    return cls


class VaultParams(object):
    """Static parameters of one vault instance (one UTXO).

    recovery_lock_time: ABSOLUTE lock time for Path B. Values below
    LOCK_TIME_THRESHOLD (500e9) are DAA scores; the wallet refreshes this
    horizon on every roll (each roll builds a fresh redeem script).

    recovery_spk, recovery_max_fee: where Path B may pay, and how much it may
    leave as fee (WC-RT-65). recovery_spk is version-prefixed, as
    OpTxOutputSpk pushes it. None keeps the original unbound shape, which
    vaults funded before 30 Oct depend on; see path_b_fragment.

    token_spend: the redeem gains a third branch, the scheme 0x03 token spend
    (token_path_fragment). In the redeem, so in the address; False keeps every
    existing vault's bytes.
    """

    MAX_LOCK_TIME = (1 << 63) - 1   # ScriptNum tops out at 8 bytes + sign

    def __init__(self, scheme, pk_hash, image_id, control_id,
                 recovery_hash, recovery_lock_time,
                 control_id_in_witness=True,
                 recovery_spk=None, recovery_max_fee=None,
                 single_input_path_a=False, token_spend=False):
        assert len(pk_hash) == 32 and len(image_id) == 32
        assert len(control_id) == 32 and len(recovery_hash) == 32
        if not 0 <= recovery_lock_time <= self.MAX_LOCK_TIME:
            raise ValueError("recovery_lock_time out of ScriptNum range: %d"
                             % recovery_lock_time)
        self.scheme = scheme
        self.pk_hash = pk_hash
        self.image_id = image_id
        self.control_id = control_id
        self.recovery_hash = recovery_hash
        self.recovery_lock_time = recovery_lock_time
        # Where control_id comes from. See path_a_fragment. This changes the
        # redeem script and therefore the address, so it is part of a vault's
        # identity and must be recorded alongside its other params.
        self.control_id_in_witness = control_id_in_witness
        # Same for the Path B binding: it is in the redeem, so in the address.
        self.recovery_spk, self.recovery_max_fee = recovery_binding(
            recovery_spk, recovery_max_fee)
        # WC-RT-70: Path A refuses a second input. In the redeem, so in the
        # address; False keeps the original bytes for funded vaults.
        self.single_input_path_a = bool(single_input_path_a)
        self.token_spend = bool(token_spend)

    @property
    def path_b_bound(self):
        return self.recovery_spk is not None


def journal_reconstruction_fragment(p):
    """Rebuild the 161-byte binding preimage from introspection values and
    constants, ending with OpSHA256 so the journal digest is on the stack
    top. Shared by the live Path A fragment and the conformance probe."""
    s = bytearray()
    # Enforce the rolling-vault tx shape first, on a clean stack top.
    s.append(OP_TX_OUTPUT_COUNT)
    s += push_number(2)
    s.append(OP_EQUALVERIFY)
    # scheme || pk_hash as one 33-byte constant.
    s += push_data(bytes([p.scheme]) + p.pk_hash)
    # || outpoint txid of the current input
    s.append(OP_TX_INPUT_INDEX)
    s.append(OP_OUTPOINT_TXID)
    s.append(OP_CAT)
    # || SHA256(SN(outpoint index))
    s.append(OP_TX_INPUT_INDEX)
    s.append(OP_OUTPOINT_INDEX)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    # || SHA256(SN(input amount))
    s.append(OP_TX_INPUT_INDEX)
    s.append(OP_TX_INPUT_AMOUNT)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    # || outputs_digest over exactly outputs 0 and 1
    s += push_number(0)
    s.append(OP_TX_OUTPUT_SPK)
    s.append(OP_SHA256)
    s += push_number(0)
    s.append(OP_TX_OUTPUT_AMOUNT)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    s += push_number(1)
    s.append(OP_TX_OUTPUT_SPK)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    s += push_number(1)
    s.append(OP_TX_OUTPUT_AMOUNT)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    s.append(OP_SHA256)          # -> outputs_digest
    s.append(OP_CAT)             # -> 161-byte preimage
    s.append(OP_SHA256)          # -> journal digest on the stack top
    return bytes(s)


def ma_journal_reconstruction_fragment(p):
    """Scheme 0x03 token-spend journal (docs/MULTI-ASSET.md), 257 bytes.

    Transaction shape enforced here:
      inputs  == 2  (vault + token)
      outputs == 2  (token delivery + KAS change)
      OpInputCovenantId(1) == OpOutputCovenantId(0) != 0

    Layout (matches wallet/ma_journal.py and the token guest):
      0x03 || pk_hash(32) || outpoint_txid(32)
      || SHA256(SN(outpoint_index)) || SHA256(SN(vault_kas_in))
      || SHA256(token_in_spk) || SHA256(token_out_spk)
      || SHA256(token_cov_id) || outputs_digest
    """
    s = bytearray()
    s.append(OP_TX_INPUT_COUNT)
    s += push_number(2)
    s.append(OP_EQUALVERIFY)
    s.append(OP_TX_OUTPUT_COUNT)
    s += push_number(2)
    s.append(OP_EQUALVERIFY)
    # covenant id of input 1 == covenant id of output 0
    s += push_number(1)
    s.append(OP_INPUT_COVENANT_ID)
    s += push_number(0)
    s.append(OP_OUTPUT_COVENANT_ID)
    s.append(OP_EQUALVERIFY)
    # refuse a zero covenant id (plain KAS pretending to be a token)
    s += push_number(1)
    s.append(OP_INPUT_COVENANT_ID)
    s += push_data(b"\x00" * 32)
    s.append(OP_EQUAL)
    s.append(OP_NOT)
    s.append(OP_VERIFY)
    # 0x03 || pk_hash
    s += push_data(bytes([0x03]) + p.pk_hash)
    # outpoint txid || SHA256(SN(index)) || SHA256(SN(amount))
    s.append(OP_TX_INPUT_INDEX)
    s.append(OP_OUTPOINT_TXID)
    s.append(OP_CAT)
    s.append(OP_TX_INPUT_INDEX)
    s.append(OP_OUTPOINT_INDEX)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    s.append(OP_TX_INPUT_INDEX)
    s.append(OP_TX_INPUT_AMOUNT)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    # token_in_spk = input 1
    s += push_number(1)
    s.append(OP_TX_INPUT_SPK)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    # token_out_spk = output 0
    s += push_number(0)
    s.append(OP_TX_OUTPUT_SPK)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    # token_cov_id
    s += push_number(1)
    s.append(OP_INPUT_COVENANT_ID)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    # outputs_digest over outputs 0 and 1
    s += push_number(0)
    s.append(OP_TX_OUTPUT_SPK)
    s.append(OP_SHA256)
    s += push_number(0)
    s.append(OP_TX_OUTPUT_AMOUNT)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    s += push_number(1)
    s.append(OP_TX_OUTPUT_SPK)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    s += push_number(1)
    s.append(OP_TX_OUTPUT_AMOUNT)
    s.append(OP_SHA256)
    s.append(OP_CAT)
    s.append(OP_SHA256)          # -> outputs_digest
    s.append(OP_CAT)             # -> 257-byte preimage
    s.append(OP_SHA256)          # -> journal digest on the stack top
    return bytes(s)


def path_a_fragment(p):
    """Path A: reconstruct the journal from introspection, then verify the
    succinct receipt. Leaves nothing (the precompile consumes all nine items).

    Two shapes, differing only in where control_id comes from.

    control_id_in_witness=True (default, and what you want): the unlocking
    script supplies control_id, so the ADDRESS does not commit to it. This
    matters because a P2SH script can never be edited after funding: if
    consensus changes ALLOWED_CONTROL_ROOT and the address committed to the
    old control_id, every funded vault is stranded with only Path B left. With
    the witness supplying it, the same change costs a re-proof instead.

    It is not a weakening. The precompile requires the supplied control_id to
    equal the one decoded from the seal AND to verify as a merkle inclusion
    under the consensus ALLOWED_CONTROL_ROOT, which is exactly RISC Zero's own
    trust model. Verified against the real engine in
    wallet/conformance/witness_control_conformance.rs (W1 verifies, W2 shows
    an invented control_id is rejected).

    The precompile wants control_id ABOVE image_id, but witness items sit
    BELOW the reconstructed journal digest, so the branch stashes it on the
    alt stack and restores it in position. Two opcodes, and the script is 30
    bytes shorter overall than committing the 32-byte constant.

    control_id_in_witness=False: the original shape, kept because vaults
    already funded under it must stay spendable.

    single_input_path_a (WC-RT-70, every vault from 30 Oct): the branch first
    refuses any transaction with a second input. The journal binds THIS
    input's outpoint and amount and both outputs, and nothing else, so two
    vault UTXOs authorized for the same two outputs could otherwise be spent
    together, paying the outputs once and leaving the second input to the
    fee. One script check closes it without touching the journal or the
    guest, so the v1 image id, and every funded vault's Path A, are unchanged.

    Expects from the unlocking script, bottom to top:
      witness form: claim, control_index, control_digests, seal, control_id
      script form:  claim, control_index, control_digests, seal
    """
    s = bytearray()
    if getattr(p, "single_input_path_a", False):
        s.append(OP_TX_INPUT_COUNT)
        s += push_number(1)
        s.append(OP_NUMEQUALVERIFY)
    if p.control_id_in_witness:
        s.append(OP_TOALTSTACK)                 # stash the witness control_id
    s += journal_reconstruction_fragment(p)
    # Constants above the journal digest, then the tag, then the precompile.
    s += push_data(p.image_id)
    if p.control_id_in_witness:
        s.append(OP_FROMALTSTACK)               # control_id, back in position
    else:
        s += push_data(p.control_id)
    s += push_data(bytes([HASHFN_POSEIDON2]))   # 1-byte DATA push, not OP_1
    s += push_data(bytes([ZK_TAG_R0_SUCCINCT]))
    s.append(OP_ZKPRECOMPILE)
    return bytes(s)


def token_path_fragment(p):
    """Path A for a token spend, the third branch of a token vault (selector
    2). The same receipt check as path_a_fragment over the scheme 0x03
    journal: ma_journal_reconstruction_fragment holds the transaction to two
    inputs and two outputs, input 1 and output 0 to one non-zero covenant id,
    and binds this input's outpoint and amount, input 1's script, output 0's
    script, the covenant id and both outputs. The vault is input 0: the
    fragment reads the token from input 1, so the vault running at any other
    index is refused rather than reasoned about. Same unlock items as Path A.
    """
    s = bytearray()
    s.append(OP_TX_INPUT_INDEX)
    s += push_number(0)
    s.append(OP_NUMEQUALVERIFY)
    if p.control_id_in_witness:
        s.append(OP_TOALTSTACK)
    s += ma_journal_reconstruction_fragment(p)
    s += push_data(p.image_id)
    if p.control_id_in_witness:
        s.append(OP_FROMALTSTACK)
    else:
        s += push_data(p.control_id)
    s += push_data(bytes([HASHFN_POSEIDON2]))
    s += push_data(bytes([ZK_TAG_R0_SUCCINCT]))
    s.append(OP_ZKPRECOMPILE)
    return bytes(s)


def ma_journal_probe_redeem(p, expected_digest):
    """CONFORMANCE PROBE for scheme 0x03 (never deploy)."""
    assert len(expected_digest) == 32
    s = bytearray(ma_journal_reconstruction_fragment(p))
    s += push_data(expected_digest)
    s.append(OP_EQUALVERIFY)
    s.append(OP_1)
    return bytes(s)


def journal_probe_redeem(p, expected_digest):
    """CONFORMANCE PROBE (test vehicle, never deploy): the reconstruction
    fragment followed by an equality check against the expected journal
    digest computed off-chain. Proves the in-script reconstruction is
    byte-exact against a real engine without needing a receipt."""
    assert len(expected_digest) == 32
    s = bytearray(journal_reconstruction_fragment(p))
    s += push_data(expected_digest)
    s.append(OP_EQUALVERIFY)
    s.append(OP_1)
    return bytes(s)


def recovery_output_binding_fragment(recovery_spk, max_fee):
    """WC-RT-65: what a revealed recovery preimage may pay. Exactly one input,
    exactly one output, that output to the pinned script, and at most max_fee
    left for the miner. Shared by v1 Path B and the v2 RECOVER branch.

    Without it the preimage is a bearer instrument the moment it is
    broadcast: any node that relays the recovery can replace it with a spend
    of the same outpoint to itself, and a miner can simply mine its own.

    KIP-10 introspection and arithmetic only. OpAdd and the comparisons pop
    checked i64 in v2.1.0, and amounts top out near 2.9e18 < 2^63. No covenant
    or zk opcode: this is the path that has to work when newer consensus
    features do not."""
    s = bytearray()
    # One input. Each input runs its own copy of this check against output 0,
    # so without it two vault UTXOs could share one output and leave the
    # other to the fee (the WC-RT-58 shape).
    s.append(OP_TX_INPUT_COUNT)
    s += push_number(1)
    s.append(OP_NUMEQUALVERIFY)
    s.append(OP_TX_OUTPUT_COUNT)
    s += push_number(1)
    s.append(OP_NUMEQUALVERIFY)
    s += push_number(0)
    s.append(OP_TX_OUTPUT_SPK)
    s += push_data(recovery_spk)
    s.append(OP_EQUALVERIFY)
    # out0 + max_fee >= in. Consensus already refuses out0 > in, so the fee
    # is held to [0, max_fee] and everything else reaches recovery_spk.
    s += push_number(0)
    s.append(OP_TX_OUTPUT_AMOUNT)
    s += push_number(max_fee)
    s.append(OP_ADD)
    s.append(OP_TX_INPUT_INDEX)
    s.append(OP_TX_INPUT_AMOUNT)
    s.append(OP_GREATERTHANOREQUAL)
    s.append(OP_VERIFY)
    return bytes(s)


def check_recovery_spend(p, input_amount, outputs, n_inputs=1):
    """Off-chain mirror of recovery_output_binding_fragment, for builders.
    Call it BEFORE a preimage goes into a transaction: a recovery the script
    refuses still reveals the preimage. outputs is [(spk_bytes, amount)] with
    spk_bytes version-prefixed. p is v1 or v2 vault params; an unbound vault
    has nothing to check and returns False."""
    if p.recovery_spk is None:
        return False
    problems = []
    if n_inputs != 1:
        problems.append("a bound recovery spends exactly one input, not %d" % n_inputs)
    if len(outputs) != 1:
        problems.append("a bound recovery pays exactly one output, not %d" % len(outputs))
    else:
        spk, amount = outputs[0]
        if spk != p.recovery_spk:
            problems.append("the output pays %s but this vault's Path B is pinned to %s"
                            % (spk.hex(), p.recovery_spk.hex()))
        if amount + p.recovery_max_fee < input_amount:
            problems.append("fee %d exceeds the pinned cap %d"
                            % (input_amount - amount, p.recovery_max_fee))
    if problems:
        raise ValueError("; ".join(problems))
    return True


def path_b_fragment(p):
    """Path B: absolute-locktime hash-preimage recovery. Expects the
    32-byte recovery preimage on the stack (from the unlocking script).

    Two shapes. Bound (p.recovery_spk set, what every new vault gets): the
    output binding follows the preimage check, so a revealed preimage can
    only pay the pinned destination. Unbound: the original shape, kept byte
    for byte because funded vaults must stay spendable; its Path B is
    front-runnable once the preimage is broadcast (WC-RT-65), and the remedy
    is to roll such a vault into a bound one before its horizon."""
    s = bytearray()
    # WC-RT-27 (CRITICAL, found 5 Aug by adversarial review): this used to be
    # struct.pack("<Q", ...).rstrip(b"\x00"), which is NOT ScriptNum. rstrip
    # removes exactly the sign byte ScriptNum requires when the top byte has
    # bit 0x80 set. Every horizon at or above 2^31 encoded as a NEGATIVE
    # number, which CLTV rejects, so Path B was permanently dead; and 2^31
    # itself encoded as negative zero, which reads as 0 and DISABLES the
    # timelock entirely. Kaspa's DAA crosses 2^31 in roughly five years,
    # i.e. exactly when a long-horizon cold vault's recovery matures.
    s += push_data(scriptnum_encode(p.recovery_lock_time))
    # Kaspa's OpCheckLockTimeVerify POPS its operand (pop_raw), unlike
    # Bitcoin's BIP65 peek; no OpDrop follows. (Bug found by the engine
    # conformance test t3, 2 Aug: the extra OpDrop consumed the preimage.)
    s.append(OP_CHECKLOCKTIMEVERIFY)
    s.append(OP_SIZE)            # refuse absurd preimages: exactly 32 bytes
    s += push_number(32)
    s.append(OP_EQUALVERIFY)
    s.append(OP_SHA256)
    s += push_data(p.recovery_hash)
    s.append(OP_EQUALVERIFY)
    # getattr, not path_b_bound: the WOTS spike hands in its own params object.
    if getattr(p, "recovery_spk", None) is not None:
        s += recovery_output_binding_fragment(p.recovery_spk, p.recovery_max_fee)
    return bytes(s)


def redeem_script(p):
    """Full two-path redeem script. Spender pushes selector last:
    1 -> Path A (zk spend), 0 -> Path B (recovery).

    Stack hygiene (engine-conformance-tested, 2 Aug): OpZkPrecompile pushes
    true on success, so Path A already ends with exactly one truthy item;
    Path B ends empty after its OpEqualVerify and pushes its own OP_1. A
    trailing truthy after OpEndIf would trip the clean-stack rule on Path A
    (bug found by conformance tests T1/T4).

    A token vault (p.token_spend) wraps that in one more test: selector 2 is
    the token spend (token_path_fragment), and 1 and 0 fall through to the
    two-path script unchanged. OpEqual compares bytes, so only a minimal 2
    reaches the token branch, and the else branch's OpIf takes the selector
    exactly as before."""
    s = bytearray()
    if getattr(p, "token_spend", False):
        s.append(OP_DUP)
        s += push_number(SELECTOR_TOKEN)
        s.append(OP_EQUAL)
        s.append(OP_IF)
        s.append(OP_DROP)
        s += token_path_fragment(p)
        s.append(OP_ELSE)
    s.append(OP_IF)
    s += path_a_fragment(p)
    s.append(OP_ELSE)
    s += path_b_fragment(p)
    s.append(OP_1)
    s.append(OP_ENDIF)
    if getattr(p, "token_spend", False):
        s.append(OP_ENDIF)
    return bytes(s)


def p2sh_script_public_key(redeem):
    """Kaspa P2SH: OpBlake2b OpData32 <blake2b256(redeem)> OpEqual.
    Returns (spk_script_bytes, redeem_hash)."""
    h = hashlib.blake2b(redeem, digest_size=32).digest()
    return bytes([OP_BLAKE2B, 0x20]) + h + bytes([OP_EQUAL]), h


def vault_address(p, network="testnet"):
    """The fundable P2SH address of a vault instance. Stable for a given
    (scheme, policy_hash, image_id, control_id, recovery params) because the
    redeem script depends only on those, not on any spend's outpoint. Send
    TKAS/KAS here to create a vault UTXO. Uses our own Kaspa address codec
    (wallet/kaspa_address.py, verified against canonical rusty-kaspa vectors)."""
    from wallet import kaspa_address
    _, redeem_hash = p2sh_script_public_key(redeem_script(p))
    return kaspa_address.encode_p2sh_address(redeem_hash, network)


def spk_to_bytes(version, script):
    """ScriptPublicKey::to_bytes() as pushed by OpTxOutputSpk: u16
    BIG-ENDIAN version followed by the raw script bytes (SpkEncoding in
    rusty-kaspa crypto/txscript/src/lib.rs uses version.to_be_bytes();
    fixed 2 Aug after conformance review, was wrongly little-endian)."""
    return struct.pack(">H", version) + script


def unlock_script_path_a(claim, control_index, control_digests, seal, redeem,
                         control_id=None, selector=OP_1):
    """Unlocking (signature) script for a zk spend: the prover fields, the
    selector, then the redeem script (P2SH).

    Pass control_id for a witness-form vault (the default shape). Omit it only
    for a legacy vault whose redeem script pushes control_id itself. selector
    is OP_1 for Path A, OP_2 for a token vault's token branch."""
    if len(control_digests) % 32:
        raise ValueError("control_digests must be a multiple of 32 bytes")
    if control_id is not None and len(control_id) != 32:
        raise ValueError("control_id must be 32 bytes")
    if selector not in (OP_1, OP_2):
        raise ValueError("a zk unlock selects Path A (OP_1) or the token branch (OP_2)")
    s = bytearray()
    s += push_data(claim)
    s += push_data(struct.pack("<I", control_index))
    s += push_data(control_digests)
    s += push_data(seal)
    if control_id is not None:
        s += push_data(control_id)
    s.append(selector)
    s += push_data(redeem)
    return bytes(s)


def unlock_script_path_a_for(p, claim, control_index, control_digests, seal, redeem):
    """unlock_script_path_a with the control_id decision taken from the vault
    params, so a caller cannot pair a witness-form redeem with a script-form
    unlock (which fails deep inside the precompile with an unhelpful error).

    The redeem is CHECKED, not assumed: passing a script built from different
    params is the mistake this helper exists to prevent, and only rebuilding
    it here actually prevents it. (WC-RT-29: the first version of this helper
    only chose the control_id argument and let a mismatched redeem through.)"""
    expected = redeem_script(p)
    if redeem != expected:
        raise ValueError(
            "redeem script does not match these vault params (%d B vs %d B); "
            "a witness built here would not fit that script"
            % (len(redeem), len(expected)))
    return unlock_script_path_a(claim, control_index, control_digests, seal, redeem,
                                control_id=p.control_id if p.control_id_in_witness else None)


def unlock_script_token_for(p, claim, control_index, control_digests, seal, redeem):
    """The token branch's unlock (selector 2), with the same checks as
    unlock_script_path_a_for. A vault without the branch is refused here,
    because its redeem would read the 2 as Path A's selector and fail late."""
    if not getattr(p, "token_spend", False):
        raise ValueError("this vault has no token branch; it was not created "
                         "as a token vault")
    expected = redeem_script(p)
    if redeem != expected:
        raise ValueError(
            "redeem script does not match these vault params (%d B vs %d B); "
            "a witness built here would not fit that script"
            % (len(redeem), len(expected)))
    return unlock_script_path_a(claim, control_index, control_digests, seal, redeem,
                                control_id=p.control_id if p.control_id_in_witness else None,
                                selector=OP_2)


def unlock_script_path_b(recovery_preimage, redeem):
    s = bytearray()
    s += push_data(recovery_preimage)
    s.append(OP_0)               # selector: Path B
    s += push_data(redeem)
    return bytes(s)


# ------------------------------------------------------------ mass / fees
# Source-confirmed constants (rusty-kaspa master, post-Toccata, mainnet).
MASS_PER_TX_BYTE = 1
MASS_PER_SPK_BYTE = 10
MASS_PER_SIG_OP = 1000          # grams per declared sig-op (v0 txs)
TRANSIENT_BYTE_TO_MASS_FACTOR = 4
BLOCK_COMPUTE_LIMIT = 500_000
BLOCK_TRANSIENT_LIMIT = 1_000_000
ZK_R0_SUCCINCT_GRAMS = 250_000
SIGOPS_FOR_PQ_VERIFY = 255      # legacy v0 path: 255*1000 grams >= zk cost
GRAMS_PER_COMPUTE_BUDGET_UNIT = 100
SCRIPT_UNITS_PER_GRAM = 100
FREE_SCRIPT_UNITS_PER_INPUT = GRAMS_PER_COMPUTE_BUDGET_UNIT * SCRIPT_UNITS_PER_GRAM - 1
MIN_RELAY_FEE_SOMPI_PER_KG = 100_000
SOMPI_PER_KAS = 100_000_000


# MEASURED against the consensus helper get_zk_script_units_upper_bound on the
# real Path A spend (conformance t6, 2 Aug): the mempool's required per-input
# compute-budget upper bound for one tag-0x21 spend is exactly 25,000,000
# script units = 250,000 grams = 2,500 compute-budget units. This is the zk
# tag cost and is the binding term; it does not vary with seal size.
MEASURED_ZK_COMPUTE_BUDGET_UNITS = 2_500


def compute_budget_units(pushed_bytes=None, margin_units=0):
    """Per-input compute_commit budget (u16 units of 100 grams) for a v1
    (post-Toccata) zk spend. Returns the MEASURED tag-0x21 upper bound
    (2,500 CBU) plus an optional integer margin. pushed_bytes is accepted for
    backward compatibility and ignored: t6 showed the tag cost is the whole
    upper bound the mempool checks."""
    units = MEASURED_ZK_COMPUTE_BUDGET_UNITS + margin_units
    if units > 0xFFFF:
        raise ValueError("compute budget exceeds u16")
    return units


def estimated_serialized_size(version, sig_script_lens, output_script_lens,
                              payload_len=0, covenant_outputs=0):
    """Mirror of transaction_estimated_serialized_size
    (rusty-kaspa consensus/core/src/mass/mod.rs). This is the byte count the
    compute-mass formula uses, NOT the wire or JSON size: lengths are u64,
    the payload contributes a 32-byte hash as well as its bytes, and a
    version >= 1 input carries 2 extra bytes for the compute budget."""
    size = 2 + 8                                   # version, input count
    for n in sig_script_lens:
        size += 32 + 4                             # outpoint
        size += 8 + n                              # sig script len + bytes
        size += 8                                  # sequence
        if version >= 1:
            size += 2                              # compute_budget
    size += 8                                      # output count
    for n in output_script_lens:
        size += 8 + 2 + 8 + n                      # value, spk version, len, script
    # An output with a covenant binding also carries its authorizing input
    # (u16) and covenant id (32 bytes): transaction_output_estimated_serialized_size.
    size += 34 * int(covenant_outputs)
    size += 8 + 20 + 8 + 32 + 8 + payload_len      # locktime, subnet, gas,
    return size                                    # payload hash, payload len


# ---- KIP-9 persistent storage mass (consensus/core/src/mass/mod.rs) ----
# C, the parameter that scales inverse KAS value into mass.
STORAGE_MASS_PARAMETER = 100_000_000 * 10_000
# The fixed part of a UTXO's storage footprint: outpoint txid + index, amount,
# DAA score, is-coinbase flag, spk version, spk length.
UTXO_CONST_STORAGE = 32 + 4 + 8 + 8 + 1 + 2 + 8
UTXO_UNIT_SIZE = 100
BLOCK_STORAGE_LIMIT = 500_000


def utxo_plurality(spk_script_len, has_covenant=False):
    """How many 100-byte storage units a UTXO occupies. A standard 33-byte spk
    fits in one unit; our 34-byte P2PK and 35-byte P2SH scripts still do, but a
    large script does not, and plurality enters the mass formula SQUARED."""
    total = UTXO_CONST_STORAGE + spk_script_len + (32 if has_covenant else 0)
    return -(-total // UTXO_UNIT_SIZE)


def storage_mass(inputs, outputs):
    """KIP-9 storage mass. inputs and outputs are [(spk_script_len, amount)].

        max(0, C * (|O|/H(O) - |I|/A(I)))

    with the relaxed variant (harmonic mean on both sides) when |O| = 1, or
    |I| = 1, or |O| = |I| = 2. Integer division is applied per term exactly as
    consensus does it, because rounding here is not decorative: the whole
    point of the formula is to price UTXO proliferation, so it is dominated by
    the SMALLEST output. Splitting a spend into dust is what makes it explode.
    """
    C = STORAGE_MASS_PARAMETER
    if not inputs or not outputs:
        raise ValueError("need at least one input and one output")
    if any(e[1] <= 0 for e in inputs) or any(e[1] <= 0 for e in outputs):
        raise ValueError("all amounts must be positive")
    outs_plurality = 0
    harmonic_outs = 0
    for entry in outputs:
        spk_len, amount = entry[0], entry[1]
        has_cov = len(entry) > 2 and entry[2]
        pl = utxo_plurality(spk_len, has_cov)
        outs_plurality += pl
        harmonic_outs += C * pl * pl // amount
    ins_plurality = sum(utxo_plurality(e[0], len(e) > 2 and e[2]) for e in inputs)
    if outs_plurality == 1:
        relaxed = True
    elif len(inputs) > 2:
        relaxed = False
    else:
        relaxed = ins_plurality == 1 or (outs_plurality == 2 and ins_plurality == 2)
    if relaxed:
        harmonic_ins = sum(C * utxo_plurality(e[0], len(e) > 2 and e[2]) ** 2 // e[1]
                           for e in inputs)
        return max(0, harmonic_outs - harmonic_ins)
    # max(1): consensus clamps this. Without the clamp, small amounts on
    # large-script UTXOs drive the mean to zero and this raises
    # ZeroDivisionError from inside the mass model, where the caller was
    # promised a ValueError naming the problem (WC-RT-48).
    mean_ins = max(1, sum(e[1] for e in inputs) // ins_plurality)
    arithmetic_ins = ins_plurality * (C // mean_ins)
    return max(0, harmonic_outs - arithmetic_ins)


def transaction_masses(version, inputs, outputs, budget_units=None,
                       declared_sigops=None, payload_len=0):
    """All three mass dimensions for one transaction, the normalized value
    consensus uses for block fit, and fee_mass, the value the mempool prices
    the relay fee on.

      inputs:  [(sig_script_len, spk_script_len, amount[, has_covenant_id])]
      outputs: [(spk_script_len, amount[, has_covenant])]

    budget_units is one compute budget for every input, or a list with one
    per input (a token spend declares the zk input and the KCC-20 input
    differently).

    Normalization scales each dimension to the compute limit and takes the
    max, which is what consensus does; with the post-Toccata limits the
    cofactors are storage 1.0 and transient 0.5. fee_mass is the mempool's
    narrower value, max(compute, normalized transient), which leaves storage
    out of the relay floor (WC-RT-69).
    """
    size = estimated_serialized_size(version, [i[0] for i in inputs],
                                     [o[0] for o in outputs], payload_len,
                                     covenant_outputs=sum(1 for o in outputs
                                                          if len(o) > 2 and o[2]))
    # Consensus counts the 2-byte spk VERSION in the script-public-key mass,
    # not just the script. Missing that under-prices every output by 20 grams.
    spk_bytes = sum(2 + o[0] for o in outputs)
    if version >= 1:
        if budget_units is None:
            raise ValueError("version >= 1 inputs declare a compute budget")
        if isinstance(budget_units, (list, tuple)):
            if len(budget_units) != len(inputs):
                raise ValueError("one compute budget per input")
            script_mass = GRAMS_PER_COMPUTE_BUDGET_UNIT * sum(int(b) for b in budget_units)
        else:
            script_mass = GRAMS_PER_COMPUTE_BUDGET_UNIT * budget_units * len(inputs)
    else:
        if declared_sigops is None:
            raise ValueError("version 0 inputs declare a sig op count")
        script_mass = declared_sigops * 1000
    compute = size * MASS_PER_TX_BYTE + spk_bytes * MASS_PER_SPK_BYTE + script_mass
    transient = size * TRANSIENT_BYTE_TO_MASS_FACTOR
    storage = storage_mass([tuple(i[1:]) for i in inputs], outputs)
    nt = -(-transient * BLOCK_COMPUTE_LIMIT // BLOCK_TRANSIENT_LIMIT)
    ns = -(-storage * BLOCK_COMPUTE_LIMIT // BLOCK_STORAGE_LIMIT)
    # fee_mass is what the v2.1.0 mempool prices the relay fee on:
    # max(compute, normalized transient), with storage deliberately left out
    # (mining/src/mempool/check_transaction_standard.rs). storage is still a
    # hard block-fit limit and stays in `normalized` for reporting, but
    # pricing the relay floor on it refuses spends the network relays
    # (WC-RT-69).
    fee_mass = max(compute, nt)
    return {"size": size, "compute": compute, "transient": transient,
            "storage": storage, "normalized": max(compute, nt, ns),
            "fee_mass": fee_mass}


def block_fit_full(m):
    return (m["compute"] <= BLOCK_COMPUTE_LIMIT
            and m["transient"] <= BLOCK_TRANSIENT_LIMIT
            and m["storage"] <= BLOCK_STORAGE_LIMIT)


def gate_spend(version, inputs, outputs, fee, budget_units=None,
               declared_sigops=None, payload_len=0, check_conservation=True):
    """Compute every mass dimension and REFUSE a transaction that cannot be
    relayed or mined. Every builder goes through here, because the three ways
    to get this wrong have very different symptoms and none of them says what
    is actually wrong:

      - over the compute limit: relays, then is never mined
      - over the storage limit: rejected, and the amounts are the cause, not
        the bytes, so the transaction looks fine
      - under the relay fee: rejected outright

    inputs:  [(sig_script_len, spk_script_len, amount)]
    outputs: [(spk_script_len, amount)]
    Returns (masses, min_relay_fee)."""
    # WC-RT-49: value conservation, first. This function claimed to refuse a
    # transaction that cannot be relayed or mined, and every builder goes
    # through it, but it never compared inputs to outputs plus fee. A builder
    # bug that inflated an output was waved through by the one function whose
    # job was to catch it.
    problems = []
    if check_conservation:
        total_in = sum(e[2] for e in inputs)
        total_out = sum(o[1] for o in outputs)
        if total_in - total_out != fee:
            problems.append(
                "value is not conserved: inputs %d minus outputs %d is %d, but "
                "the stated fee is %d" % (total_in, total_out, total_in - total_out, fee))
        if fee <= 0:
            problems.append("fee must be positive, got %d" % fee)
        if any(o[1] <= 0 for o in outputs):
            problems.append("every output must be positive")
    if problems:
        raise ValueError("; ".join(problems))
    m = transaction_masses(version, inputs, outputs, budget_units,
                           declared_sigops, payload_len)
    # The floor is priced as the mempool prices it, on fee_mass, not on the
    # storage-inclusive normalized value (WC-RT-69).
    min_fee = min_relay_fee_sompi(m["fee_mass"])
    if m["compute"] > BLOCK_COMPUTE_LIMIT:
        problems.append("compute mass %d exceeds the per-block limit %d (lower the "
                        "declared compute budget or shrink the transaction)"
                        % (m["compute"], BLOCK_COMPUTE_LIMIT))
    if m["transient"] > BLOCK_TRANSIENT_LIMIT:
        problems.append("transient mass %d exceeds the per-block limit %d"
                        % (m["transient"], BLOCK_TRANSIENT_LIMIT))
    if m["storage"] > BLOCK_STORAGE_LIMIT:
        problems.append("storage mass %d exceeds the per-block limit %d (KIP-9 is "
                        "dominated by the SMALLEST output; consolidate or raise "
                        "the small amounts)" % (m["storage"], BLOCK_STORAGE_LIMIT))
    if fee < min_fee:
        problems.append("fee %d is below the minimum relay fee %d for fee "
                        "mass %d" % (fee, min_fee, m["fee_mass"]))
    if problems:
        raise ValueError("; ".join(problems))
    return m, min_fee


# spend_masses() was removed on 5 Aug (WC-RT-31). It duplicated
# transaction_masses() but omitted storage mass from the normalized value and
# forgot to multiply the per-input compute budget by the input count, so it
# under-reported compute by 100 * budget * (n-1) grams on any multi-input
# spend. Two mass models that disagree is worse than one. Use
# transaction_masses(), or gate_spend() which wraps it.


def min_relay_fee_sompi(normalized_mass):
    fee = normalized_mass * MIN_RELAY_FEE_SOMPI_PER_KG // 1000
    return max(fee, MIN_RELAY_FEE_SOMPI_PER_KG)


def block_fit(masses):
    """Deprecated: ignores storage mass. Use block_fit_full()."""
    return block_fit_full(masses) if "storage" in masses else (
        masses["compute"] <= BLOCK_COMPUTE_LIMIT
        and masses["transient"] <= BLOCK_TRANSIENT_LIMIT)
