#!/usr/bin/env python3
"""Kaspa transaction signature hashing and P2PK input signing.

Written from rusty-kaspa v2.0.0:
  consensus/core/src/hashing/sighash.rs  calc_schnorr_signature_hash and the
                                         four reusable sub-hashes
  consensus/core/src/hashing/mod.rs      HasherExtensions: every integer is
                                         little-endian; write_var_bytes is
                                         u64 LE length followed by the bytes
  crypto/hashes/src/hashers.rs           TransactionSigningHash is blake2b
                                         with a 32-byte digest, KEYED with
                                         the literal b"TransactionSigningHash"
  consensus/core/src/tx.rs               ComputeCommit: version 0 inputs
                                         carry sig_op_count: u8, version >= 1
                                         inputs carry compute_budget: u16

Transaction version changes what is signed, which is the easiest thing in
this file to get quietly wrong.  For version >= 1 (post-Toccata) the
sig-op-count commitments drop out of the sighash entirely and each output
gains a covenant flag.  For version 0 the sig-op counts are committed and
there is no covenant flag.  Both branches are implemented.

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet.tn10.keytool import schnorr_sign  # noqa: E402

ZERO_HASH = bytes(32)
SUBNETWORK_NATIVE = bytes(20)

SIG_HASH_ALL = 0x01
SIG_HASH_NONE = 0x02
SIG_HASH_SINGLE = 0x04
SIG_HASH_ANY_ONE_CAN_PAY = 0x80
SIG_HASH_MASK = 0x07

# consensus/core/src/sign.rs: a signed input on a version >= 1 transaction
# commits mass_per_sig_op (1000) / GRAMS_PER_COMPUTE_BUDGET_UNIT (100).
COMPUTE_BUDGET_PER_SIG_OP = 10


class Hasher:
    """TransactionSigningHash: keyed blake2b-256, little-endian integers."""

    def __init__(self, key=b"TransactionSigningHash"):
        self.h = hashlib.blake2b(digest_size=32, key=key)

    def update(self, b):
        self.h.update(b)
        return self

    def u8(self, v):
        return self.update(struct.pack("<B", v))

    def u16(self, v):
        return self.update(struct.pack("<H", v))

    def u32(self, v):
        return self.update(struct.pack("<I", v))

    def u64(self, v):
        return self.update(struct.pack("<Q", v))

    def boolean(self, v):
        return self.u8(1 if v else 0)

    def var_bytes(self, b):
        return self.u64(len(b)).update(b)

    def final(self):
        return self.h.digest()


# ------------------------------------------------------------------- model
class Input:
    def __init__(self, txid, index, sequence=0, signature_script=b"",
                 sig_op_count=0, compute_budget=0):
        self.txid = txid                      # 32 bytes, node byte order
        self.index = index
        self.sequence = sequence
        self.signature_script = signature_script
        self.sig_op_count = sig_op_count      # version 0 only
        self.compute_budget = compute_budget  # version >= 1 only


class Output:
    def __init__(self, value, spk_script, spk_version=0, covenant=None):
        self.value = value
        self.spk_script = spk_script
        self.spk_version = spk_version
        self.covenant = covenant              # None, or (authorizing_input, id32)


class Utxo:
    def __init__(self, amount, spk_script, spk_version=0):
        self.amount = amount
        self.spk_script = spk_script
        self.spk_version = spk_version


class Tx:
    def __init__(self, version, inputs, outputs, lock_time=0,
                 subnetwork_id=SUBNETWORK_NATIVE, gas=0, payload=b""):
        self.version = version
        self.inputs = inputs
        self.outputs = outputs
        self.lock_time = lock_time
        self.subnetwork_id = subnetwork_id
        self.gas = gas
        self.payload = payload


# -------------------------------------------------------------- sub-hashes
def _is_all(t):
    return t & SIG_HASH_MASK == SIG_HASH_ALL


def _is_none(t):
    return t & SIG_HASH_MASK == SIG_HASH_NONE


def _is_single(t):
    return t & SIG_HASH_MASK == SIG_HASH_SINGLE


def _is_acp(t):
    return t & SIG_HASH_ANY_ONE_CAN_PAY == SIG_HASH_ANY_ONE_CAN_PAY


def previous_outputs_hash(tx, t):
    if _is_acp(t):
        return ZERO_HASH
    h = Hasher()
    for i in tx.inputs:
        h.update(i.txid).u32(i.index)
    return h.final()


def sequences_hash(tx, t):
    if _is_single(t) or _is_acp(t) or _is_none(t):
        return ZERO_HASH
    h = Hasher()
    for i in tx.inputs:
        h.u64(i.sequence)
    return h.final()


def sig_op_counts_hash(tx, t):
    if _is_acp(t):
        return ZERO_HASH
    h = Hasher()
    for i in tx.inputs:
        h.u8(i.sig_op_count)
    return h.final()


def payload_hash(tx):
    if tx.subnetwork_id == SUBNETWORK_NATIVE and not tx.payload:
        return ZERO_HASH
    return Hasher().var_bytes(tx.payload).final()


def _hash_script_public_key(h, version, script):
    h.u16(version).var_bytes(script)


def _hash_output(h, out, tx_version):
    h.u64(out.value)
    _hash_script_public_key(h, out.spk_version, out.spk_script)
    if tx_version >= 1:
        h.boolean(out.covenant is not None)
        if out.covenant is not None:
            h.u16(out.covenant[0]).update(out.covenant[1])


def outputs_hash(tx, t, input_index):
    if _is_none(t):
        return ZERO_HASH
    if _is_single(t):
        if input_index >= len(tx.outputs):
            return ZERO_HASH
        h = Hasher()
        _hash_output(h, tx.outputs[input_index], tx.version)
        return h.final()
    h = Hasher()
    for out in tx.outputs:
        _hash_output(h, out, tx.version)
    return h.final()


# ------------------------------------------------------------------ sighash
def calc_schnorr_signature_hash(tx, input_index, utxos, hash_type=SIG_HASH_ALL):
    inp = tx.inputs[input_index]
    utxo = utxos[input_index]
    h = Hasher()
    h.u16(tx.version)
    h.update(previous_outputs_hash(tx, hash_type))
    h.update(sequences_hash(tx, hash_type))
    if tx.version < 1:
        h.update(sig_op_counts_hash(tx, hash_type))
    h.update(inp.txid).u32(inp.index)                        # hash_outpoint
    _hash_script_public_key(h, utxo.spk_version, utxo.spk_script)
    h.u64(utxo.amount).u64(inp.sequence)
    if tx.version < 1:
        h.u8(inp.sig_op_count)
    h.update(outputs_hash(tx, hash_type, input_index))
    h.u64(tx.lock_time)
    h.update(tx.subnetwork_id)
    h.u64(tx.gas)
    h.update(payload_hash(tx))
    h.u8(hash_type)
    return h.final()


def sign_input_p2pk(tx, input_index, utxos, secret, hash_type=SIG_HASH_ALL):
    """Return the signature script for a P2PK input: OP_DATA_65 <sig64||type>."""
    msg = calc_schnorr_signature_hash(tx, input_index, utxos, hash_type)
    sig = schnorr_sign(msg, secret)
    return bytes([65]) + sig + bytes([hash_type])


# ---------------------------------------------------------------- RPC shape
def spk_to_rpc(version, script):
    """wRPC JSON encodes ScriptPublicKey as ONE compact hex string:
    the u16 version as 4 big-endian hex chars, then the script.
    (consensus/core/src/tx/script_public_key.rs, the is_human_readable arm.)
    This is the same big-endian version convention as ScriptPublicKey::to_bytes."""
    return "%04x%s" % (version, script.hex())


def spk_from_rpc(value):
    """Accept either the compact hex string or the struct form."""
    if isinstance(value, str):
        return int(value[:4], 16), bytes.fromhex(value[4:])
    return int(value.get("version", 0)), bytes.fromhex(value["scriptPublicKey"])


def covenant_to_rpc(covenant):
    """RpcCovenantBinding as the JSON wRPC carries it: CovenantBinding with
    camelCase serde (consensus/core/src/tx.rs), the id as a 64-hex Hash.
    `covenant` is (authorizing_input, id32) or None. WC-RT-36: this is the
    same pair _hash_output commits, so what is signed is what is sent."""
    if covenant is None:
        return None
    auth, cid = covenant
    if not 0 <= int(auth) <= 0xFFFF:
        raise ValueError("authorizing input %r does not fit u16" % (auth,))
    cid = bytes(cid)
    if len(cid) != 32:
        raise ValueError("covenant id must be 32 bytes")
    return {"authorizingInput": int(auth), "covenantId": cid.hex()}


def covenant_id(outpoint_txid, outpoint_index, auth_outputs):
    """The id a genesis covenant output must carry
    (consensus/core/src/hashing/covenant_id.rs, rusty-kaspa v2.0.1): keyed
    blake2b-256 "CovenantID" over the authorizing input's outpoint, the count
    of outputs it authorizes, then per output its index (u32), value (u64),
    spk version (u16) and script (u64 length, then bytes). auth_outputs is
    [(index, value, spk_version, script)] in output order. Consensus
    recomputes this for every genesis binding and refuses a mismatch."""
    h = Hasher(key=b"CovenantID")
    h.update(bytes(outpoint_txid)).u32(int(outpoint_index)).u64(len(auth_outputs))
    for index, value, spk_version, script in auth_outputs:
        h.u32(int(index)).u64(int(value)).u16(int(spk_version)).var_bytes(bytes(script))
    return h.final()


def to_rpc(tx, storage_mass=0):
    """RpcTransaction (rpc/core/src/model/tx.rs, camelCase serde).
    Optional fields are emitted explicitly as null: serde only defaults a
    field when it is marked #[serde(default)], and these are not."""
    return {
        "version": tx.version,
        "inputs": [{
            "previousOutpoint": {"transactionId": i.txid.hex(), "index": i.index},
            "signatureScript": i.signature_script.hex(),
            "sequence": i.sequence,
            "sigOpCount": i.sig_op_count,
            "computeBudget": i.compute_budget,
            "verboseData": None,
        } for i in tx.inputs],
        # WC-RT-36: the covenant is COMMITTED in the sighash for tx version
        # >= 1, so emitting a hard-coded null here would sign one transaction
        # and broadcast another. covenant_to_rpc emits the pair the sighash
        # hashes.
        "outputs": [{
            "value": o.value,
            "scriptPublicKey": spk_to_rpc(o.spk_version, o.spk_script),
            "verboseData": None,
            "covenant": covenant_to_rpc(o.covenant),
        } for o in tx.outputs],
        "lockTime": tx.lock_time,
        "subnetworkId": tx.subnetwork_id.hex(),
        "gas": tx.gas,
        "payload": tx.payload.hex(),
        "mass": storage_mass,
        "verboseData": None,
    }
