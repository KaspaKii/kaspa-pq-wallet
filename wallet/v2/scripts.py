#!/usr/bin/env python3
"""v2 scripts: the two-phase vault.

  VAULT script   (fixed shape, is the vault address)
     UNVAULT  : K-of-N zk quorum; exactly ONE output, which the journal
                binds to the committed staging script pubkey
     RECOVER  : M-of-N recovery secrets after an absolute timelock

  STAGING script (built fresh per spend, committed at unvault)
     COMPLETE : keyless, only after `delay` blocks measured from the staging
                UTXO's own creation height, and only paying the exact
                destinations committed at unvault
     VETO     : immediate, M-of-N veto secrets, and MUST pay the committed
                cold script pubkey: vetoers can stop, never steal

Why the vault script has a fixed shape and the staging script does not:
Kaspa script has no loops, so a variable number of outputs must be unrolled.
The vault script is the address and is fixed at vault creation, so it can only
handle a fixed output count, hence "unvault always pays exactly one output
into staging". The staging script is built per spend, so it CAN be unrolled
for N destinations. That is what makes batch corporate payments possible.

Spec: docs/V2-ARCHITECTURE.md.
Copyright (c) 2026 KiiLabs.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import hashlib  # noqa: E402
from wallet.pqvault import (  # noqa: E402
    push_data, push_number, scriptnum_encode, spk_to_bytes,
    recovery_binding, recovery_output_binding_fragment,
    OP_IF, OP_ELSE, OP_ENDIF, OP_1, OP_VERIFY, OP_SWAP, OP_DUP, OP_SIZE,
    OP_CAT, OP_SHA256, OP_EQUAL, OP_EQUALVERIFY, OP_BLAKE2B,
    OP_CHECKLOCKTIMEVERIFY, OP_ZKPRECOMPILE,
    OP_TX_INPUT_INDEX, OP_OUTPOINT_TXID, OP_OUTPOINT_INDEX, OP_TX_INPUT_AMOUNT,
    OP_TX_OUTPUT_COUNT, OP_TX_OUTPUT_AMOUNT, OP_TX_OUTPUT_SPK,
    HASHFN_POSEIDON2, ZK_TAG_R0_SUCCINCT,
)
from wallet.v2.binding import JOURNAL_VERSION_V2, SCHEME_MLDSA44  # noqa: E402

# --- opcodes v2 needs that v1 did not ---
OP_TOALTSTACK = 0x6B
OP_FROMALTSTACK = 0x6C
OP_ADD = 0x93
OP_NUMEQUALVERIFY = 0x9D
OP_GREATERTHANOREQUAL = 0xA2
OP_TX_INPUT_DAA_SCORE = 0xC0   # the spent UTXO's creation height
OP_TX_INPUT_COUNT = 0xB3       # pushes ScriptNum(#inputs)


# ------------------------------------------------------------ helpers

def _m_of_n_secret_check(secret_hashes, m):
    """M-of-N hash-preimage gate.

    Witness supplies, for slot i (processed 0..N-1), a selector on top and,
    when the selector is true, the preimage beneath it. Each slot leaves 1 or 0
    on the alt stack; the results are summed and compared against M.

    The alt stack is used because each slot must leave the next slot's selector
    on top of the data stack; alt-stack moves are also unmetered in Kaspa.
    """
    if not (1 <= m <= len(secret_hashes)):
        raise ValueError("need 1 <= M <= N secret hashes")
    if any(len(h) != 32 for h in secret_hashes):
        raise ValueError("secret hashes must be 32 bytes")
    s = bytearray()
    for h in secret_hashes:
        s.append(OP_IF)
        s.append(OP_SIZE)                 # refuse absurd preimages
        s += push_number(32)
        s.append(OP_NUMEQUALVERIFY)
        s.append(OP_SHA256)
        s += push_data(h)
        s.append(OP_EQUALVERIFY)
        s += push_number(1)
        s.append(OP_ELSE)
        s += push_number(0)
        s.append(OP_ENDIF)
        s.append(OP_TOALTSTACK)
    s.append(OP_FROMALTSTACK)
    for _ in range(len(secret_hashes) - 1):
        s.append(OP_FROMALTSTACK)
        s.append(OP_ADD)
    s += push_number(m)
    s.append(OP_GREATERTHANOREQUAL)
    s.append(OP_VERIFY)
    return bytes(s)


def _outputs_digest_fragment(count):
    """In-script reconstruction of binding.outputs_digest for `count` outputs.
    Leaves the digest on the stack top."""
    s = bytearray()
    s += push_data(scriptnum_encode(count))       # SN(count) prefix
    for i in range(count):
        s += push_number(i)
        s.append(OP_TX_OUTPUT_SPK)
        s.append(OP_SHA256)
        s.append(OP_CAT)
        s += push_number(i)
        s.append(OP_TX_OUTPUT_AMOUNT)
        s.append(OP_SHA256)
        s.append(OP_CAT)
    s.append(OP_SHA256)
    return bytes(s)


def _inputs_digest_fragment_single():
    """In-script reconstruction of binding.inputs_digest for the single-input
    unvault. Leaves the digest on the stack top."""
    s = bytearray()
    s += push_data(scriptnum_encode(1))
    s.append(OP_TX_INPUT_INDEX); s.append(OP_OUTPOINT_TXID); s.append(OP_CAT)
    s.append(OP_TX_INPUT_INDEX); s.append(OP_OUTPOINT_INDEX)
    s.append(OP_SHA256); s.append(OP_CAT)
    s.append(OP_TX_INPUT_INDEX); s.append(OP_TX_INPUT_AMOUNT)
    s.append(OP_SHA256); s.append(OP_CAT)
    s.append(OP_SHA256)
    return bytes(s)


def p2sh_spk(redeem):
    """Kaspa P2SH script pubkey bytes and the redeem hash."""
    h = hashlib.blake2b(redeem, digest_size=32).digest()
    return bytes([OP_BLAKE2B, 0x20]) + h + bytes([OP_EQUAL]), h


# ------------------------------------------------------- staging script

class StagingParams(object):
    """Everything the staging script commits to. All of it is declared in the
    proposal so each signer can derive the staging script, and therefore the
    preimage they sign, independently of the coordinator."""

    def __init__(self, destinations_digest, dest_count, delay_blocks,
                 veto_hashes, veto_m, cold_spk, veto_max_fee=None):
        if len(destinations_digest) != 32:
            raise ValueError("destinations_digest must be 32 bytes")
        if dest_count < 1:
            raise ValueError("need at least one destination")
        if delay_blocks < 0:
            raise ValueError("delay must be non-negative")
        # WC-RT-34: cold_spk is compared against what OpTxOutputSpk pushes,
        # which is the VERSION-PREFIXED serialization. A raw script here makes
        # the veto branch permanently unsatisfiable, so staged funds could
        # only ever complete, which is the exact opposite of what veto
        # authority is for. Two bytes of version, then a plausible script.
        if len(cold_spk) < 3:
            raise ValueError("cold_spk must be spk_to_bytes(version, script)")
        self.destinations_digest = destinations_digest
        self.dest_count = int(dest_count)
        self.delay_blocks = int(delay_blocks)
        self.veto_hashes = list(veto_hashes)
        self.veto_m = int(veto_m)
        self.cold_spk = cold_spk
        # WC-RT-66: set, the staging script is the 30 Oct shape (VETO pays
        # cold with this fee cap on one input; COMPLETE takes one input).
        # None keeps the original shape for staging UTXOs already funded.
        self.veto_max_fee = None if veto_max_fee is None else int(veto_max_fee)
        if self.veto_max_fee is not None and self.veto_max_fee < 1:
            raise ValueError("veto_max_fee must be positive")

    @property
    def bound(self):
        return self.veto_max_fee is not None


def staging_script(p):
    """COMPLETE (after delay, to the committed destinations) or VETO
    (immediate, M-of-N secrets, only to the committed cold script).

    The bound shape (p.veto_max_fee set, WC-RT-66) differs in two places.
    COMPLETE refuses a second input: it is keyless and checks only the
    outputs, so two byte-identical stagings (a repeated identical payment)
    could be completed together, paying the destinations once and leaving
    the other staging to the fee. VETO ends in the Path B output binding:
    one input, one output to cold, at most veto_max_fee left as fee. The
    original VETO pinned cold but not the amount, so once veto preimages
    were broadcast anyone could relay a version paying cold the storage-mass
    minimum with the rest as fee, and RBF made it win. The v2 guest ports
    this function byte for byte."""
    s = bytearray()
    s.append(OP_IF)

    # --- COMPLETE: keyless, only after `delay` blocks from THIS utxo's birth
    if p.bound:
        s.append(OP_TX_INPUT_COUNT)
        s += push_number(1)
        s.append(OP_NUMEQUALVERIFY)
    s.append(OP_TX_INPUT_INDEX)
    s.append(OP_TX_INPUT_DAA_SCORE)        # the staging UTXO's creation height
    s += push_number(p.delay_blocks)
    s.append(OP_ADD)                       # earliest permissible completion
    s.append(OP_CHECKLOCKTIMEVERIFY)       # tx.lock_time must be >= that
    s.append(OP_TX_OUTPUT_COUNT)
    s += push_number(p.dest_count)
    s.append(OP_NUMEQUALVERIFY)
    s += _outputs_digest_fragment(p.dest_count)
    s += push_data(p.destinations_digest)
    s.append(OP_EQUALVERIFY)
    s += push_number(1)

    s.append(OP_ELSE)

    # --- VETO: immediate, but can only ever pay the committed cold vault
    s += _m_of_n_secret_check(p.veto_hashes, p.veto_m)
    if p.bound:
        s += recovery_output_binding_fragment(p.cold_spk, p.veto_max_fee)
    else:
        s.append(OP_TX_OUTPUT_COUNT)
        s += push_number(1)
        s.append(OP_NUMEQUALVERIFY)
        s += push_number(0)
        s.append(OP_TX_OUTPUT_SPK)
        s += push_data(p.cold_spk)
        s.append(OP_EQUALVERIFY)
    s += push_number(1)

    s.append(OP_ENDIF)
    return bytes(s)


def staging_address_spk(p):
    return p2sh_spk(staging_script(p))


def unlock_staging_complete(redeem):
    """COMPLETE is keyless: just the selector and the redeem script."""
    return bytes([OP_1]) + push_data(redeem)


def _secret_witness(preimages_by_slot, n):
    """Selector (and preimage) for EVERY one of the n slots, pushed in reverse
    so slot 0's selector ends up on top: the script consumes slot 0 first.
    Every slot must be represented: the script unrolls all n, so a missing
    selector would make a slot pop whatever lies beneath it."""
    if any(i >= n or i < 0 for i in preimages_by_slot):
        raise ValueError("slot index outside 0..%d" % (n - 1))
    s = bytearray()
    for i in range(n - 1, -1, -1):
        if i in preimages_by_slot:
            s += push_data(preimages_by_slot[i])
            s += push_number(1)
        else:
            s += push_number(0)
    return bytes(s)


def unlock_staging_veto(preimages_by_slot, redeem, n):
    """VETO witness. `n` is the number of veto slots in the staging script."""
    s = bytearray(_secret_witness(preimages_by_slot, n))
    s += push_number(0)          # selector: VETO branch
    s += push_data(redeem)
    return bytes(s)


# --------------------------------------------------------- vault script

class VaultParamsV2(object):
    def __init__(self, policy_hash, image_id, control_id,
                 recovery_hashes, recovery_m, recovery_lock_daa,
                 scheme=SCHEME_MLDSA44, control_id_in_witness=True,
                 recovery_spk=None, recovery_max_fee=None,
                 staging_in_witness=False):
        for name, v in (("policy_hash", policy_hash), ("image_id", image_id),
                        ("control_id", control_id)):
            if len(v) != 32:
                raise ValueError("%s must be 32 bytes" % name)
        self.policy_hash = policy_hash
        self.image_id = image_id
        self.control_id = control_id
        self.recovery_hashes = list(recovery_hashes)
        self.recovery_m = int(recovery_m)
        if not 0 <= int(recovery_lock_daa) <= (1 << 63) - 1:
            raise ValueError("recovery_lock_daa out of ScriptNum range")
        self.recovery_lock_daa = int(recovery_lock_daa)
        self.scheme = scheme
        # See pqvault.path_a_fragment. Keeping control_id out of the address
        # means a change to the consensus ALLOWED_CONTROL_ROOT costs a
        # re-proof rather than stranding every funded vault.
        self.control_id_in_witness = bool(control_id_in_witness)
        # WC-RT-65: where RECOVER may pay. None keeps the original unbound
        # branch, which funded v2 vaults depend on. See pqvault.path_b_fragment.
        self.recovery_spk, self.recovery_max_fee = recovery_binding(
            recovery_spk, recovery_max_fee)

        # Red team S-1 (CRITICAL): the unvault publishes the staging script.
        # A P2SH spend needs the whole redeem, and the staging redeem embeds
        # the destinations digest, so without this the vetoers cannot build a
        # veto for a staging whose destinations they were never told, which
        # is exactly the unvault a party holding K keys would make.
        self.staging_in_witness = bool(staging_in_witness)

    @property
    def recover_bound(self):
        return self.recovery_spk is not None


def vault_script(p):
    """UNVAULT (zk quorum, exactly one output into the committed staging
    script) or RECOVER (M-of-N secrets after an absolute timelock).

    Stack on entry to UNVAULT, top to bottom:
        [control_id(32),] valid_from(SN), tail(64), seal, control_digests,
        control_index, claim
    where tail = SHA256(SN(valid_until)) || context_digest. control_id is
    present only in the default witness form, and is stashed on the alt stack
    immediately so the rest of the branch is identical either way.
    The witness-supplied pieces cannot be lied about: they are folded into the
    preimage, so a wrong value yields a journal digest the receipt does not
    prove. valid_from is additionally enforced on-chain by CLTV.
    """
    s = bytearray()
    s.append(OP_IF)

    if p.control_id_in_witness:
        s.append(OP_TOALTSTACK)            # stash the witness control_id

    # WC-RT-58: exactly one INPUT. The journal's inputs_digest is rebuilt
    # in-script for a single input, so a multi-input spend would bind a digest
    # over one input while consuming several. The tier is selected from the
    # total the guest was shown, so without this a spender could present a
    # small input to the guest and consume large ones alongside it.
    s.append(OP_TX_INPUT_COUNT)
    s += push_number(1)
    s.append(OP_NUMEQUALVERIFY)

    # exactly one output: the staging UTXO
    s.append(OP_TX_OUTPUT_COUNT)
    s += push_number(1)
    s.append(OP_NUMEQUALVERIFY)

    if p.staging_in_witness:
        # The witness carries the staging redeem; it must be the preimage of
        # output 0's P2SH. Now it is on chain for every vetoer to read.
        s.append(OP_BLAKE2B)
        s += push_data(b"\x00\x00" + bytes([OP_BLAKE2B, 0x20]))
        s.append(OP_SWAP)
        s.append(OP_CAT)
        s += push_data(bytes([OP_EQUAL]))
        s.append(OP_CAT)
        s += push_number(0)
        s.append(OP_TX_OUTPUT_SPK)
        s.append(OP_EQUALVERIFY)

    # valid_from: enforce on-chain, then fold into the preimage
    s.append(OP_DUP)
    s.append(OP_CHECKLOCKTIMEVERIFY)       # pops the duplicate
    s.append(OP_SHA256)                    # E = SHA256(SN(valid_from))

    # A = version || scheme || policy_hash
    s += push_data(bytes([JOURNAL_VERSION_V2, p.scheme]) + p.policy_hash)
    # B = inputs_digest
    s += _inputs_digest_fragment_single()
    s.append(OP_CAT)
    # C = SHA256(SN(total_in))  (single input: the input amount)
    s.append(OP_TX_INPUT_INDEX); s.append(OP_TX_INPUT_AMOUNT); s.append(OP_SHA256)
    s.append(OP_CAT)
    # D = outputs_digest over the single staging output
    s += _outputs_digest_fragment(1)
    s.append(OP_CAT)                       # A||B||C||D

    s.append(OP_SWAP); s.append(OP_CAT)    # ||E
    s.append(OP_SWAP); s.append(OP_CAT)    # ||tail  -> full 226-byte preimage
    s.append(OP_SHA256)                    # journal digest

    s += push_data(p.image_id)
    if p.control_id_in_witness:
        s.append(OP_FROMALTSTACK)          # control_id, back in position
    else:
        s += push_data(p.control_id)
    s += push_data(bytes([HASHFN_POSEIDON2]))
    s += push_data(bytes([ZK_TAG_R0_SUCCINCT]))
    s.append(OP_ZKPRECOMPILE)              # pushes true on success

    s.append(OP_ELSE)

    # --- RECOVER: M-of-N secrets after an absolute timelock, and when bound,
    # only to the pinned recovery script (WC-RT-65). Unbound, the M revealed
    # secrets authorize any transaction once broadcast.
    s += push_data(scriptnum_encode(p.recovery_lock_daa))
    s.append(OP_CHECKLOCKTIMEVERIFY)
    s += _m_of_n_secret_check(p.recovery_hashes, p.recovery_m)
    if p.recover_bound:
        s += recovery_output_binding_fragment(p.recovery_spk, p.recovery_max_fee)
    s += push_number(1)

    s.append(OP_ENDIF)
    return bytes(s)


def vault_spk(p):
    return p2sh_spk(vault_script(p))


def vault_journal_probe(p, expected_digest):
    """CONFORMANCE PROBE (test vehicle, never deploy). The UNVAULT branch's
    journal-v2 reconstruction, ending in an equality check against a digest
    computed off-chain instead of the precompile call. Proves the 226-byte
    in-script reconstruction, including the witness-supplied tail and the
    on-chain valid_from enforcement, is byte-exact on a real engine."""
    if len(expected_digest) != 32:
        raise ValueError("expected_digest must be 32 bytes")
    full = vault_script(p)
    # Everything from OP_IF up to (not including) the four constant pushes and
    # the precompile is the reconstruction; rebuild it here rather than slicing.
    s = bytearray()
    s.append(OP_TX_OUTPUT_COUNT)
    s += push_number(1)
    s.append(OP_NUMEQUALVERIFY)
    s.append(OP_DUP)
    s.append(OP_CHECKLOCKTIMEVERIFY)
    s.append(OP_SHA256)
    s += push_data(bytes([JOURNAL_VERSION_V2, p.scheme]) + p.policy_hash)
    s += _inputs_digest_fragment_single()
    s.append(OP_CAT)
    s.append(OP_TX_INPUT_INDEX); s.append(OP_TX_INPUT_AMOUNT); s.append(OP_SHA256)
    s.append(OP_CAT)
    s += _outputs_digest_fragment(1)
    s.append(OP_CAT)
    s.append(OP_SWAP); s.append(OP_CAT)
    s.append(OP_SWAP); s.append(OP_CAT)
    s.append(OP_SHA256)
    s += push_data(expected_digest)
    s.append(OP_EQUALVERIFY)
    s += push_number(1)
    assert full  # keep the real script referenced for drift awareness
    return bytes(s)


def unlock_journal_probe(valid_from_daa, valid_until_daa, context_digest, redeem):
    """Witness for the probe: just the tail and valid_from (no proof fields)."""
    from wallet.pqvault import sha256
    tail = sha256(scriptnum_encode(valid_until_daa)) + context_digest
    s = bytearray()
    s += push_data(tail)
    s += push_data(scriptnum_encode(valid_from_daa))
    s += push_data(redeem)
    return bytes(s)


def unlock_vault_unvault(claim, control_index, control_digests, seal,
                         valid_from_daa, valid_until_daa, context_digest, redeem,
                         control_id=None, staging_redeem=None):
    if len(context_digest) != 32:
        raise ValueError("context_digest must be 32 bytes")
    """UNVAULT witness, bottom to top: proof fields, then tail, then
    valid_from, then control_id (witness form only), then the selector and
    redeem. Use unlock_vault_unvault_for to take that decision from the
    vault params rather than by hand."""
    import struct
    from wallet.pqvault import sha256
    if len(control_digests) % 32:
        raise ValueError("control_digests must be a multiple of 32 bytes")
    tail = sha256(scriptnum_encode(valid_until_daa)) + context_digest
    s = bytearray()
    s += push_data(claim)
    s += push_data(struct.pack("<I", control_index))
    s += push_data(control_digests)
    s += push_data(seal)
    s += push_data(tail)
    s += push_data(scriptnum_encode(valid_from_daa))
    if staging_redeem is not None:
        s += push_data(staging_redeem)     # S-1: published for the vetoers
    if control_id is not None:
        if len(control_id) != 32:
            raise ValueError("control_id must be 32 bytes")
        s += push_data(control_id)
    s += push_number(1)                    # selector: UNVAULT
    s += push_data(redeem)
    return bytes(s)


def unlock_vault_unvault_for(p, claim, control_index, control_digests, seal,
                             valid_from_daa, valid_until_daa, context_digest, redeem,
                             staging_redeem=None):
    """unlock_vault_unvault with the control_id placement taken from the vault
    params, so a witness-form script cannot be paired with a script-form
    witness (which fails deep inside the precompile with an unhelpful error)."""
    expected = vault_script(p)
    if redeem != expected:
        raise ValueError("redeem script does not match these vault params "
                         "(%d B vs %d B)" % (len(redeem), len(expected)))
    if p.staging_in_witness != (staging_redeem is not None):
        raise ValueError("this vault script %s the staging redeem in the witness"
                         % ("needs" if p.staging_in_witness else "takes no"))
    return unlock_vault_unvault(claim, control_index, control_digests, seal,
                                valid_from_daa, valid_until_daa, context_digest, redeem,
                                control_id=p.control_id if p.control_id_in_witness else None,
                                staging_redeem=staging_redeem)


def staging_redeem_from_unvault(sig_script):
    """The staging redeem an unvault published (S-1), read back from its
    signature script, for a vetoer who was never shown the proposal.
    Witness, bottom to top: claim, control_index, control_digests, seal,
    tail, valid_from, staging_redeem, [control_id], selector, vault redeem."""
    pushes = _pushes(sig_script)
    if len(pushes) < 9:
        raise ValueError("not a staging-revealing unvault signature script")
    return pushes[6]


def _pushes(script):
    out, i = [], 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0x00:
            out.append(b"")
            continue
        if op <= 0x4B:
            n = op
        elif op == 0x4C:
            n, i = script[i], i + 1
        elif op == 0x4D:
            n, i = int.from_bytes(script[i:i + 2], "little"), i + 2
        elif op == 0x4E:
            n, i = int.from_bytes(script[i:i + 4], "little"), i + 4
        elif 0x51 <= op <= 0x60:
            out.append(bytes([op - 0x50]))
            continue
        else:
            raise ValueError("signature script is not push-only")
        out.append(script[i:i + n])
        i += n
    return out


def unlock_staging_veto_for(p, preimages_by_slot, redeem):
    """unlock_staging_veto with N taken from the staging params. WC-RT-35: N
    passed by hand is wrong exactly when it matters, because a vetoer holds
    only their own secrets and will reach for len(their own), which produces
    too few selectors for a script that unrolls all N slots. The failure then
    surfaces as a hash mismatch rather than a count error."""
    if redeem != staging_script(p):
        raise ValueError("redeem script does not match these staging params")
    return unlock_staging_veto(preimages_by_slot, redeem, len(p.veto_hashes))


def unlock_vault_recover_for(p, preimages_by_slot, redeem):
    """unlock_vault_recover with N taken from the vault params. Same reason."""
    if redeem != vault_script(p):
        raise ValueError("redeem script does not match these vault params")
    return unlock_vault_recover(preimages_by_slot, redeem, len(p.recovery_hashes))


def unlock_vault_recover(preimages_by_slot, redeem, n):
    """RECOVER witness. `n` is the number of recovery slots in the vault script."""
    s = bytearray(_secret_witness(preimages_by_slot, n))
    s += push_number(0)                    # selector: RECOVER
    s += push_data(redeem)
    return bytes(s)
