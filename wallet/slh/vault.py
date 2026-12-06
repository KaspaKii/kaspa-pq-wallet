#!/usr/bin/env python3
"""wallet.slh.vault: the SLH-DSA vault (docs/SLH-DSA-VAULT.md), an alternative
implementation beside the zk design. SLH-DSA-SHA2-128s is NIST security
category 1. TESTNET-10 ONLY.

    OP_IF                                   spend path, selector 1
        OpTxInputCount 1 OpNumEqualVerify   one input (WC-RT-70)
        out0 + out1 + max_spend_fee >= in   spend fee cap, fixed in the redeem
        journal rebuild -> M; M' = 00 00 || M
        K x signer block                    wallet.slh.script, the spike's verifier
    OP_ELSE                                 Path B, selector 0
        pqvault.path_b_fragment, bound      horizon, preimage, one input, one output
                                            to the pinned script, fee <= cap
    OP_ENDIF OP_1

Everything here is public data except the descriptor's recovery secret, which
only build_recovery uses. Signing happens elsewhere (wallet.slh.signer), on a
machine with no network.

Copyright (c) 2026 KiiLabs.
"""
import json
import os
import time

from wallet import pqvault as pv
from wallet import kaspa_address
from wallet.slh import engine as eng
from wallet.slh import fips205
from wallet.slh import params as P
from wallet.slh import script as sc

VAULT_TYPE = "slh1"
REQUEST_KIND = "slh1-spend-request"
SIGNATURE_KIND = "slh1-signature"
NETWORK = "testnet-10"

MAX_N = pv.MAX_POLICY_KEYS          # 8, the zk vault's own bound
MAX_K = 3                           # K = 4 fails three limits (spike, MODELLED)
DEFAULT_MAX_K = 2                   # K = 3 only with allow_k3 (red team T6)

SOMPI = pv.SOMPI_PER_KAS
DEFAULT_MAX_SPEND_FEE = 5 * SOMPI   # about 15x the measured 2-of-3 relay floor (T8)
MIN_MAX_SPEND_FEE = 1 * SOMPI
MAX_MAX_SPEND_FEE = 50 * SOMPI

SIG_SCRIPT_CAP = 250_000            # per input, v2.1.0 (source, spike section 3)
FIT_MARGIN_BYTES = 512              # headroom a new policy must keep under both limits
WORST_STEPS_PER_SIGNER = 3_570      # every WOTS+ digit zero (spike section 5)
UNITS_PER_SIGNER_FIXED = 290_000    # spike fit 286,659 plus margin (MODELLED)
UNITS_PER_STEP = 424                # spike fit 423.5 (MODELLED)
BUDGET_MARGIN = 1                   # one extra compute-budget unit (red team T12)
# Path B carries the whole redeem, so its relay floor is 0.15 to 0.45 KAS, not
# the zk recovery's 0.002 (SLH review F1, MEASURED). A new vault's recovery fee
# cap must be at least twice that floor; the CLI defaults to ten times it,
# rounded up to whole KAS, and never under pqvault's 1 KAS default.
MIN_RECOVERY_HEADROOM = 2
DEFAULT_RECOVERY_HEADROOM = 10
# A lock time of 0 is pushed as OP_0 and opens at once; at or above the
# threshold it is read as a time, not a DAA score (SLH review F4, F6).
LOCK_TIME_THRESHOLD = 500_000_000_000
P2SH_SPK_LEN = 35


class VaultError(ValueError):
    pass


# ------------------------------------------------------------------ policy

class VaultPolicy(object):
    """One SLH-DSA vault: K of N public keys, the bound Path B and the spend
    fee cap. Every field is part of the redeem, so of the address."""

    def __init__(self, k, pks, recovery_hash, recovery_lock_time, recovery_spk,
                 recovery_max_fee, max_spend_fee, pset=P.DEFAULT, allow_k3=False):
        pset = P.get(pset.name)
        n = len(pks)
        if not 1 <= k <= n <= MAX_N:
            raise VaultError("need 1 <= K <= N <= %d, got %d-of-%d" % (MAX_N, k, n))
        if k > MAX_K:
            raise VaultError("K = %d cannot fit one transaction; at most %d" % (k, MAX_K))
        if k == 3 and not allow_k3:
            raise VaultError("K = 3 sits at the size limit; pass allow_k3 to accept it")
        pks = [bytes(x) for x in pks]
        if any(len(x) != 2 * pset.fips.n for x in pks):
            raise VaultError("a public key is PK.seed || PK.root, %d bytes" % (2 * pset.fips.n))
        if pks != sorted(pks) or len(set(pks)) != n:
            raise VaultError("public keys must be sorted and unique")
        if len(recovery_hash) != 32:
            raise VaultError("recovery hash is 32 bytes")
        if not 0 <= recovery_lock_time <= pv.VaultParams.MAX_LOCK_TIME:
            raise VaultError("recovery lock time out of range")
        spk, cap = pv.recovery_binding(recovery_spk, recovery_max_fee)
        if spk is None:
            raise VaultError("an SLH-DSA vault always binds Path B to one destination")
        if not 1 <= int(max_spend_fee) <= 1 << 62:
            raise VaultError("max spend fee out of range")
        self.pset, self.k, self.n = pset, k, n
        self.pks = pks
        self.table = b"".join(pks)
        self.scheme = pset.scheme
        self.policy_hash = policy_hash(pset, k, pks)
        self.pk_hash = self.policy_hash          # the journal field pqvault reads
        self.recovery_hash = bytes(recovery_hash)
        self.recovery_lock_time = int(recovery_lock_time)
        self.recovery_spk, self.recovery_max_fee = spk, cap
        self.max_spend_fee = int(max_spend_fee)
        self.allow_k3 = allow_k3
        self.jp = self                           # script.slh_path reads pol.jp

    def message(self, outpoint_txid, outpoint_index, input_amount, outputs):
        """M, the 32-byte journal digest the K signers sign under the pure
        interface with an empty context. outputs [(version, script, amount)]."""
        pre = pv.journal_preimage(
            self.scheme, self.policy_hash, outpoint_txid, outpoint_index,
            input_amount, [(pv.spk_to_bytes(v, s), a) for v, s, a in outputs])
        return pv.journal_digest(pre)


def policy_hash(pset, k, pks):
    """SHA-256(scheme || K || N || pk_1 || ... || pk_N), keys sorted."""
    return pv.sha256(bytes([pset.scheme, k, len(pks)]) + b"".join(pks))


# ------------------------------------------------------------------ script

def single_input_fragment():
    return (bytes([pv.OP_TX_INPUT_COUNT]) + pv.push_number(1)
            + bytes([pv.OP_NUMEQUALVERIFY]))


def spend_fee_cap_fragment(max_fee):
    """out0 + out1 + max_fee >= in. Consensus already refuses outputs above
    the input, so the fee is held to [0, max_fee]."""
    s = bytearray()
    s += pv.push_number(0) + bytes([pv.OP_TX_OUTPUT_AMOUNT])
    s += pv.push_number(1) + bytes([pv.OP_TX_OUTPUT_AMOUNT, pv.OP_ADD])
    s += pv.push_number(max_fee) + bytes([pv.OP_ADD])
    s += bytes([pv.OP_TX_INPUT_INDEX, pv.OP_TX_INPUT_AMOUNT,
                pv.OP_GREATERTHANOREQUAL, pv.OP_VERIFY])
    return bytes(s)


def redeem_script(vp):
    path, _ = sc.slh_path(vp)
    return (bytes([pv.OP_IF]) + single_input_fragment()
            + spend_fee_cap_fragment(vp.max_spend_fee) + path
            + bytes([pv.OP_ELSE]) + pv.path_b_fragment(vp)
            + bytes([pv.OP_ENDIF, pv.OP_1]))


def stack_peak(vp):
    return sc.slh_path(vp)[1] + 4        # + the prefix checks' own temporaries


def address(vp, network="testnet"):
    _, h = pv.p2sh_script_public_key(redeem_script(vp))
    return kaspa_address.encode_p2sh_address(h, network)


def spend_unlock(redeem, entries):
    """entries [(slot, signature)], slots increasing."""
    return sc.unlock_script(redeem, entries)


# ------------------------------------------------------------------ fit

def fit_report(vp, redeem=None):
    """Worst-case size and mass of a spend of this policy (MODELLED from exact
    sizes and the spike's unit fit): two P2SH outputs, every digit zero."""
    redeem = redeem or redeem_script(vp)
    zero = bytes(vp.pset.fips.sig_bytes)
    unlock = len(spend_unlock(redeem, [(s, zero) for s in range(vp.k)]))
    units = (vp.k * (UNITS_PER_SIGNER_FIXED + UNITS_PER_STEP * WORST_STEPS_PER_SIGNER)
             + 2 * len(redeem))
    budget = eng.covering_budget(units) + BUDGET_MARGIN
    m = pv.transaction_masses(1, [(unlock, P2SH_SPK_LEN, 10 ** 17)],
                              [(P2SH_SPK_LEN, 10 ** 16), (P2SH_SPK_LEN, 10 ** 16)],
                              budget_units=budget)
    return {"redeem": len(redeem), "unlock": unlock, "worst_units": units,
            "worst_budget": budget, "masses": m,
            "sig_script_headroom": SIG_SCRIPT_CAP - unlock,
            "transient_headroom": pv.BLOCK_TRANSIENT_LIMIT - m["transient"],
            "compute_headroom": pv.BLOCK_COMPUTE_LIMIT - m["compute"],
            "stack_peak": stack_peak(vp),
            "relay_floor_worst": pv.min_relay_fee_sompi(m["fee_mass"])}


def check_fit(vp):
    """Refuse a policy whose worst-case spend does not keep FIT_MARGIN_BYTES
    under the signature-script cap and the transient limit (red team T6)."""
    r = fit_report(vp)
    problems = []
    if r["sig_script_headroom"] < FIT_MARGIN_BYTES:
        problems.append("signature script %d B leaves %d B under the %d B cap"
                        % (r["unlock"], r["sig_script_headroom"], SIG_SCRIPT_CAP))
    if r["transient_headroom"] < pv.TRANSIENT_BYTE_TO_MASS_FACTOR * FIT_MARGIN_BYTES:
        problems.append("transient mass %d leaves %d under the block limit"
                        % (r["masses"]["transient"], r["transient_headroom"]))
    if r["compute_headroom"] < 0:
        problems.append("worst-case compute mass %d exceeds the block limit"
                        % r["masses"]["compute"])
    if r["stack_peak"] > eng.MAX_STACK:
        problems.append("stack peak %d over %d" % (r["stack_peak"], eng.MAX_STACK))
    if problems:
        raise VaultError("this policy does not fit with margin: " + "; ".join(problems))
    return r


# ------------------------------------------------------------- descriptor

def check_max_spend_fee(fee):
    if not MIN_MAX_SPEND_FEE <= fee <= MAX_MAX_SPEND_FEE:
        raise VaultError("max spend fee %d outside %d..%d sompi"
                         % (fee, MIN_MAX_SPEND_FEE, MAX_MAX_SPEND_FEE))


def new_descriptor(k, pks, recovery_lock_daa, recovery_address, recovery_max_fee,
                   max_spend_fee, allow_bare_key=False, allow_k3=False, pset=P.DEFAULT):
    """A new vault: recovery secret from os.urandom, everything else public.
    The caller writes it 0600 and never prints the secret."""
    check_max_spend_fee(max_spend_fee)
    if not 0 < int(recovery_lock_daa) < LOCK_TIME_THRESHOLD:
        raise VaultError("recovery horizon %d is not a DAA score above 0" % recovery_lock_daa)
    ver, script = kaspa_address.address_to_script_pubkey(recovery_address)
    rspk = pv.spk_to_bytes(ver, script)
    pv.check_new_recovery_binding(rspk, recovery_max_fee, allow_bare_key)
    pks = sorted(bytes(x) for x in pks)
    secret = os.urandom(32)
    vp = VaultPolicy(k, pks, pv.sha256(secret), recovery_lock_daa, rspk,
                     recovery_max_fee, max_spend_fee, pset, allow_k3)
    fit = check_fit(vp)
    redeem = redeem_script(vp)
    d = {
        "WARNING": "TESTNET-10 ONLY. Holds the Path B recovery secret: back it up, never share it.",
        "network": "testnet",
        "vault_type": VAULT_TYPE,
        "param_set": vp.pset.name,
        "nist_category": vp.pset.category,
        "k": k,
        "pubkeys_hex": [x.hex() for x in pks],
        "policy_hash_hex": vp.policy_hash.hex(),
        "recovery_secret_hex": secret.hex(),
        "recovery_hash_hex": vp.recovery_hash.hex(),
        "recovery_lock_daa": int(recovery_lock_daa),
        "recovery_address": recovery_address,
        "recovery_spk_hex": rspk.hex(),
        "recovery_max_fee": int(recovery_max_fee),
        "max_spend_fee": int(max_spend_fee),
        "allow_k3": bool(allow_k3),
        "address": address(vp),
        "redeem_bytes": len(redeem),
        "fit": {key: fit[key] for key in ("unlock", "sig_script_headroom",
                                          "transient_headroom", "relay_floor_worst")},
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    floor = recovery_relay_floor(d)
    if recovery_max_fee < MIN_RECOVERY_HEADROOM * floor:
        raise VaultError("recovery fee cap %s KAS is under %d times the recovery's own relay "
                         "floor of %s KAS, so Path B could be stranded; use at least %s KAS"
                         % (_kas(recovery_max_fee), MIN_RECOVERY_HEADROOM, _kas(floor),
                            _kas(MIN_RECOVERY_HEADROOM * floor)))
    d["fit"]["recovery_relay_floor"] = floor
    return d


def spk_parts(spk):
    """(version, script) from pqvault.spk_to_bytes output: the version is a
    big-endian u16, as OpTxOutputSpk pushes it (review finding 2; reading it
    little-endian only agreed for version 0)."""
    return int.from_bytes(spk[:2], "big"), spk[2:]


def recovery_relay_floor(desc):
    """The minimum relay fee of this vault's Path B recovery, from the honest
    recovery's masses with a 100 KAS output (size dominates; a very small
    vault adds storage mass on top)."""
    vp = policy_from(desc)
    ver, script = spk_parts(vp.recovery_spk)
    utxo = {"txid": "00" * 32, "index": 0, "amount": 100 * SOMPI + vp.recovery_max_fee}
    _, m = recovery_tx(desc, utxo, ver, script, 100 * SOMPI, vp.recovery_lock_time)
    return pv.min_relay_fee_sompi(m["masses"]["fee_mass"])


def min_recoverable_sompi(desc):
    """The least this vault must hold for its Path B recovery to be valid:
    the recovery fee (its relay floor plus the tenth build_recovery adds) plus
    the smallest output KIP-9 storage mass allows. The fee is priced on
    fee_mass, which leaves storage out, so it does not grow as the output
    shrinks. A balance below this is stranded for both paths at current fees
    (modelled from this module's own fees, not attempted): a signers' spend
    pays propose_fee, its relay floor of about 0.33 KAS for 2-of-3 plus a
    tenth (0.3652 KAS), which leaves too little for a valid output, so the
    signers cannot move it either. Export run on testnet-10, 6 December 2026:
    a 0.3348 KAS change left a vault whose recovery needed about 0.35 KAS."""
    vp = policy_from(desc)
    _, script = spk_parts(vp.recovery_spk)
    floor = recovery_relay_floor(desc)
    fee = min(vp.recovery_max_fee, -(-floor * 11 // 10 // 1000) * 1000)

    def fits(out):
        mass = pv.storage_mass([(P2SH_SPK_LEN, out + fee)], [(len(script), out)])
        return mass <= pv.BLOCK_STORAGE_LIMIT

    lo, hi = 1, 1
    while not fits(hi):
        hi *= 2
    while lo < hi:
        mid = (lo + hi) // 2
        if fits(mid):
            hi = mid
        else:
            lo = mid + 1
    # A margin of a hundredth of the fee, rounded up to 1000 sompi: the real
    # recovery prices its fee from its own probe, which can land a little
    # higher than this estimate.
    return -(-(lo + fee + fee // 100) // 1000) * 1000


def default_recovery_max_fee(k, pks, recovery_lock_daa, recovery_address, max_spend_fee,
                             allow_bare_key=False, allow_k3=False, pset=P.DEFAULT):
    """Ten times the recovery's relay floor, rounded up to whole KAS, at least
    pqvault's default and at most its maximum. Built on a throwaway descriptor
    whose secret never leaves this function."""
    probe = new_descriptor(k, pks, recovery_lock_daa, recovery_address, pv.MAX_RECOVERY_MAX_FEE,
                           max_spend_fee, allow_bare_key, allow_k3, pset)
    want = DEFAULT_RECOVERY_HEADROOM * probe["fit"]["recovery_relay_floor"]
    probe = None
    return min(pv.MAX_RECOVERY_MAX_FEE, max(pv.DEFAULT_RECOVERY_MAX_FEE, -(-want // SOMPI) * SOMPI))


def policy_from(d):
    """VaultPolicy from a descriptor or a request (the same public fields)."""
    return VaultPolicy(
        int(d["k"]), [bytes.fromhex(x) for x in d["pubkeys_hex"]],
        bytes.fromhex(d["recovery_hash_hex"]), int(d["recovery_lock_daa"]),
        bytes.fromhex(d["recovery_spk_hex"]), int(d["recovery_max_fee"]),
        int(d["max_spend_fee"]), P.get(d["param_set"]), bool(d.get("allow_k3")))


def is_slh(d):
    return d.get("vault_type") == VAULT_TYPE


# ---------------------------------------------------------------- request

PUBLIC_POLICY_FIELDS = ("param_set", "k", "pubkeys_hex", "policy_hash_hex",
                        "recovery_hash_hex", "recovery_lock_daa", "recovery_spk_hex",
                        "recovery_max_fee", "max_spend_fee", "allow_k3")


def build_request(desc, utxo, outputs, fee):
    """The file offline signers sign. utxo {txid (hex), index, amount};
    outputs [(address, sompi)], exactly two. Public data only."""
    if len(outputs) != 2:
        raise VaultError("an SLH-DSA vault spend has exactly two outputs")
    vp = policy_from(desc)
    if address(vp) != desc["address"]:
        raise VaultError("descriptor address does not match its own policy")
    if sum(a for _, a in outputs) + fee != utxo["amount"]:
        raise VaultError("outputs plus fee must equal the vault input")
    if fee > vp.max_spend_fee:
        raise VaultError("fee %d exceeds the vault's spend cap %d" % (fee, vp.max_spend_fee))
    if outputs[1][0] == desc["address"]:
        need = min_recoverable_sompi(desc)
        if outputs[1][1] < need:
            raise VaultError(
                "the change of %.8f KAS back to this vault is below the %.8f KAS its "
                "recovery needs (a recovery reveals the whole script, and KIP-9 refuses "
                "a smaller output), so the recovery could not move it; pay the change "
                "elsewhere with --change <address>, or leave at least that much in the "
                "vault" % (outputs[1][1] / SOMPI, need / SOMPI))
    req = {"kind": REQUEST_KIND, "version": 1, "network": NETWORK,
           "vault_address": desc["address"]}
    req.update({f: desc[f] for f in PUBLIC_POLICY_FIELDS})
    req.update({
        "outpoint": {"txid": utxo["txid"], "index": int(utxo["index"])},
        "input_amount": int(utxo["amount"]),
        "outputs": [{"address": a, "sompi": int(s)} for a, s in outputs],
        "fee": int(fee),
        "change_is_vault": outputs[1][0] == desc["address"],
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    return req


class Checked(object):
    """A request after every check that can be made from public data."""
    pass


def check_request(req, expect_policy_hex, expect_vault=None):
    """Recompute everything the request implies and refuse any mismatch. The
    digest is computed here, never read from the request (red team T1).

    expect_policy_hex pins the signer set; it does not pin the vault, since
    vaults with the same signers and other recovery terms share it. The
    offline signer also pins the vault address (expect_vault, red team T15),
    so change "back to this vault" cannot go to a look-alike vault."""
    if req.get("kind") != REQUEST_KIND or req.get("version") != 1:
        raise VaultError("not an SLH-DSA vault spend request")
    if req.get("network") != NETWORK:
        raise VaultError("request network %r is not %s" % (req.get("network"), NETWORK))
    if not expect_policy_hex:
        raise VaultError("the expected policy hash from the key ceremony is required")
    vp = policy_from(req)
    if vp.policy_hash.hex() != req["policy_hash_hex"]:
        raise VaultError("the request's policy hash is not its keys' hash")
    if vp.policy_hash.hex() != expect_policy_hex.lower():
        raise VaultError("policy %s is not the expected %s"
                         % (vp.policy_hash.hex(), expect_policy_hex.lower()))
    redeem = redeem_script(vp)
    spk, _ = pv.p2sh_script_public_key(redeem)
    vault_addr = kaspa_address.encode_p2sh_address(pv.p2sh_script_public_key(redeem)[1], "testnet")
    if vault_addr != req["vault_address"]:
        raise VaultError("the request spends %s but these keys and rules make %s"
                         % (req["vault_address"], vault_addr))
    if expect_vault is not None and vault_addr != expect_vault:
        raise VaultError("the request is for vault %s, not the expected %s"
                         % (vault_addr, expect_vault))
    outs = req["outputs"]
    if len(outs) != 2:
        raise VaultError("exactly two outputs")
    outputs = []
    for o in outs:
        amt = o["sompi"]
        if not isinstance(amt, int) or isinstance(amt, bool) or amt <= 0:
            raise VaultError("every output amount is a positive integer")
        if not str(o["address"]).startswith("kaspatest:"):
            raise VaultError("output %s is not a testnet-10 address" % o["address"])
        ver, script = kaspa_address.address_to_script_pubkey(o["address"])
        outputs.append((ver, script, amt))
    amount = req["input_amount"]
    fee = amount - sum(a for _, _, a in outputs)
    if fee <= 0 or fee != req["fee"]:
        raise VaultError("fee does not follow from the amounts")
    if fee > vp.max_spend_fee:
        raise VaultError("fee %d over the vault's in-script cap %d" % (fee, vp.max_spend_fee))
    txid = bytes.fromhex(req["outpoint"]["txid"])
    if len(txid) != 32:
        raise VaultError("outpoint txid is 32 bytes")
    c = Checked()
    c.vp, c.redeem, c.spk = vp, redeem, spk
    c.txid, c.index, c.amount = txid, int(req["outpoint"]["index"]), amount
    c.outputs, c.fee = outputs, fee
    c.message = vp.message(txid, c.index, amount, outputs)
    c.pinned = expect_vault is not None
    c.review = review_text(req, c)
    return c


def review_text(req, c):
    lines = [
        "SLH-DSA vault spend (%s, NIST category %d), testnet-10" % (c.vp.pset.name, c.vp.pset.category),
        "vault     %s" % req["vault_address"],
        "policy    %s  (%d-of-%d)" % (c.vp.policy_hash.hex(), c.vp.k, c.vp.n),
        "spends    %s:%d  %s KAS" % (c.txid.hex(), c.index, _kas(c.amount)),
    ]
    for i, o in enumerate(req["outputs"]):
        tag = "" if o["address"] != req["vault_address"] else \
            "  (back to this vault)" if c.pinned else "  (the request's own vault; NOT PINNED)"
        lines.append("output %d  %s KAS to %s%s" % (i, _kas(o["sompi"]), o["address"], tag))
    lines.append("fee       %s KAS  (in-script cap %s KAS)" % (_kas(c.fee), _kas(c.vp.max_spend_fee)))
    lines.append("recovery  after DAA %d, only to %s" % (c.vp.recovery_lock_time, req["recovery_spk_hex"]))
    lines.append("digest    %s" % c.message.hex())
    return "\n".join(lines)


def _kas(sompi):
    return "%d.%08d" % divmod(sompi, SOMPI)


# -------------------------------------------------------------- signatures

def signature_file(c, slot, pk, sig):
    return {"kind": SIGNATURE_KIND, "param_set": c.vp.pset.name, "slot": slot,
            "pk_hex": pk.hex(), "policy_hash_hex": c.vp.policy_hash.hex(),
            "journal_digest_hex": c.message.hex(), "signature_hex": sig.hex()}


def check_signature(c, s):
    """(slot, signature) from a signature file, after checking it is a valid
    FIPS 205 signature by the policy key at its slot over this request."""
    if s.get("kind") != SIGNATURE_KIND or s.get("param_set") != c.vp.pset.name:
        raise VaultError("not an SLH-DSA vault signature for %s" % c.vp.pset.name)
    slot = s["slot"]
    if not isinstance(slot, int) or not 0 <= slot < c.vp.n:
        raise VaultError("slot out of range")
    if bytes.fromhex(s["pk_hex"]) != c.vp.pks[slot]:
        raise VaultError("slot %d is not this key in the policy" % slot)
    if s.get("journal_digest_hex") != c.message.hex():
        raise VaultError("slot %d signed another spend" % slot)
    sig = bytes.fromhex(s["signature_hex"])
    if not fips205.verify(c.vp.pset.fips, c.message, sig, c.vp.pks[slot]):
        raise VaultError("slot %d: the signature does not verify" % slot)
    return slot, sig


def select_entries(c, sig_files):
    """The K lowest distinct slots among valid signature files."""
    entries = {}
    for s in sig_files:
        slot, sig = check_signature(c, s)
        entries.setdefault(slot, sig)
    if len(entries) < c.vp.k:
        raise VaultError("this vault needs %d signatures from distinct keys, got %d"
                         % (c.vp.k, len(entries)))
    return sorted(entries.items())[:c.vp.k]


# --------------------------------------------------------------- the spend

def rpc_tx(unlock, txid_hex, index, budget, outputs, lock_time=0):
    """The transaction as the v2.1.0 JSON wRPC submitTransaction takes it."""
    from wallet.tn10.sighash import spk_to_rpc
    return {
        "version": 1,
        "inputs": [{
            "previousOutpoint": {"transactionId": txid_hex, "index": index},
            "signatureScript": unlock.hex(),
            "sequence": 0,
            "sigOpCount": 0,
            "computeBudget": budget,
            "verboseData": None,
        }],
        "outputs": [{"value": amt, "scriptPublicKey": spk_to_rpc(ver, spk),
                     "verboseData": None, "covenant": None} for ver, spk, amt in outputs],
        "lockTime": lock_time,
        "subnetworkId": "00" * 20,
        "gas": 0,
        "payload": "",
        "mass": 0,
        "verboseData": None,
    }


def measure(c, unlock, outputs=None, lock_time=0, n_inputs=1):
    """Run the spend through the engine model; returns (units, covering
    budget plus margin). Raises eng.ScriptError if the script refuses."""
    ctx = eng.TxContext(c.txid, c.index, c.amount, outputs or c.outputs,
                        lock_time=lock_time, n_inputs=n_inputs)
    units = sc.run_p2sh(ctx, c.redeem, unlock).units
    return units, eng.covering_budget(units) + BUDGET_MARGIN


def assemble_spend(c, sig_files):
    """Unlock, budget, masses and the RPC transaction. No key needed."""
    entries = select_entries(c, sig_files)
    unlock = spend_unlock(c.redeem, entries)
    if len(unlock) > SIG_SCRIPT_CAP:
        raise VaultError("signature script %d B over the %d B cap" % (len(unlock), SIG_SCRIPT_CAP))
    try:
        units, budget = measure(c, unlock)
    except eng.ScriptError as e:
        raise VaultError("the vault script refuses this spend (engine model): %s" % e)
    masses, min_fee = pv.gate_spend(
        1, [(len(unlock), P2SH_SPK_LEN, c.amount)],
        [(len(s), a) for _, s, a in c.outputs], c.fee, budget_units=budget)
    tx = rpc_tx(unlock, c.txid.hex(), c.index, budget, c.outputs)
    return tx, {"slots": [s for s, _ in entries], "unlock_bytes": len(unlock),
                "model_units": units, "compute_budget": budget, "masses": masses,
                "min_relay_fee": min_fee, "fee": c.fee}


def propose_fee(desc):
    """Fee for a spend of this vault: the worst-case relay floor plus 10%,
    rounded up to 1,000 sompi. Known before signing, since sizes are fixed."""
    floor = fit_report(policy_from(desc))["relay_floor_worst"]
    return -(-floor * 11 // 10 // 1000) * 1000


# ------------------------------------------------------------------ Path B

def recovery_tx(desc, utxo, dest_ver, dest_script, out_amount, lock_time):
    """The Path B transaction with no local refusal: the rehearsal uses it to
    show the script's. Use build_recovery."""
    vp = policy_from(desc)
    redeem = redeem_script(vp)
    unlock = pv.unlock_script_path_b(bytes.fromhex(desc["recovery_secret_hex"]), redeem)
    c = Checked()
    c.txid, c.index, c.amount = bytes.fromhex(utxo["txid"]), int(utxo["index"]), int(utxo["amount"])
    c.redeem = redeem
    outputs = [(dest_ver, dest_script, out_amount)]
    ctx = eng.TxContext(c.txid, c.index, c.amount, outputs, lock_time=lock_time)
    script_error = None
    try:
        units = sc.run_p2sh(ctx, redeem, unlock).units
    except eng.ScriptError as e:
        # The script refuses (early, redirected, over the cap). Declare what
        # the honest recovery would need, so the node, not the meter, gives
        # the verdict: hashing the redeem dominates Path B.
        units = 2 * len(redeem) + 2_000
        script_error = str(e)
    budget = eng.covering_budget(units) + BUDGET_MARGIN
    tx = rpc_tx(unlock, utxo["txid"], c.index, budget, outputs, lock_time)
    m = pv.transaction_masses(1, [(len(unlock), P2SH_SPK_LEN, c.amount)],
                              [(len(dest_script), out_amount)], budget_units=budget)
    return tx, {"unlock_bytes": len(unlock), "model_units": units, "compute_budget": budget,
                "masses": m, "fee": c.amount - out_amount, "lock_time": lock_time,
                "script_error": script_error}


def build_recovery(desc, utxo, virtual_daa, fee=None):
    """The honest recovery: all of the vault to its pinned destination, fee at
    most the cap, lock time at the horizon. Refuses before the preimage is
    used if the script would (pqvault.check_recovery_spend)."""
    vp = policy_from(desc)
    horizon = vp.recovery_lock_time
    if virtual_daa <= horizon:
        # A lock time is final only once the DAA score is past it (SLH review F5).
        raise VaultError("recovery opens after DAA %d; the network is at %d" % (horizon, virtual_daa))
    spk = vp.recovery_spk
    ver, script = spk_parts(spk)
    amount = int(utxo["amount"])
    if fee is None:
        # S2 (final TN10 rehearsal): the probe pays the smallest output the
        # cap allows, the worst case for storage mass. A vault holding no
        # more than the cap probes with half its value instead of a zero or
        # negative output, which used to make it unrecoverable.
        probe_out = (amount - vp.recovery_max_fee if amount > vp.recovery_max_fee
                     else amount // 2)
        if probe_out <= 0:
            raise VaultError("this vault holds %d sompi: there is nothing to recover" % amount)
        _, probe = recovery_tx(desc, utxo, ver, script, probe_out, horizon)
        floor = pv.min_relay_fee_sompi(probe["masses"]["fee_mass"])
        fee = min(vp.recovery_max_fee, -(-floor * 11 // 10 // 1000) * 1000)
    if fee >= amount:
        raise VaultError("this vault holds %d sompi, not more than the recovery fee of %d "
                         "sompi: there is nothing to recover" % (amount, fee))
    pv.check_recovery_spend(vp, amount, [(spk, amount - fee)], n_inputs=1)
    tx, meta = recovery_tx(desc, utxo, ver, script, amount - fee, horizon)
    if meta["script_error"]:
        raise VaultError("the vault's script would refuse this recovery (%s), so the preimage "
                         "was not used" % meta["script_error"])
    pv.gate_spend(1, [(meta["unlock_bytes"], P2SH_SPK_LEN, amount)],
                  [(len(script), amount - fee)], fee, budget_units=meta["compute_budget"])
    return tx, meta


def load(path):
    with open(path) as f:
        return json.load(f)
