#!/usr/bin/env python3
"""SpendProposal: the single source of truth for a vault spend.

One JSON artifact carries everything the whole pipeline needs, so the outputs
that a signer reviews and signs are provably the same bytes the prover binds
and the broker broadcasts. Nothing downstream can substitute a different
destination or amount without invalidating the receipt.

    proposer  -> creates a SpendProposal (unsigned intent)
    signer    -> reviews render_human(), signs preimage_of() with their key
    prover    -> binds outpoint+outputs from the proposal, emits the receipt
    broker    -> builds the tx from the proposal's outputs + outpoint

Schema (v1):
{
  "version": 1,
  "scheme": 1,                                  # 1 = ML-DSA-44
  "policy":  {"k": K, "n": N, "pk_hashes": [hex32, ...]},   # sorted, unique
  "vault":   {"image_id": hex32, "control_id": hex32,
              "recovery_hash": hex32, "recovery_lock_daa": int,
              "recovery_spk": hex, "recovery_max_fee": int,   # optional:
              "single_input": bool},            # absent = the pre-30 Oct shape
                                                # (WC-RT-65, WC-RT-70)
  "roll_target": {same fields as "vault"},      # optional: the NEW vault the
                                                # change output rolls into.
                                                # Present on every roll from
                                                # 3 Nov (WC-RT-68).
  "spend":   {"outpoint": {"txid": hex32, "index": int},
              "input_amount": int,
              "outputs": [{"spk_version": int, "spk_hex": hex, "amount": int},
                          {...}]}               # exactly 2 (rolling vault)
}

Copyright (c) 2026 KiiLabs.
"""
import binascii
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet import pqvault as pv

VERSION = 1


def _b(hexstr):
    return binascii.unhexlify(hexstr)


def validate(prop):
    """Raise ValueError on any malformed field. Returns prop on success."""
    if prop.get("version") != VERSION:
        raise ValueError("unsupported proposal version")
    if prop.get("scheme") not in (pv.SCHEME_MLDSA44, pv.SCHEME_FALCON512):
        raise ValueError("unsupported scheme")
    pol = prop["policy"]
    k, n, hs = pol["k"], pol["n"], pol["pk_hashes"]
    # policy_hash() enforces 1<=k<=n<=MAX, 32-byte, sorted, unique.
    pv.policy_hash(k, n, [_b(h) for h in hs])
    v = prop["vault"]
    _vault_fields(v, "vault")                   # raises on a malformed binding
    sp = prop["spend"]
    if len(_b(sp["outpoint"]["txid"])) != 32:
        raise ValueError("outpoint txid must be 32 bytes")
    if int(sp["outpoint"]["index"]) < 0 or int(sp["input_amount"]) <= 0:
        raise ValueError("bad outpoint index or input amount")
    outs = sp["outputs"]
    if len(outs) != 2:
        raise ValueError("rolling vault requires exactly 2 outputs")
    total_out = 0
    for o in outs:
        _b(o["spk_hex"])
        if int(o["amount"]) <= 0:
            raise ValueError("output amount must be positive")
        total_out += int(o["amount"])
    if total_out >= int(sp["input_amount"]):
        raise ValueError("outputs must leave a positive fee")
    # WC-RT-68: a roll must name the vault it rolls into, and that vault must
    # be the one the change output actually pays. Without this a signer sees
    # only a P2SH and cannot tell a roll into their own next vault from a roll
    # into an unbound vault, or one whose recovery belongs to the coordinator.
    if "roll_target" in prop:
        want = roll_change_spk(prop)
        got = pv.spk_to_bytes(outs[1]["spk_version"], _b(outs[1]["spk_hex"]))
        if want != got:
            raise ValueError(
                "roll_target does not describe the change output: its params "
                "derive %s but output 1 pays %s" % (want.hex(), got.hex()))
    return prop


def policy_hash_of(prop):
    pol = prop["policy"]
    return pv.policy_hash(pol["k"], pol["n"], [_b(h) for h in pol["pk_hashes"]])


def _binding(v):
    """The vault's Path B destination binding (WC-RT-65). It is part of the
    redeem script, so a proposal for a bound vault that omits it describes a
    different address. Absent means the original unbound shape."""
    if "recovery_spk" not in v:
        if "recovery_max_fee" in v:
            raise ValueError("recovery_max_fee given without recovery_spk")
        return {}
    fee = v.get("recovery_max_fee")
    spk, fee = pv.recovery_binding(_b(v["recovery_spk"]), None if fee is None else int(fee))
    return {"recovery_spk": spk, "recovery_max_fee": fee}


def _vault_fields(v, what):
    """The image, control and recovery fields every vault-shaped block carries.
    `what` names the block in error text: 'vault' or 'roll_target'."""
    for key in ("image_id", "control_id", "recovery_hash"):
        if len(_b(v[key])) != 32:
            raise ValueError("%s %s must be 32 bytes" % (what, key))
    if int(v["recovery_lock_daa"]) < 0:
        raise ValueError("%s recovery_lock_daa must be non-negative" % what)
    return _binding(v)


def _params_for(vault_block, policy, scheme):
    """VaultParams from a vault-shaped block plus the policy and scheme that
    govern it. Used for both the spent vault and a roll target."""
    pol = policy
    pk_hash = pv.policy_hash(pol["k"], pol["n"], [_b(h) for h in pol["pk_hashes"]])
    b = _binding(vault_block)
    return pv.VaultParams(
        scheme=scheme,
        pk_hash=pk_hash,
        image_id=_b(vault_block["image_id"]),
        control_id=_b(vault_block["control_id"]),
        recovery_hash=_b(vault_block["recovery_hash"]),
        recovery_lock_time=int(vault_block["recovery_lock_daa"]),
        single_input_path_a=bool(vault_block.get("single_input", False)),
        **b)


def roll_params_of(prop):
    """VaultParams for the NEW vault the change output rolls into (WC-RT-68).
    Raises KeyError if the proposal carries no roll_target block."""
    r = prop["roll_target"]
    _vault_fields(r, "roll_target")
    return _params_for(r, r.get("policy", prop["policy"]),
                       int(r.get("scheme", prop["scheme"])))


def roll_change_spk(prop):
    """The version-prefixed P2SH the roll target's redeem produces. Review
    re-derives this from the params and refuses a change output that does not
    match, so a coordinator cannot roll into a vault other than the one the
    signers were shown."""
    spk_script, _ = pv.p2sh_script_public_key(pv.redeem_script(roll_params_of(prop)))
    return pv.spk_to_bytes(0, spk_script)


def to_params(prop):
    """Build VaultParams (its pk_hash field is the policy hash)."""
    return _params_for(prop["vault"], prop["policy"], prop["scheme"])


def outputs_of(prop):
    """[(spk_bytes, amount)] with spk_bytes = to_bytes(version, script)."""
    outs = []
    for o in prop["spend"]["outputs"]:
        spk = pv.spk_to_bytes(o["spk_version"], _b(o["spk_hex"]))
        outs.append((spk, int(o["amount"])))
    return outs


def preimage_of(prop):
    """The exact 161-byte binding preimage a signer signs and the guest commits."""
    sp = prop["spend"]
    return pv.journal_preimage(
        prop["scheme"], policy_hash_of(prop),
        _b(sp["outpoint"]["txid"]), int(sp["outpoint"]["index"]),
        int(sp["input_amount"]), outputs_of(prop))


def journal_digest_of(prop):
    return pv.journal_digest(preimage_of(prop))


def vault_address(prop, network="testnet"):
    return pv.vault_address(to_params(prop), network)


def _spk_address(spk_bytes, network):
    """Best-effort address for review, from version-prefixed spk bytes (what
    OpTxOutputSpk pushes and what recovery_binding stores)."""
    from wallet import kaspa_address
    try:
        script = spk_bytes[2:]
        if script[:1] == b"\xaa":       # P2SH
            return kaspa_address.encode_p2sh_address(script[2:34], network)
        if script[:1] == b"\x20":       # P2PK
            return kaspa_address.encode_p2pk_address(script[1:33], network)
        return "(non-standard script)"
    except Exception:
        return "(unparseable script)"


def render_human(prop, network="testnet"):
    """A signer-facing, unambiguous rendering of exactly what is authorized.
    A signer must read THIS before signing (the what-you-sign-is-what-executes
    control)."""
    from wallet import kaspa_address
    sp = prop["spend"]
    lines = []
    lines.append("VAULT SPEND AUTHORIZATION REQUEST")
    lines.append("scheme:        ML-DSA-44" if prop["scheme"] == pv.SCHEME_MLDSA44 else "scheme:        Falcon-512")
    lines.append("policy:        %d-of-%d" % (prop["policy"]["k"], prop["policy"]["n"]))
    lines.append("vault address: %s" % vault_address(prop, network))
    lines.append("spending UTXO: %s:%d" % (sp["outpoint"]["txid"], sp["outpoint"]["index"]))
    lines.append("input amount:  %d sompi" % sp["input_amount"])
    total_out = 0
    for i, o in enumerate(sp["outputs"]):
        try:
            ver, payload = None, None
            spk = _b(o["spk_hex"])
            # best-effort address for review
            if spk[:1] == b"\xaa":       # P2SH
                addr = kaspa_address.encode_p2sh_address(spk[2:34], network)
            elif spk[:1] == b"\x20":     # P2PK
                addr = kaspa_address.encode_p2pk_address(spk[1:33], network)
            else:
                addr = "(non-standard script)"
        except Exception:
            addr = "(unparseable script)"
        lines.append("  output %d:     %d sompi -> %s" % (i, o["amount"], addr))
        total_out += int(o["amount"])
    lines.append("fee:           %d sompi" % (int(sp["input_amount"]) - total_out))
    # WC-RT-68: a roll's change output is a vault, and what a signer must see
    # about it is its recovery story, not just a P2SH. The address shown here
    # is re-derived from the roll target's params, which validate() has already
    # checked against the change output, so the two cannot drift apart.
    if "roll_target" in prop:
        rt = roll_params_of(prop)
        from wallet import kaspa_address as ka
        _, rh = pv.p2sh_script_public_key(pv.redeem_script(rt))
        lines.append("ROLL TARGET (change output 1 pays this new vault)")
        lines.append("  new vault:       %s"
                     % ka.encode_p2sh_address(rh, network))
        if rt.path_b_bound:
            dest = _spk_address(rt.recovery_spk, network)
            lines.append("  Path B to:       %s" % dest)
            lines.append("  Path B fee cap:  %d sompi" % rt.recovery_max_fee)
        else:
            lines.append("  Path B to:       UNBOUND (no destination pinned)")
        lines.append("  Path B horizon:  DAA %d (absolute)"
                     % rt.recovery_lock_time)
        lines.append("  Path A:          %s"
                     % ("single input" if rt.single_input_path_a
                        else "multi input (legacy shape)"))
    else:
        lines.append("change output 1 is not described as a roll target; its "
                     "recovery destination, cap and horizon are unknown to you.")
    lines.append("journal digest: %s" % journal_digest_of(prop).hex())
    lines.append("")
    lines.append("Sign ONLY if every line above matches the intended spend.")
    return "\n".join(lines)


def load(path):
    return validate(json.load(open(path)))


def save(prop, path):
    validate(prop)
    json.dump(prop, open(path, "w"), indent=2)
    return path


def from_export(export_dir, policy, recovery_hash, recovery_lock_daa=470_000_000):
    """Bridge: build a proposal from a proof-export dir (e2e_context.json +
    image/control_id) plus an explicit policy dict {k,n,pk_hashes}. Used to
    migrate the older synthetic-context artifacts into a real proposal."""
    ctx = json.load(open(os.path.join(export_dir, "e2e_context.json")))

    def rd(name):
        with open(os.path.join(export_dir, name + ".hex")) as f:
            return f.read().strip().replace("\n", "")
    prop = {
        "version": VERSION, "scheme": pv.SCHEME_MLDSA44,
        "policy": policy,
        "vault": {"image_id": rd("image"), "control_id": rd("control_id"),
                  "recovery_hash": recovery_hash if isinstance(recovery_hash, str)
                  else binascii.hexlify(recovery_hash).decode(),
                  "recovery_lock_daa": recovery_lock_daa},
        "spend": {"outpoint": {"txid": ctx["txid_hex"], "index": ctx["outpoint_index"]},
                  "input_amount": ctx["input_amount"],
                  "outputs": [
                      {"spk_version": ctx["out0_ver"], "spk_hex": ctx["out0_script_hex"], "amount": ctx["out0_amt"]},
                      {"spk_version": ctx["out1_ver"], "spk_hex": ctx["out1_script_hex"], "amount": ctx["out1_amt"]},
                  ]},
    }
    return validate(prop)


if __name__ == "__main__":
    print(render_human(load(sys.argv[1])))
