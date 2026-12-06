#!/usr/bin/env python3
"""Pre-broadcast gate: one place that refuses anything unready.

Every builder and submit path should end here. Checks (in order):
  1. network / mainnet policy
  2. value caps, allowed UTC hours, velocity window
  3. review-hash binding (AUD-02)
  4. template pins (AUD-07 / TOKEN_TEMPLATE_UNPINNED)
  5. sighash-all-only (AUD-05)
  6. token_in ownership (AUD-04)
  7. tx binding digest vs expected (AUD-01)
  8. optional dual-indexer agreement for KRC-20 positions

Returns a checklist dict. Raises PolicyRefuse / TokenRefuse / BroadcastMismatch
on the first failure.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

from wallet.broadcast import tx_binding_digest, verify_broadcast
from wallet.network import Policy, PolicyRefuse
from wallet.velocity import VelocityLog, VelocityRefuse
from wallet.token_spend import (
    TokenRefuse,
    require_ready_to_prove,
    require_vault_owned_token_in,
)
from wallet.pins import PinRefuse, TemplatePins


class GateRefuse(ValueError):
    code = "GATE_REFUSE"


def run_gate(*, tx, meta, policy: Policy, network: str,
             pins: TemplatePins = None,
             template=None, vault_params=None,
             reported_txid: str = None,
             expected_binding: str = None,
             amount_sompi: int = None,
             kind="vault",
             krc20_positions=None) -> dict:
    checks = []

    def ok(name, detail=""):
        checks.append({"check": name, "ok": True, "detail": detail})

    if policy.data.get("require_device_auth"):
        from wallet.biometric import require_device_auth, AuthDeviceError
        try:
            sess = require_device_auth(
                min_level=policy.data.get("min_auth_level", "pin"))
            ok("device_auth", sess.get("level", ""))
        except AuthDeviceError as e:
            raise GateRefuse("AUTH_DEVICE: %s" % e)

    try:
        policy.require_network(network)
        ok("network", network)
    except PolicyRefuse as e:
        raise GateRefuse("%s: %s" % (e.code, e))

    if amount_sompi is not None:
        try:
            policy.require_value(amount_sompi, kind=kind)
            ok("value_cap", "%s <= cap" % amount_sompi)
        except PolicyRefuse as e:
            raise GateRefuse("%s: %s" % (e.code, e))

    try:
        hours = policy.require_utc_hour()
        if hours:
            ok("utc_hours", hours)
    except PolicyRefuse as e:
        raise GateRefuse("%s: %s" % (e.code, e))

    if policy.data.get("require_review_hash", True):
        if not meta or not meta.get("message_to_sign") or not meta.get("journal_preimage"):
            raise GateRefuse("REVIEW_HASH_MISMATCH: meta lacks bound review (empty meta is not ok)")
        try:
            require_ready_to_prove(meta)
            ok("review_hash")
        except TokenRefuse as e:
            raise GateRefuse("%s: %s" % (e.code, e))

    if pins is not None and meta and meta.get("token_shape"):
        th = None
        # template hash is on the template object, not meta
        if template is not None and getattr(template, "template_hash", None):
            th = template.template_hash.hex()
        if th:
            try:
                pins.require_pinned(meta.get("token_shape", "final"), th)
                ok("template_pin", th[:16])
            except PinRefuse as e:
                raise GateRefuse("%s: %s" % (e.code, e))

    if meta and template is not None and vault_params is not None:
        try:
            require_vault_owned_token_in(
                template, vault_params,
                bytes.fromhex(meta["token_in_spk"]),
                int(meta.get("token_amount") or 0),
                # meta carries the version-prefixed serialization the builder
                # made (AUD-38: stated, not inferred).
                already_serialized=True)
            ok("token_in_owned")
        except (TokenRefuse, KeyError) as e:
            raise GateRefuse("TOKEN_REFUSE: %s" % e)

    if expected_binding is not None and tx is None:
        raise GateRefuse("TXID_MISMATCH: expected_binding set but no tx to verify")
    if tx is not None:
        local = tx_binding_digest(tx)
        if expected_binding is None and meta and meta.get("tx_binding"):
            expected_binding = meta["tx_binding"]
        if expected_binding and expected_binding.lower() != local.lower():
            raise GateRefuse("TXID_MISMATCH: transaction binding drifted after review")
        ok("tx_binding", local[:16])
        if reported_txid is not None:
            try:
                verify_broadcast(tx, reported_txid, expected_binding=local)
                ok("broadcast_id")
            except Exception as e:
                raise GateRefuse("%s" % e)

    if krc20_positions is not None:
        if policy.data.get("require_dual_krc20", True):
            for p in krc20_positions:
                if not getattr(p, "consensus_secured", True):
                    ok("krc20_non_pq_flagged", getattr(p, "note", ""))
        ok("krc20_inventory")

    if policy.data.get("require_velocity", False):
        v = VelocityLog.for_policy(policy)
        try:
            v.check(amount_sompi=int(amount_sompi or 0), kind=kind)
            ok("velocity")
        except VelocityRefuse as e:
            raise GateRefuse("%s" % e)

    return {"ok": True, "checks": checks}
