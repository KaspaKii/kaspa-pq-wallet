#!/usr/bin/env python3
"""Multi-asset inventory for the PQ wallet.

Families and what the vault can do with each are documented in
docs/MULTI-ASSET.md. This module is pure data and classification: no I/O,
no keys.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import enum
import hashlib
import json


class AssetKind(enum.Enum):
    KAS = "kas"
    KCC20 = "kcc20"
    KCC20_MINTER = "kcc20_minter"
    KCC_OTHER = "kcc_other"
    KTT = "ktt"
    KRC20 = "krc20"

    @property
    def consensus_secured(self) -> bool:
        return self not in (AssetKind.KRC20, AssetKind.KCC20_MINTER)

    @property
    def pq_spendable(self) -> bool:
        return self in (
            AssetKind.KAS,
            AssetKind.KCC20,
            AssetKind.KCC_OTHER,
            AssetKind.KTT,
        )


class IdentifierType(enum.Enum):
    PUBKEY = 0x00
    SCRIPT_HASH = 0x01
    COVENANT_ID = 0x02


# Journal / builders refuse a token state that is not this four-field layout.
KCC20_STATE_FIELDS = (
    ("ownerIdentifier", "fixed_bytes32"),
    ("identifierType", "byte"),
    ("amount", "int64le"),
    ("isMinter", "bool01"),
)


class AssetId(object):
    """Stable identity of a token family instance.

    KAS is the singleton. Covenant tokens are named by template hash plus
    covenant id when one exists. KRC-20 is ticker + deployer from the indexer.
    """

    def __init__(self, kind: AssetKind, template_hash=None, covenant_id=None,
                 ticker=None, deployer=None):
        self.kind = AssetKind(kind)
        self.template_hash = _b32(template_hash) if template_hash is not None else None
        self.covenant_id = _b32(covenant_id) if covenant_id is not None else None
        self.ticker = ticker
        self.deployer = deployer
        if self.kind == AssetKind.KAS:
            return
        if self.kind == AssetKind.KRC20:
            if not ticker:
                raise ValueError("KRC20 AssetId needs a ticker")
            return
        if self.template_hash is None:
            raise ValueError("%s AssetId needs template_hash" % self.kind.value)

    def key(self):
        if self.kind == AssetKind.KAS:
            return ("kas",)
        if self.kind == AssetKind.KRC20:
            return ("krc20", self.ticker, self.deployer or "")
        cid = self.covenant_id.hex() if self.covenant_id else ""
        return (self.kind.value, self.template_hash.hex(), cid)

    def label(self):
        if self.kind == AssetKind.KAS:
            return "KAS"
        if self.kind == AssetKind.KRC20:
            return "KRC20:%s" % self.ticker
        if self.kind == AssetKind.KTT:
            return "KTT"
        if self.kind == AssetKind.KCC20_MINTER:
            return "KCC20Minter"
        th = self.template_hash.hex()[:12] if self.template_hash else "-"
        return "%s:%s" % (self.kind.value, th)

    def to_json(self):
        d = {"kind": self.kind.value}
        if self.template_hash is not None:
            d["template_hash"] = self.template_hash.hex()
        if self.covenant_id is not None:
            d["covenant_id"] = self.covenant_id.hex()
        if self.ticker:
            d["ticker"] = self.ticker
        if self.deployer:
            d["deployer"] = self.deployer
        return d

    @staticmethod
    def from_json(d):
        return AssetId(
            AssetKind(d["kind"]),
            template_hash=d.get("template_hash"),
            covenant_id=d.get("covenant_id"),
            ticker=d.get("ticker"),
            deployer=d.get("deployer"),
        )

    def __eq__(self, other):
        return isinstance(other, AssetId) and self.key() == other.key()

    def __hash__(self):
        return hash(self.key())


class TokenPosition(object):
    """One holding of an asset at a vault address.

    For consensus tokens this is a UTXO (or summed UTXOs) the vault can spend.
    For KRC-20 it is an indexer balance with consensus_secured=False.
    """

    def __init__(self, asset: AssetId, amount, outpoints=None,
                 owner_identifier=None, identifier_type=IdentifierType.SCRIPT_HASH,
                 is_minter=False, consensus_secured=None, note=None):
        self.asset = asset
        self.amount = int(amount)
        if self.amount < 0:
            raise ValueError("negative token amount")
        self.outpoints = list(outpoints or [])
        self.owner_identifier = owner_identifier
        self.identifier_type = IdentifierType(identifier_type)
        self.is_minter = bool(is_minter)
        if consensus_secured is None:
            consensus_secured = asset.kind.consensus_secured
        self.consensus_secured = bool(consensus_secured)
        self.note = note

    def to_json(self):
        return {
            "asset": self.asset.to_json(),
            "amount": self.amount,
            "outpoints": ["%s:%d" % (t, i) for t, i in self.outpoints],
            "owner_identifier": self.owner_identifier.hex() if self.owner_identifier else None,
            "identifier_type": self.identifier_type.name,
            "is_minter": self.is_minter,
            "consensus_secured": self.consensus_secured,
            "note": self.note,
        }

    @staticmethod
    def from_json(d):
        ops = []
        for s in d.get("outpoints") or []:
            txid, idx = s.rsplit(":", 1)
            ops.append((txid, int(idx)))
        oi = d.get("owner_identifier")
        return TokenPosition(
            AssetId.from_json(d["asset"]),
            d["amount"],
            outpoints=ops,
            owner_identifier=bytes.fromhex(oi) if oi else None,
            identifier_type=IdentifierType[d.get("identifier_type", "SCRIPT_HASH")],
            is_minter=d.get("is_minter", False),
            consensus_secured=d.get("consensus_secured"),
            note=d.get("note"),
        )


class Inventory(object):
    """All positions of one vault (or funding wallet)."""

    def __init__(self, positions=None, kas_sompi=0):
        self.kas_sompi = int(kas_sompi)
        self.positions = list(positions or [])

    def add(self, position: TokenPosition):
        self.positions.append(position)

    def total_by_asset(self):
        out = {}
        for p in self.positions:
            k = p.asset.key()
            if k not in out:
                out[k] = {"asset": p.asset, "amount": 0, "consensus_secured": p.consensus_secured}
            out[k]["amount"] += p.amount
        return out

    def pq_spendable_positions(self):
        return [p for p in self.positions
                if p.asset.kind.pq_spendable and not p.is_minter and p.consensus_secured]

    def warnings(self):
        w = []
        for p in self.positions:
            if p.asset.kind == AssetKind.KRC20:
                w.append("KRC20 %s is indexer-only; not PQ-secured" % p.asset.ticker)
            if p.is_minter:
                w.append("%s is a minter branch; vault Path A will not spend it" % p.asset.label())
            if p.asset.kind == AssetKind.KCC20_MINTER:
                w.append("KCC20Minter controller tracked, not a spendable balance")
            if not p.consensus_secured and p.asset.kind != AssetKind.KRC20:
                w.append("%s is not consensus-secured" % p.asset.label())
        return w

    def to_json(self):
        return {
            "kas_sompi": self.kas_sompi,
            "positions": [p.to_json() for p in self.positions],
        }

    @staticmethod
    def from_json(d):
        inv = Inventory(kas_sompi=d.get("kas_sompi", 0))
        for p in d.get("positions") or []:
            inv.add(TokenPosition.from_json(p))
        return inv


def classify_artifact_kind(artifact: dict) -> AssetKind:
    """Classify a silverscript ABI artifact JSON (or its parsed dict).

    KCC20-shaped = one contract, four-field state, transfer leader+delegate.
    KTT if the source path or contract name says so. KCC20Minter if it has
    the controller shape. Everything else covenant-like is KCC_OTHER.
    """
    contracts = artifact.get("contracts") or {}
    if len(contracts) != 1:
        return AssetKind.KCC_OTHER
    name, contract = next(iter(contracts.items()))
    src = (artifact.get("source_path") or contract.get("source_path") or name or "")
    low = (name + " " + src).lower()
    fields = contract.get("runtime_state", {}).get("fields") or []
    names = [f.get("name") for f in fields]
    if names == ["ownerIdentifier", "identifierType", "amount", "isMinter"]:
        if "minter" in low and "kcc20minter" in low.replace("_", "").replace("-", ""):
            return AssetKind.KCC20_MINTER
        if "ktt" in low or "trust" in low:
            return AssetKind.KTT
        return AssetKind.KCC20
    if "minter" in low:
        return AssetKind.KCC20_MINTER
    if "ktt" in low:
        return AssetKind.KTT
    return AssetKind.KCC_OTHER


def coverage_matrix():
    """Machine-readable capability matrix (see docs/MULTI-ASSET.md)."""
    caps = ["inventory", "receive", "pq_spend", "path_b", "engine_conformance"]
    rows = {
        AssetKind.KAS: {"inventory": True, "receive": True, "pq_spend": True,
                        "path_b": True, "engine_conformance": True},
        AssetKind.KCC20: {"inventory": True, "receive": True, "pq_spend": True,
                          "path_b": "token_exit", "engine_conformance": "unit+journal"},
        AssetKind.KCC_OTHER: {"inventory": True, "receive": True, "pq_spend": True,
                              "path_b": "token_exit", "engine_conformance": "unit+journal"},
        AssetKind.KTT: {"inventory": True, "receive": True, "pq_spend": True,
                        "path_b": "token_exit", "engine_conformance": "unit+journal"},
        AssetKind.KRC20: {"inventory": True, "receive": True, "pq_spend": False,
                          "path_b": False, "engine_conformance": False},
        AssetKind.KCC20_MINTER: {"inventory": True, "receive": False, "pq_spend": False,
                                 "path_b": False, "engine_conformance": False},
    }
    return {"capabilities": caps, "rows": {k.value: v for k, v in rows.items()}}


def _b32(v):
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
    elif isinstance(v, str):
        h = v[2:] if v.startswith("0x") else v
        b = bytes.fromhex(h)
    else:
        raise TypeError("expected bytes or hex for 32-byte field")
    if len(b) != 32:
        raise ValueError("expected 32 bytes, got %d" % len(b))
    return b


def vault_script_hash(redeem: bytes) -> bytes:
    """blake2b-256 of the redeem script: the KCC-20 SCRIPT_HASH owner."""
    return hashlib.blake2b(redeem, digest_size=32).digest()


def dumps_inventory(inv: Inventory) -> str:
    return json.dumps(inv.to_json(), sort_keys=True, indent=2)


def loads_inventory(text: str) -> Inventory:
    return Inventory.from_json(json.loads(text))
