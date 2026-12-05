#!/usr/bin/env python3
"""Dual-source KRC-20 inventory.

KRC-20 balances come from an off-chain indexer, not from consensus. This
module queries two independent sources and refuses to report a balance they
disagree on. Positions are always marked consensus_secured=False.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

from wallet.assets import AssetId, AssetKind, TokenPosition


class IndexerDisagreement(ValueError):
    code = "KRC20_INDEXER_DISAGREE"


class IndexerUnavailable(ValueError):
    code = "KRC20_INDEXER_UNAVAILABLE"


def fetch_krc20_balances(source_a, source_b, address: str, tickers=None):
    """source_*: callables address -> {ticker: amount}.

    Returns a list of TokenPosition. Raises IndexerDisagreement on any
    ticker where the two sources differ; IndexerUnavailable if either fails.
    """
    try:
        a = source_a(address) or {}
    except Exception as e:
        raise IndexerUnavailable("source A failed: %s" % e)
    try:
        b = source_b(address) or {}
    except Exception as e:
        raise IndexerUnavailable("source B failed: %s" % e)

    keys = set(a) | set(b)
    if tickers:
        keys &= set(tickers)
    for t in sorted(keys):
        va, vb = int(a.get(t, 0)), int(b.get(t, 0))
        if va != vb:
            raise IndexerDisagreement(
                "KRC-20 %s: source A %d vs source B %d" % (t, va, vb))
    out = []
    for t in sorted(keys):
        amt = int(a.get(t, 0))
        if amt == 0:
            continue
        out.append(TokenPosition(
            AssetId(AssetKind.KRC20, ticker=t),
            amt,
            consensus_secured=False,
            note="dual-indexer agreed",
        ))
    return out
