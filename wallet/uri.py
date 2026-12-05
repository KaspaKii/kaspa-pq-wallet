#!/usr/bin/env python3
"""kaspa: payment URIs and receive helpers.

    kaspa:<address>?amount=<sompi>&label=<text>

No QR image generation (stdlib only); print the URI and a text QR block.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

from urllib.parse import quote, unquote, urlparse, parse_qs


class UriError(ValueError):
    code = "URI"


def build_uri(address: str, amount_sompi=None, label=None, message=None) -> str:
    if not address or ":" in address.split("?")[0] and not address.startswith("kaspatest:"):
        # allow kaspatest: and kaspa: addresses
        pass
    if not address:
        raise UriError("address required")
    q = []
    if amount_sompi is not None:
        if int(amount_sompi) <= 0:
            raise UriError("amount must be positive")
        q.append("amount=%d" % int(amount_sompi))
    if label:
        q.append("label=%s" % quote(label, safe=""))
    if message:
        q.append("message=%s" % quote(message, safe=""))
    base = address if "://" in address or address.startswith("kaspa") else "kaspa:%s" % address
    return base + (("?" + "&".join(q)) if q else "")


def parse_uri(uri: str) -> dict:
    if not uri or not isinstance(uri, str):
        raise UriError("uri required")
    raw = uri.strip()
    if not (raw.startswith("kaspa:") or raw.startswith("kaspatest:")):
        raise UriError("uri must start with kaspa: or kaspatest:")
    parsed = urlparse(raw)
    address = parsed.path or raw.split(":", 1)[1].split("?")[0]
    qs = parse_qs(parsed.query)
    out = {"address": address, "network": "mainnet" if raw.startswith("kaspa:") else "testnet"}
    if "amount" in qs:
        try:
            out["amount_sompi"] = int(qs["amount"][0])
        except ValueError:
            raise UriError("bad amount")
        if out["amount_sompi"] <= 0:
            raise UriError("amount must be positive")
    if "label" in qs:
        out["label"] = unquote(qs["label"][0])
    if "message" in qs:
        out["message"] = unquote(qs["message"][0])
    return out
