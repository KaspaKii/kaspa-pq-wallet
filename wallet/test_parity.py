#!/usr/bin/env python3
"""Tests: fees, payment URIs, address book, portfolio report."""
from __future__ import annotations

import os
import tempfile
import unittest

from wallet.addressbook import AddressBook, BookError
from wallet.assets import AssetId, AssetKind, Inventory, TokenPosition
from wallet.fees import FeeError, estimate_fee, tiers_for
from wallet.network import Policy
from wallet.portfolio import format_report, portfolio_report
from wallet.uri import UriError, build_uri, parse_uri


class TestFees(unittest.TestCase):
    def test_tiers_ascending(self):
        ins = [(200, 100, 200_000_000)]
        outs = [(34, 100_000_000)]
        t = tiers_for(ins, outs)
        self.assertLess(t["economy"]["fee_sompi"], t["normal"]["fee_sompi"])
        self.assertLess(t["normal"]["fee_sompi"], t["priority"]["fee_sompi"])

    def test_bad_tier(self):
        with self.assertRaises(FeeError):
            estimate_fee([(1, 1, 1)], [(1, 1)], "turbo")


class TestUri(unittest.TestCase):
    def test_roundtrip(self):
        u = build_uri("kaspatest:qqq", amount_sompi=5, label="hello world")
        d = parse_uri(u)
        self.assertEqual(d["amount_sompi"], 5)
        self.assertEqual(d["label"], "hello world")
        self.assertEqual(d["network"], "testnet")

    def test_rejects_bad(self):
        with self.assertRaises(UriError):
            parse_uri("https://evil")
        with self.assertRaises(UriError):
            build_uri("x", amount_sompi=0)


class TestBook(unittest.TestCase):
    def test_add_list(self):
        path = os.path.join(tempfile.mkdtemp(), "book.json")
        b = AddressBook(path)
        b.add("treasury", "kaspatest:abc", note="cold")
        b.save()
        b2 = AddressBook(path)
        self.assertIn("treasury", b2.list())
        with self.assertRaises(BookError):
            b2.get("nope")


class TestPortfolio(unittest.TestCase):
    def test_report_shape(self):
        inv = Inventory()
        inv.add(TokenPosition(AssetId(AssetKind.KCC20, template_hash=b"\xaa" * 32), 7))
        inv.add(TokenPosition(AssetId(AssetKind.KRC20, ticker="KAT"), 3, consensus_secured=False))
        rep = portfolio_report(kas_sompi=10, inventory=inv, policy=Policy())
        text = format_report(rep)
        self.assertIn("KAS", text)
        self.assertIn("indexer", text.lower())
        self.assertIn("control", text)
        self.assertIn("validation", text)


if __name__ == "__main__":
    unittest.main()
