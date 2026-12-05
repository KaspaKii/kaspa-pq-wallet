#!/usr/bin/env python3
"""Tests: KNS read-only inventory."""
from __future__ import annotations

import os
import tempfile
import unittest

from wallet.kns import KnSInventory, KnSRefuse, format_names


class TestKnS(unittest.TestCase):
    def test_add_list_show(self):
        path = os.path.join(tempfile.mkdtemp(), "kns.json")
        inv = KnSInventory(path)
        inv.add("treasury.k", owner_address="kaspatest:abc", verified=True, note="office")
        inv.save()
        inv2 = KnSInventory(path)
        rows = inv2.list()
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["verified"])
        self.assertEqual(inv2.show("treasury.k")["capability"], "inventory-only")
        self.assertIn("treasury.k", format_names(rows))

    def test_listing_vs_verified(self):
        path = os.path.join(tempfile.mkdtemp(), "kns.json")
        inv = KnSInventory(path)
        inv.add("a.k", verified=False)
        inv.add("b.k", verified=True)
        self.assertEqual(len(inv.list()), 2)
        self.assertEqual(len(inv.list(verified_only=True)), 1)

    def test_no_empty_name(self):
        inv = KnSInventory(os.path.join(tempfile.mkdtemp(), "k.json"))
        with self.assertRaises(KnSRefuse):
            inv.add("  ")


if __name__ == "__main__":
    unittest.main()
