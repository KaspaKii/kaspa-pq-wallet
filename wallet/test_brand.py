#!/usr/bin/env python3
"""Brand single-source tests."""
from __future__ import annotations

import unittest

from wallet.brand import PRODUCT_NAME, PRODUCT_SHORT, banner, check, display_name


class TestBrand(unittest.TestCase):
    def test_display(self):
        self.assertEqual(display_name(), PRODUCT_NAME)
        self.assertIn(PRODUCT_NAME, banner())
        self.assertTrue(PRODUCT_SHORT)

    def test_check_returns_list(self):
        self.assertIsInstance(check(), list)


if __name__ == "__main__":
    unittest.main()
