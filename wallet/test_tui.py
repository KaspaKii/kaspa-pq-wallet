#!/usr/bin/env python3
"""TUI frame tests (non-interactive)."""
from __future__ import annotations

import unittest

from wallet.tui import collect_state, frame_lines, render_once


class TestTui(unittest.TestCase):
    def test_frame_status(self):
        s = collect_state()
        text = "\n".join(frame_lines(s, "status"))
        self.assertIn("kaspa-pq-wallet", text)
        self.assertIn("TOKENS", text)
        self.assertIn("KNS", text)

    def test_frame_gate(self):
        s = collect_state()
        text = "\n".join(frame_lines(s, "gate"))
        self.assertIn("GATE CHECKLIST", text)
        self.assertIn("message_to_sign", text)

    def test_render_once(self):
        self.assertEqual(render_once(write=False), 0)


if __name__ == "__main__":
    unittest.main()
