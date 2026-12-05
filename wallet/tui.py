#!/usr/bin/env python3
"""Operator TUI (text UI) for kaspa-pq-wallet.

Keyboard-only dashboard: vaults, tokens, KNS, policy, gate checklist.
Stdlib curses; no extra deps. Security core is unchanged: this is display.

    pq tui
    pq tui --once     # print one frame and exit (CI / pipes)

Keys: r refresh · g gate checklist · q quit

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import os
import sys
import time


def collect_state():
    """Gather display state without requiring a live node."""
    state = {
        "ts": time.strftime("%H:%M:%S"),
        "network": "?",
        "mainnet_enabled": False,
        "kas": 0,
        "vaults": [],
        "tokens": [],
        "kns": [],
        "warnings": [],
        "velocity": 0,
    }
    try:
        from wallet.network import Policy
        pol = Policy.load("policy.json")
        state["network"] = pol.network
        state["mainnet_enabled"] = pol.mainnet_enabled
        state["max_spend"] = pol.data.get("max_vault_spend_sompi")
        state["device_auth"] = pol.data.get("require_device_auth")
    except Exception as e:
        state["warnings"].append("policy: %s" % e)
    try:
        from wallet.velocity import VelocityLog
        state["velocity"] = len(VelocityLog("velocity.jsonl").recent())
    except Exception:
        pass
    try:
        from wallet.assets import loads_inventory
        for name in os.listdir("."):
            if name.endswith(".tokens.json"):
                inv = loads_inventory(open(name).read())
                for row in inv.total_by_asset().values():
                    state["tokens"].append((
                        name[:-12], row["asset"].label(), row["amount"],
                        row["consensus_secured"]))
    except Exception:
        pass
    try:
        from wallet.kns import KnSInventory
        state["kns"] = KnSInventory("kns.json").list()
    except Exception:
        pass
    # vault descriptors (best-effort, no node)
    try:
        for name in sorted(os.listdir(".")):
            if name.endswith(".json") and "tokens" not in name and name not in (
                    "policy.json", "pins.json", "addressbook.json", "kns.json"):
                if "vault" in name or name.startswith("v1") or name.startswith("v2"):
                    state["vaults"].append(name)
    except Exception:
        pass
    return state


def frame_lines(state, mode="status"):
    L = []
    from wallet.brand import PRODUCT_NAME
    L.append(" %s  TUI   %s   network=%s%s" % (
        PRODUCT_NAME,
        state.get("ts"), state.get("network"),
        "  MAINNET ENABLED" if state.get("mainnet_enabled") else ""))
    L.append(" " + "=" * 60)
    if mode == "gate":
        L.append(" GATE CHECKLIST")
        L.append("  [ ] 1. python3 -m unittest discover -s wallet -p 'test_*.py'")
        L.append("  [ ] 2. Engine conformance on pinned rusty-kaspa")
        L.append("  [ ] 3. Guest rebuilt; image id recorded")
        L.append("  [ ] 4. pq review spend.json (officer checklist)")
        L.append("  [ ] 5. K-of-N sign message_to_sign only")
        L.append("  [ ] 6. pq gate --meta spend.json --network %s" % state.get("network"))
        L.append("  [ ] 7. pq drill")
        L.append("  [ ] 8. Owner broadcast + mark-done")
    else:
        L.append(" KAS              %s sompi" % state.get("kas", 0))
        L.append(" velocity window  %s events" % state.get("velocity", 0))
        L.append(" device auth      %s" % ("on" if state.get("device_auth") else "off"))
        L.append(" max vault spend  %s" % state.get("max_spend"))
        L.append("")
        L.append(" VAULTS")
        if not state.get("vaults"):
            L.append("   (none in cwd)")
        for v in state.get("vaults") or []:
            L.append("   %s" % v)
        L.append("")
        L.append(" TOKENS")
        if not state.get("tokens"):
            L.append("   (none)")
        for vault, label, amt, cons in state.get("tokens") or []:
            L.append("   %-12s %-16s %8s  %s" % (
                vault, label, amt, "ok" if cons else "indexer"))
        L.append("")
        L.append(" KNS (read-only)")
        for r in state.get("kns") or []:
            L.append("   %-20s %s" % (r.get("name"), "verified" if r.get("verified") else "listing"))
        if not state.get("kns"):
            L.append("   (none)")
    for w in state.get("warnings") or []:
        L.append(" ! %s" % w)
    L.append("")
    L.append(" r refresh   g gate checklist   q quit")
    return L


def render_once(mode="status", write=True):
    state = collect_state()
    text = "\n".join(frame_lines(state, mode)) + "\n"
    if write:
        sys.stdout.write(text)
    return 0


def run_curses(stdscr):
    import curses
    curses.curs_set(0)
    mode = "status"
    while True:
        state = collect_state()
        stdscr.erase()
        lines = frame_lines(state, mode)
        maxy, maxx = stdscr.getmaxyx()
        for i, line in enumerate(lines[: maxy - 1]):
            try:
                stdscr.addnstr(i, 0, line, maxx - 1)
            except curses.error:
                pass
        stdscr.refresh()
        ch = stdscr.getch()
        if ch in (ord("q"), 27):
            break
        if ch in (ord("r"), ord("R")):
            mode = "status"
        if ch in (ord("g"), ord("G")):
            mode = "gate"
    return 0


def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    if "--once" in argv or not sys.stdout.isatty():
        return render_once("status")
    try:
        import curses
        return curses.wrapper(run_curses)
    except Exception:
        return render_once("status")


if __name__ == "__main__":
    raise SystemExit(main())
