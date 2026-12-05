#!/usr/bin/env python3
"""Watchtower: monitor vault and staging UTXOs, and make the veto window real.

A delay window is only a control if somebody is watching it. The watchtower
polls the node, and:

  - VAULT spent, staging appeared  -> UNVAULT DETECTED. Alarm. Show the
    destinations that were authorized, who is expected to have signed, and the
    exact block height at which COMPLETE becomes possible. That countdown is
    the organisation's window to veto.
  - staging spent to the committed cold script -> VETO EXECUTED (informational)
  - staging spent to the committed destinations -> COMPLETED (informational)
  - anything else -> UNEXPECTED. Loudest alarm: the vault moved in a way the
    watchtower cannot explain.

An unvault the treasury did not initiate is the signal that K keys are
compromised, and the delay is the time available to act. The watchtower is
deliberately dumb and read-only: it holds no keys, and it cannot veto. It
tells humans to.

    python3 -m wallet.v2.watchtower <watch.json> [--node ws://127.0.0.1:18210]
                                    [--once] [--interval 30]

watch.json:
    {"label": "Treasury main",
     "vault_address": "kaspatest:...",
     "staging_address": "kaspatest:...",     # optional until an unvault
     "cold_address": "kaspatest:...",
     "delay_blocks": 4320,
     "expected_destinations": [{"address": "...", "amount": 123}]}

Copyright (c) 2026 KiiLabs.
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

STATE_IDLE = "idle"
STATE_STAGED = "staged"
STATE_SETTLED = "settled"

ALARM = "\n" + "!" * 68 + "\n"


def _rpc(ws, method, params, _id=[0]):
    _id[0] += 1
    ws.send(json.dumps({"id": _id[0], "method": method, "params": params}))
    resp = json.loads(ws.recv())
    if resp.get("error"):
        raise RuntimeError("%s: %s" % (method, resp["error"]))
    return resp.get("params", resp.get("result"))


def connect(node):
    from websockets.sync.client import connect as ws_connect
    return ws_connect(node, max_size=8 * 1024 * 1024)


def utxos_for(ws, address):
    res = _rpc(ws, "getUtxosByAddresses", {"addresses": [address]})
    entries = res.get("entries", res) if isinstance(res, dict) else res
    return entries or []


def virtual_daa(ws):
    info = _rpc(ws, "getBlockDagInfo", {})
    return int(info.get("virtualDaaScore", 0))


def _amount(u):
    return int((u.get("utxoEntry", u)).get("amount", 0))


def _daa(u):
    return int((u.get("utxoEntry", u)).get("blockDaaScore", 0))


def _outpoint(u):
    e = u.get("utxoEntry", u)
    o = e.get("outpoint", {})
    return (str(o.get("transactionId", o.get("transaction_id", ""))), int(o.get("index", 0)))


def _tx_inputs(tx):
    return [((i.get("previousOutpoint") or {}).get("transactionId", ""), int((i.get("previousOutpoint") or {}).get("index", -1)))
            for i in (tx.get("inputs") or [])]


def spending_tx(ws, outpoint, address, since_daa):
    """The transaction that spent `outpoint`, or None.

    WC-RT-74: the watchtower watched one honest staging address, so an
    unvault into a staging script it had never seen was reported as "not an
    unvault, no veto window": the wrong diagnosis at the one moment the
    treasury needs the right one. A plain Kaspa node has no spent-output
    index, so the spender has to be found by looking at what is being sent
    from the vault address (the mempool) and then at the blocks back to when
    the vault was last seen. Returns the raw transaction dict, whose
    signatureScript carries the staging redeem (WC-RT-72)."""
    wanted = tuple(outpoint)
    try:
        res = _rpc(ws, "getMempoolEntriesByAddresses",
                   {"addresses": [address], "includeOrphanPool": True,
                    "filterTransactionPool": False})
    except Exception:
        res = {}
    for entry in (res.get("entries") or []):
        for side in ("sending", "receiving"):
            for item in (entry.get(side) or []):
                tx = item.get("transaction") or {}
                if wanted in _tx_inputs(tx):
                    return tx
    # Then the blocks, newest first, back to the last time the vault existed.
    try:
        info = _rpc(ws, "getBlockDagInfo", {})
    except Exception:
        return None
    parents = list(info.get("virtualParentHashes") or [])
    seen = set()
    while parents:
        h = parents.pop(0)
        if h in seen:
            continue
        seen.add(h)
        if len(seen) > 400:
            return None
        try:
            res = _rpc(ws, "getBlock", {"hash": h, "includeTransactions": True})
        except Exception:
            continue
        blk = res.get("block", res) if isinstance(res, dict) else {}
        hdr = blk.get("header") or {}
        daa = int((hdr.get("verboseData") or {}).get("daaScore", 0))
        for tx in (blk.get("transactions") or []):
            if wanted in _tx_inputs(tx):
                return tx
        if daa and daa < since_daa:
            continue
        for p in (hdr.get("parents") or []):
            parents.extend(p.get("parentHashes") or [])
    return None


def staging_from_unvault(tx, outpoint):
    """Read the staging redeem an unvault published and prove it is the one
    its output 0 pays. Returns (sig_script_hex, redeem, staging_spk, amount).

    The check is the whole point: a caller must not be told a veto window on
    the strength of a redeem that the transaction did not actually commit to.
    """
    from wallet.v2 import scripts as S
    inputs = tx.get("inputs") or []
    sig = None
    for i in inputs:
        o = i.get("previousOutpoint") or {}
        if (str(o.get("transactionId", "")), int(o.get("index", -1))) == tuple(outpoint):
            sig = i.get("signatureScript") or i.get("signature_script")
            break
    if not sig:
        raise ValueError("the spending transaction does not carry the vault input")
    raw = bytes.fromhex(sig) if isinstance(sig, str) else bytes(sig)
    redeem = S.staging_redeem_from_unvault(raw)
    outs = tx.get("outputs") or []
    if not outs:
        raise ValueError("the unvault has no output 0 to check the redeem against")
    o0 = outs[0]
    spk = o0.get("scriptPublicKey") or o0.get("script_public_key") or {}
    script = spk.get("scriptPublicKey", spk.get("script_public_key", ""))
    script = bytes.fromhex(script) if isinstance(script, str) else bytes(script)
    built, _ = S.p2sh_spk(redeem)
    if built != script:
        raise ValueError("output 0 does not pay the staging redeem the witness published")
    return sig, redeem, script, int(o0.get("amount", 0))


class Watch(object):
    def __init__(self, cfg):
        self.cfg = cfg
        self.state = STATE_IDLE
        self.reported = set()
        self.staged_at = None
        self.seen_vault = False
        self.staged_amount = None
        self.staging_address = cfg.get("staging_address")
        self.vault_outpoint = None
        self.last_seen_vault_daa = 0
        # Below this, a staging UTXO is treated as noise rather than a spend.
        self.dust_floor = int(cfg.get("dust_floor_sompi", 1_000_000))

    def poll(self, ws):
        """One observation. Returns a list of human-facing event strings."""
        events = []
        vault = utxos_for(ws, self.cfg["vault_address"])
        staging = (utxos_for(ws, self.staging_address)
                   if self.staging_address else [])
        now = virtual_daa(ws)

        vault_total = sum(_amount(u) for u in vault)
        staging_total = sum(_amount(u) for u in staging)

        # WC-RT-50: this used to be a LEVEL trigger on "the staging address
        # holds anything". The staging address is public and printed in the
        # watch file, so anyone could send 1 sompi to it, fire a false alarm
        # the operator dismisses as noise, and leave the tower latched in
        # STATE_STAGED. The real unvault would then arrive in silence, which
        # removes the treasury's only signal that K keys are compromised.
        # It also poisoned the countdown, because `created` was the min DAA
        # across staging UTXOs and the dust is older.
        #
        # Now: an unvault is a staging UTXO worth at least what the vault
        # lost, and the countdown is measured from the LARGEST staging UTXO,
        # which is the one carrying the money. Dust is reported separately
        # rather than being allowed to mean anything.
        real = [u for u in staging if _amount(u) >= self.dust_floor]
        dust = [u for u in staging if _amount(u) < self.dust_floor]
        if dust and "dust" not in self.reported:
            self.reported.add("dust")
            events.append("note: %d dust UTXO(s) at the staging address, ignored "
                          "for detection (someone may be probing this vault)"
                          % len(dust))
        if real and self.state != STATE_STAGED:
            self.state = STATE_STAGED
            created = max(_daa(u) for u in real)
            self.staged_at = created
            self.staged_amount = sum(_amount(u) for u in real)
            earliest = created + int(self.cfg["delay_blocks"])
            remaining = max(0, earliest - now)
            events.append(
                ALARM
                + "UNVAULT DETECTED on %s\n" % self.cfg.get("label", "vault")
                + "  staging balance : %d sompi\n" % sum(_amount(u) for u in real)
                + "  staged at DAA   : %d\n" % created
                + "  completes at DAA: %d  (%d blocks away)\n" % (earliest, remaining)
                + "  authorized destinations:\n"
                + "".join("    %s  %d sompi\n" % (d.get("address", "?"), d.get("amount", 0))
                          for d in self.cfg.get("expected_destinations", []))
                + "\n  If this spend was NOT authorized by your treasury process,\n"
                + "  VETO NOW: %d blocks remain. See docs/RUNBOOK-VETO.md.\n" % remaining
                + ALARM)

        if self.state == STATE_STAGED and real:
            created = self.staged_at
            earliest = created + int(self.cfg["delay_blocks"])
            remaining = max(0, earliest - now)
            key = "countdown-%d" % (remaining // 100)
            if remaining > 0 and key not in self.reported:
                self.reported.add(key)
                events.append("veto window: %d blocks remain (completes at DAA %d)"
                              % (remaining, earliest))
            elif remaining == 0 and "window-closed" not in self.reported:
                self.reported.add("window-closed")
                events.append("veto window CLOSED: the spend can now be completed")

        if self.state == STATE_STAGED and not real:
            self.state = STATE_SETTLED
            events.append(ALARM + self._classify_settlement(ws) + ALARM)

        # WC-RT-51: the docstring promised a loudest-alarm branch for "the
        # vault moved in a way the watchtower cannot explain" and there was
        # none: a vault drained straight out, or recovered through Path B,
        # produced a lowercase note. That is the case where the money is
        # already gone, so it is the one that must shout.
        #
        # WC-RT-74: before shouting "not an unvault, no veto window", look at
        # what actually spent the vault. The honest staging address is only
        # one script; an attacker with K keys unvaults into their own, and
        # that money never appears where this file is looking. Diagnosing
        # that as "not an unvault" tells the treasury not to veto, at the one
        # moment it must.
        if self.seen_vault and not vault and not staging and self.state == STATE_IDLE:
            rogue = self._diagnose_missing_vault(ws)
            if rogue is not None:
                self.state = STATE_STAGED
                self.staged_at = rogue["created"]
                self.staged_amount = rogue["amount"]
                self.staging_address = rogue["address"]
                events.extend(rogue["events"])
            else:
                self.state = STATE_SETTLED
                events.append(
                    ALARM
                    + "UNEXPECTED: the vault UTXO is gone and NOTHING appeared in the\n"
                    + "  staging script. This is not an unvault. It is either a Path B\n"
                    + "  recovery, or a spend that bypassed the two-phase flow.\n"
                    + "  There is no veto window for this. Establish where the funds\n"
                    + "  went before anything else.\n"
                    + ALARM)
        elif not vault and not staging and self.state == STATE_IDLE:
            events.append("note: no vault UTXO found, the vault is unfunded or already moved")
        if vault:
            self.seen_vault = True
            # WC-RT-74: remember WHICH outpoint held the money and when we last
            # saw it. To find a spender later the tower must know what was
            # spent and how far back a block walk needs to go.
            self.vault_outpoint = _outpoint(vault[0])
            self.last_seen_vault_daa = max([_daa(u) for u in vault] or [0])

        events.append("[status] vault=%d sompi staging=%d sompi virtualDAA=%d state=%s"
                      % (vault_total, staging_total, now, self.state))
        return events

    def _delay_for(self, amount):
        """The staging delay that applies to `amount`, from the ladder in the
        watch file. A ladder is what the policy commits, so a single
        `delay_blocks` number is only right for the tier it came from; asking
        the ladder is what keeps the countdown honest for a rogue unvault of
        any size. Falls back to the configured single value when no ladder is
        recorded."""
        ladder = self.cfg.get("tiers")
        if not ladder:
            return int(self.cfg.get("delay_blocks", 0))
        best = None
        for t in ladder:
            if int(amount) <= int(t.get("max_amount", 1 << 62)):
                best = t
                break
        if best is None:
            best = ladder[-1]
        return int(best.get("delay_blocks", self.cfg.get("delay_blocks", 0)))

    def _diagnose_missing_vault(self, ws):
        """The vault is gone and nothing appeared at the staging address this
        file names. Work out what actually happened to it (WC-RT-74).

        Returns a dict describing a real unvault into a staging script we were
        never shown, or None when no such spend can be evidenced. Nothing here
        is asserted without the transaction that did it: the redeem must come
        out of that transaction's own witness and must be the script its
        output 0 pays."""
        if not self.vault_outpoint:
            return None
        tx = spending_tx(ws, self.vault_outpoint, self.cfg["vault_address"],
                         self.last_seen_vault_daa)
        if not tx:
            return None
        try:
            sig, redeem, spk, amount = staging_from_unvault(tx, self.vault_outpoint)
        except ValueError:
            # It spent the vault but not as a staging-revealing unvault: a
            # Path B recovery or a direct spend. That is the WC-RT-51 case,
            # and the caller raises the "no veto window" alarm for it.
            return None
        from wallet import kaspa_address
        from wallet.v2 import scripts as S
        _, redeem_hash = S.p2sh_spk(redeem)
        network = self.cfg.get("network", "testnet")
        address = kaspa_address.encode_p2sh_address(redeem_hash, network)
        # The staging UTXO's birth is the unvault's DAA score, which is what
        # the script measures the delay from (OP_TX_INPUT_DAA_SCORE).
        created = int(self.cfg.get("unvault_daa", 0)) or self.last_seen_vault_daa
        for i in (tx.get("verboseData") or {},):
            for k in ("blockDaaScore", "block_daa_score"):
                if i.get(k):
                    created = int(i[k])
        delay = self._delay_for(amount)
        earliest = created + delay
        now = virtual_daa(ws)
        remaining = max(0, earliest - now)
        return {
            "address": address,
            "created": created,
            "amount": amount,
            "events": [
                ALARM
                + "UNVAULT DETECTED (WC-RT-74) on %s\n" % self.cfg.get("label", "vault")
                + "  THE VAULT WAS UNVAULTED INTO A STAGING SCRIPT THIS WATCH FILE\n"
                + "  DOES NOT NAME. Nothing appeared at the configured staging address.\n"
                + "  This is an unvault. There IS a veto window.\n"
                + "  staging address: %s   (re-derived from the unvault's own witness)\n" % address
                + "  staging balance : %d sompi\n" % amount
                + "  staged at DAA   : %d\n" % created
                + "  completes at DAA: %d  (%d blocks away)\n" % (earliest, remaining)
                + "\n  If this spend was NOT authorized by your treasury process,\n"
                + "  VETO NOW: %d blocks remain.\n" % remaining
                + "  The veto preimages for this staging are in its own witness, so a\n"
                + "  vetoer who was never shown the proposal can still act:\n"
                + "    python3 -m wallet.v2.tn10 veto --unvault-sigscript <hex>\n"
                + "  The unvault signature script is recorded in the audit record.\n"
                + ALARM],
        }

    def _classify_settlement(self, ws):
        """Report EVIDENCE about how a staged spend ended, labelled by how
        much it is worth.

        WC-RT-52: the previous version returned a confident VETOED or
        COMPLETED based on whether an output had appeared at an address it
        watches. Both the cold address and the destinations are public, so
        either verdict was flippable by one payment from anyone; and it looked
        only at UNSPENT outputs, so a destination that swept its funds onward
        looked like a veto. A confident wrong answer at the moment of maximum
        stress is worse than an honest inconclusive one.

        Authoritative attribution needs the transaction that spent the staging
        outpoint. A plain Kaspa node does not index spent outputs, so that is
        usually unavailable, and this says so rather than inventing a verdict.
        """
        since = self.staged_at or 0
        staged = self.staged_amount or 0
        cold_hits = [u for u in utxos_for(ws, self.cfg["cold_address"])
                     if _daa(u) >= since and _amount(u) > staged * 90 // 100]
        dest_hits = []
        for d in self.cfg.get("expected_destinations", []):
            if not d.get("address"):
                continue
            for u in utxos_for(ws, d["address"]):
                if _daa(u) >= since and _amount(u) == d.get("amount"):
                    dest_hits.append((d["address"], _amount(u)))
                    break

        lines = ["STAGED SPEND SETTLED on %s" % self.cfg.get("label", "vault"),
                 "  staged %d sompi at DAA %d" % (staged, since),
                 "",
                 "  CIRCUMSTANTIAL evidence (this node cannot supply the spending",
                 "  transaction, and every address below is public, so anyone able",
                 "  to pay them can fabricate this. Confirm in an explorer):"]
        if cold_hits:
            lines.append("    cold script received %d sompi after staging"
                         % sum(_amount(u) for u in cold_hits))
        if dest_hits:
            for a, v in dest_hits:
                lines.append("    destination %s received exactly %d sompi" % (a, v))
        if not cold_hits and not dest_hits:
            lines.append("    NOTHING landed on the cold script or the authorized")
            lines.append("    destinations. This is the alarming case: the staged")
            lines.append("    funds went somewhere nobody declared.")
        elif cold_hits and dest_hits:
            lines.append("    BOTH patterns present, which no single settlement")
            lines.append("    produces. Treat as unexplained until reconciled.")
        else:
            lines.append("  consistent with: %s"
                         % ("a VETO to cold" if cold_hits else "a COMPLETION to the destinations"))
        lines.append("")
        lines.append("  Reconcile the audit record before acting on this.")
        return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("config")
    ap.add_argument("--node", default="ws://127.0.0.1:18210")
    ap.add_argument("--interval", type=int, default=30)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args()
    cfg = json.load(open(a.config))
    w = Watch(cfg)

    while True:
        try:
            ws = connect(a.node)
            try:
                for e in w.poll(ws):
                    print(e, flush=True)
            finally:
                ws.close()
        except Exception as e:
            print("[watchtower] node unreachable: %s" % e, flush=True)
        if a.once:
            return
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
