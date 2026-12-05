#!/usr/bin/env python3
"""Tests for the compliance audit trail and the watchtower's state logic.

    python3 -m unittest wallet.v2.test_audit -v
"""
import hashlib
import os
import tempfile
import unittest

from wallet import pqvault as pv
from wallet.v2 import binding as B, audit as A


def tiers():
    return [B.Tier(10_000_00000000, 2, 360),
            B.Tier(100_000_00000000, 3, 4320),
            B.Tier(B.UNBOUNDED, 5, 17280)]


def keys(n=5):
    return sorted(hashlib.sha256(bytes([i])).digest() for i in range(n))


def sample_record(total_in=5_000_00000000, signer_idx=(0, 1)):
    ks = keys()
    ph = B.policy_hash_v2(tiers(), ks)
    outs = [(pv.spk_to_bytes(0, b"\xaa" * 35), total_in - 1_000_000)]
    pre = B.journal_preimage_v2(ph, [(bytes(range(32)), 1, total_in)], total_in,
                                outs, 100, 200, "PROP-1", "test memo")
    tier = B.select_tier(tiers(), total_in)
    return A.build_record("PROP-1", "test memo", tiers(), ks, total_in, tier,
                          list(signer_idx), [ks[i] for i in signer_idx], pre)


class TestAuditRecord(unittest.TestCase):
    def test_record_verifies(self):
        self.assertEqual(A.verify_record(sample_record()), [])

    def test_tamper_is_detected(self):
        r = sample_record()
        r["memo"] = "altered after the fact"
        self.assertIn("record digest mismatch (record altered)", A.verify_record(r))

    def test_amount_tamper_detected(self):
        r = sample_record()
        r["authorization"]["total_in"] = 1
        problems = A.verify_record(r)
        self.assertTrue(problems)

    def test_under_quorum_flagged(self):
        # a top-tier amount recorded with only 2 signers
        r = sample_record(total_in=500_000_00000000, signer_idx=(0, 1))
        problems = A.verify_record(r)
        self.assertIn("quorum below the tier's requirement", problems)

    def test_journal_digest_must_match_preimage(self):
        r = sample_record()
        r["binding"]["journal_digest"] = "00" * 32
        r["record_digest"] = A.record_digest(r)   # re-digest so only this is wrong
        self.assertIn("journal digest does not match the preimage", A.verify_record(r))

    def test_duplicate_signer_detected(self):
        r = sample_record(signer_idx=(0, 0))
        r["record_digest"] = A.record_digest(r)
        self.assertIn("duplicate signer index", A.verify_record(r))

    def test_outcome_roundtrip(self):
        r = A.attach_outcome(sample_record(), unvault_txid="aa" * 32,
                             settlement_txid="bb" * 32, settlement="completed")
        self.assertEqual(A.verify_record(r), [])
        self.assertEqual(r["outcome"]["settlement"], "completed")

    def test_bad_settlement_rejected(self):
        with self.assertRaises(ValueError):
            A.attach_outcome(sample_record(), settlement="maybe")


class TestAuditChain(unittest.TestCase):
    def test_chain_appends_and_verifies(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "ledger.jsonl")
        for _ in range(3):
            A.append(p, sample_record())
        recs = A.load(p)
        self.assertEqual(len(recs), 3)
        # An external head is REQUIRED for a meaningful verdict now: a prefix
        # of a valid chain is a valid chain, so tail truncation is undetectable
        # without something carried off-box (WC-RT-54).
        self.assertEqual(A.verify_chain(recs, expect_head=A.head(recs),
                                        expect_count=len(recs)), [])
        self.assertIn("no external head", "\n".join(A.verify_chain(recs)))

    def test_removed_record_breaks_the_chain(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "ledger.jsonl")
        for _ in range(3):
            A.append(p, sample_record())
        recs = A.load(p)
        del recs[1]                      # someone deletes an inconvenient entry
        problems = A.verify_chain(recs)
        self.assertTrue(any("broken chain" in x for x in problems))

    def test_reordered_records_break_the_chain(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "ledger.jsonl")
        for _ in range(3):
            A.append(p, sample_record())
        recs = A.load(p)
        recs[0], recs[1] = recs[1], recs[0]
        self.assertTrue(A.verify_chain(recs))

    def test_csv_export(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "ledger.jsonl")
        A.append(p, sample_record())
        out = A.export_csv(A.load(p), os.path.join(d, "out.csv"))
        with open(out) as f:
            text = f.read()
        self.assertIn("PROP-1", text)
        self.assertIn("journal_digest", text)


class TestWatchtowerLogic(unittest.TestCase):
    """The watchtower's state machine, exercised without a node."""

    def setUp(self):
        from wallet.v2 import watchtower as W
        self.W = W
        self.cfg = {"label": "T", "vault_address": "kaspatest:v",
                    "staging_address": "kaspatest:s", "cold_address": "kaspatest:c",
                    "delay_blocks": 100,
                    "expected_destinations": [{"address": "kaspatest:d", "amount": 5}]}

    def _fake_ws(self, vault, staging, daa):
        W = self.W
        class FakeWs(object):
            pass
        ws = FakeWs()
        # monkeypatch the module's accessors for this call
        W.utxos_for = lambda _ws, addr: (vault if addr.endswith("v") else staging)
        W.virtual_daa = lambda _ws: daa
        return ws

    def test_detects_unvault_and_reports_window(self):
        W = self.W
        w = W.Watch(self.cfg)
        ws = self._fake_ws([{"amount": 10_000_000}], [], 1000)
        w.poll(ws)                                    # idle
        self.assertEqual(w.state, W.STATE_IDLE)
        ws = self._fake_ws([], [{"amount": 9_000_000, "blockDaaScore": 1001}], 1010)
        events = w.poll(ws)
        self.assertEqual(w.state, W.STATE_STAGED)
        joined = "\n".join(events)
        self.assertIn("UNVAULT DETECTED", joined)
        self.assertIn("1101", joined)                 # completes at 1001+100
        self.assertIn("VETO NOW", joined)

    def test_reports_settlement(self):
        W = self.W
        w = W.Watch(self.cfg)
        w.poll(self._fake_ws([], [{"amount": 9_000_000, "blockDaaScore": 1001}], 1010))
        events = w.poll(self._fake_ws([], [], 1200))
        self.assertEqual(w.state, W.STATE_SETTLED)
        self.assertIn("SETTLED", "\n".join(events))

    def test_dust_cannot_suppress_the_alarm(self):
        """WC-RT-50. The staging address is public. Anyone can pay it 1 sompi.
        That used to latch the tower into STATE_STAGED, so the real unvault
        arrived in silence and the treasury lost its only compromise signal."""
        W = self.W
        w = W.Watch(self.cfg)
        # attacker dust, long before any unvault
        events = w.poll(self._fake_ws([{"amount": 10_000_000}],
                                      [{"amount": 1, "blockDaaScore": 500}], 900))
        self.assertEqual(w.state, W.STATE_IDLE, "dust must not count as an unvault")
        self.assertIn("dust", "\n".join(events))
        # the real unvault must still alarm
        events = w.poll(self._fake_ws([], [{"amount": 1, "blockDaaScore": 500},
                                           {"amount": 9_000_000, "blockDaaScore": 1001}], 1010))
        self.assertEqual(w.state, W.STATE_STAGED)
        joined = "\n".join(events)
        self.assertIn("UNVAULT DETECTED", joined)
        # and the countdown must be measured from the REAL staging UTXO,
        # not from the attacker's older dust
        self.assertIn("1101", joined)

    def test_vault_drained_without_staging_is_the_loudest_alarm(self):
        """WC-RT-51. A vault emptied with nothing appearing in staging is the
        case where the money is already gone. It used to produce a lowercase
        note."""
        W = self.W
        w = W.Watch(self.cfg)
        w.poll(self._fake_ws([{"amount": 10_000_000}], [], 1000))
        events = w.poll(self._fake_ws([], [], 1010))
        joined = "\n".join(events)
        self.assertIn("UNEXPECTED", joined)
        self.assertIn("no veto window", joined.lower())

    def _rogue_unvault_tx(self):
        """A real staging redeem published by an unvault into a script the
        watch file does not name, with output 0 paying exactly that redeem."""
        from wallet.v2 import scripts as S
        cold = b"\x00\x00\xaa\x20" + b"\x77" * 32 + b"\x87"
        sp = S.StagingParams(
            destinations_digest=b"\x42" * 32, dest_count=1, delay_blocks=100,
            veto_hashes=[b"\x11" * 32] * 3, veto_m=2, cold_spk=cold,
            veto_max_fee=100_000_000)
        redeem = S.staging_script(sp)
        spk, _ = S.p2sh_spk(redeem)
        # The unvault witness shape, staging redeem at pushes[6].
        sig = S.unlock_vault_unvault(
            claim=b"\x01" * 32, control_index=0, control_digests=b"\x02" * 32,
            seal=b"\x03" * 64, valid_from_daa=1000, valid_until_daa=2000,
            context_digest=b"\x04" * 32, redeem=b"\x05" * 100,
            control_id=b"\x06" * 32, staging_redeem=redeem)
        return {"inputs": [{"previousOutpoint": {"transactionId": "aa" * 32, "index": 0},
                            "signatureScript": sig.hex()}],
                "outputs": [{"amount": 9_000_000,
                             "scriptPublicKey": {"version": 0, "scriptPublicKey": spk.hex()}}]}

    def test_rogue_unvault_is_an_unvault_with_a_veto_window(self):
        """WC-RT-74 (HIGH, red team S-3). The tower watched one honest staging
        address, so an unvault into a staging script it had never been shown
        was reported as "not an unvault, no veto window": the wrong diagnosis
        at the one moment the treasury needs the right one, and it told the
        operator not to veto. The spender's own witness carries the staging
        redeem, so detection does not need the staging address in advance."""
        W = self.W
        cfg = dict(self.cfg, vault_address="kaspatest:rogue-v",
                   tiers=[{"max_amount": 5_000_000_000, "k": 2, "delay_blocks": 100}])
        w = W.Watch(cfg)
        vault_utxo = {"amount": 10_000_000,
                      "utxoEntry": {"amount": 10_000_000, "blockDaaScore": 1000,
                                    "outpoint": {"transactionId": "aa" * 32, "index": 0}}}
        w.poll(self._fake_ws([vault_utxo], [], 1000))
        self.assertEqual(w.vault_outpoint, ("aa" * 32, 0))
        tx = self._rogue_unvault_tx()
        self.addCleanup(setattr, W, "spending_tx", W.spending_tx)
        W.spending_tx = lambda _ws, _op, _addr, _since: tx
        events = w.poll(self._fake_ws([], [], 1010))
        joined = "\n".join(events)
        self.assertIn("UNVAULT DETECTED (WC-RT-74)", joined)
        self.assertIn("VETO NOW", joined)
        self.assertNotIn("no veto window", joined.lower())
        self.assertEqual(w.state, W.STATE_STAGED)
        # The staging address it reports is the one the redeem actually pays.
        from wallet.v2 import scripts as S
        _, rh = S.p2sh_spk(S.staging_script(S.StagingParams(
            destinations_digest=b"\x42" * 32, dest_count=1, delay_blocks=100,
            veto_hashes=[b"\x11" * 32] * 3, veto_m=2,
            cold_spk=b"\x00\x00\xaa\x20" + b"\x77" * 32 + b"\x87",
            veto_max_fee=100_000_000)))
        from wallet import kaspa_address
        self.assertIn(kaspa_address.encode_p2sh_address(rh, "testnet"), joined)

    def test_redeem_that_output0_does_not_pay_is_refused(self):
        """A witness that publishes one redeem while output 0 pays another
        must not be believed: the report would name a staging address the
        money is not at."""
        W = self.W
        from wallet.v2 import scripts as S
        tx = self._rogue_unvault_tx()
        other, _ = S.p2sh_spk(b"\xaa" * 200)
        tx["outputs"][0]["scriptPublicKey"]["scriptPublicKey"] = other.hex()
        with self.assertRaises(ValueError):
            W.staging_from_unvault(tx, ("aa" * 32, 0))

    def test_a_spend_that_reveals_no_staging_still_shouts(self):
        """A Path B recovery or a direct spend publishes no staging redeem.
        That is still WC-RT-51: no veto window, and the loudest alarm."""
        W = self.W
        cfg = dict(self.cfg, vault_address="kaspatest:pathb-v")
        w = W.Watch(cfg)
        vault_utxo = {"amount": 10_000_000,
                      "utxoEntry": {"amount": 10_000_000, "blockDaaScore": 1000,
                                    "outpoint": {"transactionId": "aa" * 32, "index": 0}}}
        w.poll(self._fake_ws([vault_utxo], [], 1000))
        self.addCleanup(setattr, W, "spending_tx", W.spending_tx)
        W.spending_tx = lambda _ws, _op, _addr, _since: {
            "inputs": [{"previousOutpoint": {"transactionId": "aa" * 32, "index": 0},
                        "signatureScript": "51"}],
            "outputs": [{"amount": 9_000_000}]}
        events = w.poll(self._fake_ws([], [], 1010))
        joined = "\n".join(events)
        self.assertIn("UNEXPECTED", joined)
        self.assertIn("no veto window", joined.lower())



class TestAuditTruncation(unittest.TestCase):
    """WC-RT-54. The docstring claimed "a removed or reordered record is
    detectable". For the most valuable record to remove, the latest one, that
    was false."""

    def _chain(self, n):
        recs, prev = [], A.GENESIS_PREV
        for i in range(n):
            r = sample_record()
            r["proposal_id"] = "P-%d" % i
            r["prev_record_digest"] = prev
            r["record_digest"] = A.record_digest(r)
            prev = r["record_digest"]
            recs.append(r)
        return recs

    def test_truncation_is_invisible_without_an_external_head(self):
        recs = self._chain(4)
        chain_problems = [p for p in A.verify_chain(recs[:2]) if "NOTE" not in p]
        self.assertEqual(chain_problems, [], "a prefix is internally consistent")

    def test_truncation_is_caught_with_an_external_head(self):
        recs = self._chain(4)
        problems = A.verify_chain(recs[:2], expect_head=A.head(recs),
                                  expect_count=len(recs))
        self.assertTrue(any("truncated" in p for p in problems), problems)
        self.assertTrue(any("tail has been removed" in p for p in problems), problems)

    def test_head_is_stable(self):
        recs = self._chain(3)
        self.assertEqual(A.head(recs), recs[-1]["record_digest"])
        self.assertEqual(A.head([]), A.GENESIS_PREV)


class TestAuditRecordClaims(unittest.TestCase):
    """WC-RT-53. The record's own claims must be checked, or it is a log."""

    def test_negative_signer_index_is_refused(self):
        r = sample_record()
        r["authorization"]["signers"][0]["index"] = -1
        r["record_digest"] = A.record_digest(r)
        self.assertTrue(any("outside the policy" in p for p in A.verify_record(r)))

    def test_restated_ladder_is_refused(self):
        r = sample_record()
        r["policy"]["tiers"][0][1] = 1          # drop the tier's K
        r["record_digest"] = A.record_digest(r)
        self.assertTrue(any("policy hash" in p for p in A.verify_record(r)))

    def test_missing_tier_no_longer_means_a_free_pass(self):
        r = sample_record()
        del r["authorization"]["tier_applied"]["required_k"]
        r["record_digest"] = A.record_digest(r)
        self.assertTrue(any("no tier recorded" in p for p in A.verify_record(r)))

    def test_signature_attributed_to_the_wrong_key_is_refused(self):
        r = sample_record()
        others = [h for h in r["policy"]["pk_hashes"]
                  if h != r["authorization"]["signers"][0]["pk_hash"]]
        r["authorization"]["signers"][0]["pk_hash"] = others[-1]
        r["record_digest"] = A.record_digest(r)
        self.assertTrue(any("attributed to a key" in p for p in A.verify_record(r)))


if __name__ == "__main__":
    unittest.main()
