#!/usr/bin/env python3
"""Regression tests for security edge cases (EDGE hunt 2026-10-24)."""
from __future__ import annotations

import os
import tempfile
import unittest

from wallet.backup import BackupError, pack_backup, unpack_backup
from wallet.gate import GateRefuse, run_gate
from wallet.harden import HardenError, read_json_limited
from wallet.network import Policy
from wallet.pins import PinRefuse, TemplatePins
from wallet.review import ReviewMismatch, review_digest, verify_review
from wallet.velocity import VelocityLog, VelocityRefuse
from wallet.auth import AuthRefuse, AuthToken


def pol(**kw):
    base = {
        "network": "testnet-10",
        "require_device_auth": False,
        "require_velocity": False,
    }
    base.update(kw)
    return Policy(base)


class TestEdgeGate(unittest.TestCase):
    def test_empty_meta_refused_when_review_required(self):
        with self.assertRaises(GateRefuse):
            run_gate(tx=None, meta={}, policy=pol(require_review_hash=True),
                     network="testnet-10")

    def test_meta_without_message_refused(self):
        with self.assertRaises(GateRefuse):
            run_gate(tx=None, meta={"journal_preimage": "00"},
                     policy=pol(require_review_hash=True),
                     network="testnet-10")

    def test_review_can_be_disabled_explicitly(self):
        res = run_gate(tx=None, meta={}, policy=pol(require_review_hash=False),
                       network="testnet-10")
        self.assertTrue(res["ok"])


class TestEdgeVelocity(unittest.TestCase):
    def test_negative_amount_refused(self):
        v = VelocityLog(os.path.join(tempfile.mkdtemp(), "v.jsonl"))
        with self.assertRaises(VelocityRefuse):
            v.check(amount_sompi=-1)


class TestEdgeBackup(unittest.TestCase):
    def test_empty_password_refused(self):
        with self.assertRaises(BackupError):
            pack_backup({"a": 1}, "")
        with self.assertRaises(BackupError):
            pack_backup({"a": 1}, "   ")

    def test_short_password_refused(self):
        with self.assertRaises(BackupError):
            pack_backup({"a": 1}, "short")


class TestEdgePins(unittest.TestCase):
    def test_empty_hash_pin_refused(self):
        p = TemplatePins()
        with self.assertRaises(PinRefuse):
            p.pin("final", "x", "", 1, 1)

    def test_draft_not_allowed_by_default(self):
        p = TemplatePins()
        p.pin("draft", "d", "ab" * 32, 1, 1)
        with self.assertRaises(PinRefuse):
            p.require_pinned("draft", "ab" * 32)
        p.require_pinned("draft", "ab" * 32, allow_draft=True)


class TestEdgeHardenJson(unittest.TestCase):
    def test_deep_nest_refused(self):
        td = tempfile.mkdtemp()
        path = os.path.join(td, "j.json")
        with open(path, "w") as f:
            f.write("[" * 20000 + "]" * 20000)
        with self.assertRaises(HardenError):
            read_json_limited(path)

    def test_depth_limit_is_explicit(self):
        td = tempfile.mkdtemp()
        path = os.path.join(td, "j.json")
        with open(path, "w") as f:
            f.write("[" * 65 + "]" * 65)
        with self.assertRaises(HardenError):
            read_json_limited(path)
        with open(path, "w") as f:
            f.write("[" * 64 + "]" * 64)
        read_json_limited(path)

    def test_brackets_in_strings_not_counted(self):
        td = tempfile.mkdtemp()
        path = os.path.join(td, "j.json")
        with open(path, "w") as f:
            f.write('{"a": "' + "[" * 200 + '\\"", "b": [[1]]}')
        self.assertEqual(read_json_limited(path)["b"], [[1]])


class TestEdgeReview(unittest.TestCase):
    def test_short_digest_refused(self):
        with self.assertRaises(ReviewMismatch):
            verify_review(b"jp", "text", b"short")


class TestEdgeFee(unittest.TestCase):
    def test_zero_fee_refused(self):
        from wallet.token_spend import build_final_token_spend, TokenRefuse, script_hash_owner_from_params
        from wallet.kcc20 import OWNER_P2SH, TokenTemplate
        from wallet.pins import TemplatePins
        from wallet.pqvault import VaultParams
        th = b"\xaa" * 32
        tmpl = TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final", template_hash=th)
        pins = TemplatePins()
        pins.pin("final", "tok", th.hex(), 6, 4)
        vault = VaultParams(scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
                            control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
                            recovery_lock_time=500_000_000, token_spend=True)
        owner = script_hash_owner_from_params(vault)
        tin = tmpl.token_spk_final(5, owner, OWNER_P2SH)
        with self.assertRaises(TokenRefuse):
            build_final_token_spend(
                tmpl, vault, tin, 5, b"\x01" * 32, b"\x02" * 32, 5,
                vault_utxo={"txid": "22" * 32, "index": 0, "amount": 300_000_000},
                token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
                fee_sompi=0, pins=pins)


class TestEdgeAuth(unittest.TestCase):
    def test_empty_message_refused(self):
        t = AuthToken(os.path.join(tempfile.mkdtemp(), "a.jsonl"))
        with self.assertRaises(AuthRefuse):
            t.issue(b"", ttl_seconds=60)

    def test_store_mode_0600(self):
        path = os.path.join(tempfile.mkdtemp(), "a.jsonl")
        t = AuthToken(path)
        t.issue(b"msg", ttl_seconds=60)
        mode = os.stat(path).st_mode & 0o777
        self.assertLessEqual(mode, 0o600)


class TestAud23ReviewSpk(unittest.TestCase):
    def test_review_must_show_bound_spk(self):
        from wallet.token_spend import build_final_token_spend, require_ready_to_prove, script_hash_owner_from_params
        from wallet.kcc20 import OWNER_P2SH, TokenTemplate
        from wallet.pins import TemplatePins
        from wallet.pqvault import VaultParams
        th = b"\xaa" * 32
        tmpl = TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final", template_hash=th)
        pins = TemplatePins()
        pins.pin("final", "tok", "0x" + th.hex(), 6, 4)  # 0x prefix must normalize
        vault = VaultParams(scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
                            control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
                            recovery_lock_time=500_000_000, token_spend=True)
        owner = script_hash_owner_from_params(vault)
        tin = tmpl.token_spk_final(5, owner, OWNER_P2SH)
        tx, meta = build_final_token_spend(
            tmpl, vault, tin, 5, b"\x01" * 32, b"\x02" * 32, 5,
            vault_utxo={"txid": "22" * 32, "index": 0, "amount": 300_000_000},
            token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
            fee_sompi=60_000_000, pins=pins)
        require_ready_to_prove(meta)
        bad = dict(meta)
        bad["review_text"] = meta["review_text"].replace(meta["token_out_spk"], "ff" * 20)
        # review_digest no longer matches; either check is fine to refuse
        from wallet.review import review_digest
        bad["review_digest"] = review_digest(bad["review_text"]).hex()
        with self.assertRaises(Exception):
            require_ready_to_prove(bad)

    def test_pin_normalizes_0x_and_case(self):
        pins = TemplatePins()
        pins.pin("final", "x", "0x" + ("AB" * 32), 1, 1)
        pins.require_pinned("final", ("ab" * 32))


class TestGateBindingTx(unittest.TestCase):
    def test_expected_binding_requires_tx(self):
        from wallet.gate import GateRefuse
        with self.assertRaises(GateRefuse):
            run_gate(tx=None, meta={}, policy=pol(require_review_hash=False),
                     network="testnet-10", expected_binding="00" * 32)


class TestAud27SpkSerialization(unittest.TestCase):
    def test_journal_requires_version_prefixed_spk(self):
        from wallet.ma_journal import journal_preimage
        with self.assertRaises(ValueError):
            journal_preimage(b"\x01"*32, b"\x02"*32, 0, 5,
                             b"raw-script-not-versioned", b"out-raw",
                             b"\x03"*32, [(b"a", 1), (b"b", 2)])

    def test_python_host_field_order(self):
        """Host binding.rs preimage_ma field order must match Python."""
        from wallet.ma_journal import journal_preimage, spk_serialized
        from wallet.pqvault import sha256, scriptnum_encode
        tin = spk_serialized(b"IN")
        tout = spk_serialized(b"OUT")
        cov = b"\x03" * 32
        outs = [(spk_serialized(b"aa"), 1), (spk_serialized(b"bb"), 2)]
        pre = journal_preimage(b"\x01"*32, b"\x02"*32, 7, 99, tin, tout, cov, outs)
        od = sha256(sha256(spk_serialized(b"aa")) + sha256(scriptnum_encode(1))
                    + sha256(spk_serialized(b"bb")) + sha256(scriptnum_encode(2)))
        exp = (bytes([0x03]) + b"\x01"*32 + b"\x02"*32
               + sha256(scriptnum_encode(7)) + sha256(scriptnum_encode(99))
               + sha256(tin) + sha256(tout) + sha256(cov) + od)
        self.assertEqual(pre, exp)
        self.assertEqual(len(pre), 257)



class TestEdgeAmount(unittest.TestCase):
    """Review finding 3: KAS amounts parse exactly, never through a float."""

    def test_exact_values(self):
        from wallet import cli
        for text, sompi in (("5", 500_000_000), ("1.5", 150_000_000), ("0.29", 29_000_000),
                            ("0.00000001", 1), ("0", 0), ("150000000s", 150_000_000),
                            (" 2 ", 200_000_000), ("0.10000000000", 10_000_000),
                            ("20000000000.12345678", 2_000_000_000_012_345_678)):
            self.assertEqual(sompi, cli.amount(text), text)

    def test_refused_not_rounded(self):
        import contextlib
        import io
        from wallet import cli
        for text in ("nan", "inf", "-inf", "sNaN", "-1", "0.000000001", "1e-9", "abc", "",
                     "-5s", "5.5s", "s", "\uff11\uff12s"):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit, msg=text):
                cli.amount(text)
            self.assertIn("error:", err.getvalue(), text)


class TestEdgeChangeFold(unittest.TestCase):
    """Export run on testnet-10, 6 December 2026: change under the dust floor
    went to the fee with only a note under -y, 0.28 KAS on one `pq send` and
    0.13 KAS on one `pq vault fund`. Above 0.01 KAS it is now refused before
    signing unless --fold-change. The node and the key are stubbed."""

    ADDR = "kaspatest:qrcaey5exvc4jfazc37ae6m9ynr4mjwmgcl7txspcsnj9medg6f8yj4ldlma8"

    def setUp(self):
        from unittest import mock
        from wallet import cli
        self.cli = cli
        self.utxo = {"txid": b"\x22" * 32, "index": 0, "amount": 0, "is_coinbase": False,
                     "daa": 1, "spk_version": 0, "spk_script": b""}
        self.signed = mock.Mock(return_value=mock.Mock())
        rpc = mock.Mock(side_effect=lambda ws, method, params: (
            {"virtualDaaScore": "1000"} if method == "getBlockDagInfo"
            else {"transactionId": "00" * 32}))
        for p in (mock.patch.object(cli, "funding_wallet", return_value=(None, None, self.ADDR)),
                  mock.patch.object(cli, "node"),
                  mock.patch.object(cli, "_rpc", rpc),
                  mock.patch.object(cli, "fetch_utxos", lambda ws, addr: [self.utxo]),
                  mock.patch.object(cli, "build_signed", self.signed),
                  mock.patch.object(cli.sh, "to_rpc", return_value={}),
                  mock.patch.object(cli, "find_vault",
                                    return_value=("v", "unused", {"address": self.ADDR}))):
            p.start()
            self.addCleanup(p.stop)

    def run_cmd(self, cmd, have, amount, **kw):
        import argparse
        import contextlib
        import io
        self.utxo["amount"] = self.cli.amount(have)
        a = argparse.Namespace(to=self.ADDR, name="v", amount=amount, fee="0.01", yes=True, **kw)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cmd(a)
            except SystemExit:
                pass
        return out.getvalue(), err.getvalue()

    def fee_signed(self):
        return self.signed.call_args[0][4]

    def test_send_refuses_a_large_fold_before_signing(self):
        _, err = self.run_cmd(self.cli.cmd_send, "1.54", "1.25")
        self.signed.assert_not_called()
        self.assertIn("change of 0.28000000 KAS", err)
        self.assertIn("1.53000000 KAS", err)
        self.assertIn("--fold-change", err)

    def test_vault_fund_refuses_a_large_fold_before_signing(self):
        _, err = self.run_cmd(self.cli.cmd_vault_fund, "1.64", "1.5")
        self.signed.assert_not_called()
        self.assertIn("change of 0.13000000 KAS", err)

    def test_fold_change_pays_it_as_fee(self):
        out, _ = self.run_cmd(self.cli.cmd_send, "1.54", "1.25", fold_change=True)
        self.assertEqual(29_000_000, self.fee_signed())
        self.assertIn("folding 0.28000000 KAS", out)

    def test_a_fold_up_to_the_bound_goes_on(self):
        self.run_cmd(self.cli.cmd_send, "1.27", "1.25")
        self.assertEqual(2_000_000, self.fee_signed())

    def test_change_at_the_floor_is_kept(self):
        self.run_cmd(self.cli.cmd_send, "1.76", "1.25")
        self.assertEqual(1_000_000, self.fee_signed())
        self.assertEqual(50_000_000, self.signed.call_args[0][3][1][2])


if __name__ == "__main__":
    unittest.main()
