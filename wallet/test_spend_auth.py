#!/usr/bin/env python3
"""Tests: device auth on spend paths, velocity in gate, pins checksum auto-load."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from wallet.auth import AuthToken
from wallet.biometric import DeviceSession
from wallet.gate import GateRefuse, run_gate
from wallet.kaspa_address import encode_p2sh_address
from wallet.kcc20 import OWNER_P2SH, TokenTemplate
from wallet.network import Policy
from wallet.pins import PinRefuse, TemplatePins
from wallet.pqvault import VaultParams
from wallet.token_spend import build_final_token_spend, require_device_if_policy, script_hash_owner_from_params


def params():
    return VaultParams(
        scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
        control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
        recovery_lock_time=500_000_000, token_spend=True)


def sample_build():
    th = b"\xaa" * 32
    t = TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final", template_hash=th)
    pins = TemplatePins()
    pins.pin("final", "tok", th.hex(), 6, 4)
    p = params()
    owner = script_hash_owner_from_params(p)
    tin = t.token_spk_final(5, owner, OWNER_P2SH)
    return build_final_token_spend(
        t, p, tin, 5, b"\x01" * 32, b"\x02" * 32, 5,
        vault_utxo={"txid": "22" * 32, "index": 0, "amount": 300_000_000},
        token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
        fee_sompi=60_000_000, pins=pins)


class TestV1SpendIsGated(unittest.TestCase):
    """AUD-39 (MEDIUM). `pq vault spend` was the one spend path that skipped
    the hardening the token path got: no review hash, no gate, no device
    session, no velocity cap. It proved and broadcast straight through. The
    builder now emits the bound review, so the gate can run on it, and the
    CLI runs the gate before it submits."""

    def _export(self, d):
        import struct
        from wallet import pqvault as pv
        for name, blob in [
                ("image", b"\x44" * 32),
                ("control_id", b"\x55" * 32),
                ("claim", b"\x01" * 32),
                ("control_index", struct.pack("<I", 0)),
                ("control_digests", b"\x02" * 32),
                ("seal", b"\x03" * 64),
        ]:
            with open(os.path.join(d, name + ".hex"), "w") as f:
                f.write(blob.hex())
        return d

    def test_v1_spend_meta_carries_the_bound_review(self):
        """Without these fields the gate refuses anything that is not a token
        spend, which is exactly what made the v1 path a bypass: it was not
        that the gate said yes, it was never asked."""
        from wallet.tn10 import build_spend as bs
        with tempfile.TemporaryDirectory() as td:
            self._export(td)
            p = params()
            ctx = {
                "txid_hex": "22" * 32, "outpoint_index": 0,
                "input_amount": 5_000_000_000,
                "out0_ver": 0, "out0_script_hex": "aa" + "11" * 33 + "87",
                "out0_amt": 3_000_000_000,
                "out1_ver": 0, "out1_script_hex": "aa" + "22" * 33 + "87",
                "out1_amt": 1_900_000_000,
            }
            _tx, meta = bs.build_spend_tx(
                td, p, ctx, compute_budget=10,
                vault_address="kaspatest:pqexample", network="testnet")
        for field in ("message_to_sign", "review_text", "review_digest",
                      "journal_preimage", "journal_digest"):
            self.assertIn(field, meta, "v1 spend meta must carry %s" % field)
        self.assertIn("pq spend review v1", meta["review_text"])
        self.assertIn("kaspatest:pqexample", meta["review_text"])

    def test_the_v1_meta_actually_passes_the_gate(self):
        """The binding has to be usable, not just present."""
        from wallet.tn10 import build_spend as bs
        from wallet.broadcast import tx_binding_digest
        from wallet.token_spend import require_ready_to_prove
        with tempfile.TemporaryDirectory() as td:
            self._export(td)
            p = params()
            ctx = {
                "txid_hex": "22" * 32, "outpoint_index": 0,
                "input_amount": 5_000_000_000,
                "out0_ver": 0, "out0_script_hex": "aa" + "11" * 33 + "87",
                "out0_amt": 3_000_000_000,
                "out1_ver": 0, "out1_script_hex": "aa" + "22" * 33 + "87",
                "out1_amt": 1_900_000_000,
            }
            tx, meta = bs.build_spend_tx(
                td, p, ctx, compute_budget=10,
                vault_address="kaspatest:pqexample", network="testnet")
        # The review check the gate runs must pass on this meta.
        require_ready_to_prove(meta)
        # And the gate itself must not refuse it for missing review binding.
        res = run_gate(tx=tx, meta=meta, policy=Policy({"network": "testnet-10", "max_vault_spend_sompi": 10_000_000_000}),
                       network="testnet-10", expected_binding=tx_binding_digest(tx),
                       amount_sompi=5_000_000_000, kind="vault")
        self.assertTrue(all(c["ok"] for c in res["checks"]), res["checks"])


def utc(hour, minute=0):
    return time.struct_time((2026, 12, 7, hour, minute, 0, 0, 341, 0))


class StubbedV1Spend(object):
    """`pq vault spend` with the node, the prover and the proof check stubbed.
    The command, the transaction builder and the gate are the real ones. The
    UTC clock the policy hours are read from is `self.clock`."""

    ADDRESS = encode_p2sh_address(b"\x11" * 32, "testnet")

    def setUp(self):
        from wallet import biometric as B
        from wallet import cli
        self.cli = cli
        prover = tempfile.mkdtemp()
        export = os.path.join(prover, "proof-export", "pq-t")
        os.makedirs(export)
        TestV1SpendIsGated._export(self, export)
        ctx = {
            "txid_hex": "22" * 32, "outpoint_index": 0,
            "input_amount": 300_000_000,
            "out0_ver": 0, "out0_script_hex": "aa" + "11" * 33 + "87",
            "out0_amt": 100_000_000,
            "out1_ver": 0, "out1_script_hex": "aa" + "22" * 33 + "87",
            "out1_amt": 100_000_000,
        }
        utxo = {"txid": b"\x22" * 32, "index": 0, "amount": 300_000_000}
        self.clock = utc(12)
        real_gmtime = time.gmtime
        self.prover = mock.Mock()
        self.submit = mock.Mock(return_value={"transactionId": "00" * 32})
        stubs = [
            mock.patch.object(B, "SESSION_DIR", tempfile.mkdtemp()),  # no session
            mock.patch.object(B, "session_key",                     # never the Keychain
                              lambda key=os.path.join(tempfile.mkdtemp(), "session.key"):
                              B.FileKey(key)),
            mock.patch.object(cli, "PROVER", prover),
            mock.patch.object(cli, "find_vault",
                              return_value=("t", "unused", {"address": "kaspatest:pqexample"})),
            mock.patch.object(cli, "funding_wallet",
                              return_value=(None, None, self.ADDRESS)),
            mock.patch.object(cli, "node"),
            mock.patch.object(cli, "fetch_utxos", return_value=[utxo]),
            mock.patch.object(cli, "run", self.prover),
            mock.patch.object(cli.vpm, "verify"),
            mock.patch.object(cli, "_rpc", self.submit),
            mock.patch("wallet.tn10.build_spend.build_vault_params_from_descriptor",
                       return_value=(params(), ctx)),
            mock.patch.dict(os.environ),
            mock.patch("time.gmtime",
                       lambda *a: real_gmtime(*a) if a else self.clock),
        ]
        for s in stubs:
            s.start()
            self.addCleanup(s.stop)
        os.environ.pop("PQ_POLICY", None)
        os.environ.pop("PQ_AUTH", None)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tempfile.mkdtemp())            # anywhere but the repository

    def spend(self):
        """Run the command; return what it printed to stderr when it refused."""
        args = self.cli.ns(name="t", to=self.ADDRESS, change=None,
                           amount="1", fee="1", yes=True)
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                self.cli.cmd_vault_spend(args)
            except SystemExit:
                pass
        return err.getvalue()


class TestV1SpendPolicyDoesNotDependOnTheDirectory(StubbedV1Spend, unittest.TestCase):
    """`pq vault spend` looked for the shipped policy under the working
    directory and, not finding it, gated the spend with an empty one: no
    device session and no velocity limit. The gate then passed."""

    def test_the_shipped_policy_applies_from_any_directory(self):
        err = self.spend()
        self.assertIn("AUTH_DEVICE", err)
        self.submit.assert_not_called()

    def test_a_named_policy_that_is_missing_refuses_before_proving(self):
        os.environ["PQ_POLICY"] = os.path.join(tempfile.mkdtemp(), "typo.json")
        err = self.spend()
        self.assertIn("no spend policy", err)
        self.prover.assert_not_called()
        self.submit.assert_not_called()


class TestDeviceAuthOnSpend(unittest.TestCase):
    def setUp(self):
        # Every default session path, `DeviceSession()` and `lock()` included,
        # points at a throwaway folder for the whole of each test.
        from wallet import biometric as B
        patch = mock.patch.object(B, "SESSION_DIR", tempfile.mkdtemp())
        patch.start()
        self.addCleanup(patch.stop)
        # Sessions are signed with a throwaway key file, never the Keychain.
        key = os.path.join(tempfile.mkdtemp(), "session.key")
        patch = mock.patch.object(B, "session_key", lambda: B.FileKey(key))
        patch.start()
        self.addCleanup(patch.stop)

    def test_policy_requires_session(self):
        pol = Policy({"require_device_auth": True, "min_auth_level": "none"})
        td = tempfile.mkdtemp()
        # no session -> refuse
        from wallet import biometric as B
        old = B.SESSION_DIR
        try:
            B.SESSION_DIR = td
            s = DeviceSession(path=os.path.join(td, "session.json"))
            # current without unlock
            with self.assertRaises(Exception):
                require_device_if_policy(pol)
            os.environ["PQ_AUTH"] = "none"
            s.unlock(level="pin", ttl_seconds=300, pin="9999")
            # DeviceSession uses default path in require_device_if_policy
            # so patch by unlocking default path too
            s2 = DeviceSession()
            s2.unlock(level="pin", ttl_seconds=300, pin="9999")
            rec = require_device_if_policy(pol)
            self.assertIsNotNone(rec)
        finally:
            B.SESSION_DIR = old
            os.environ.pop("PQ_AUTH", None)
            try:
                DeviceSession().lock()
            except Exception:
                pass

    def test_gate_refuses_without_session(self):
        pol = Policy({"require_device_auth": True, "min_auth_level": "pin",
                      "network": "testnet-10"})
        # lock any existing session
        DeviceSession().lock()
        with self.assertRaises(GateRefuse):
            run_gate(tx={"version": 1, "inputs": [], "outputs": []},
                     meta={}, policy=pol, network="testnet-10")


class TestOperatorSessionIsLeftAlone(unittest.TestCase):
    """`DeviceSession()` with no path is the operator's real session. The
    device-auth tests used to delete it, so running the suite logged the
    operator out in the middle of whatever they were proving."""

    def test_device_auth_tests_do_not_touch_a_session_under_home(self):
        home = tempfile.mkdtemp()
        sessions = os.path.join(home, ".kaspa-pq-wallet", "sessions")
        os.makedirs(sessions)
        theirs = os.path.join(sessions, "session.json")
        body = '{"opened_by": "the operator"}\n'
        with open(theirs, "w") as f:
            f.write(body)
        os.chmod(theirs, 0o600)
        env = dict(os.environ, HOME=home, USERPROFILE=home)
        env.pop("PQ_AUTH", None)
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        p = subprocess.run(
            [sys.executable, "-m", "unittest",
             "wallet.test_spend_auth.TestDeviceAuthOnSpend"],
            cwd=root, env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(os.path.exists(theirs), "the suite deleted the session")
        with open(theirs) as f:
            self.assertEqual(f.read(), body, "the suite overwrote the session")


class OwnPolicy(StubbedV1Spend):
    def use_policy(self, **over):
        """A policy of our own in a folder of its own, with no device session
        asked for, so that a stubbed spend goes all the way to the node."""
        folder = tempfile.mkdtemp()
        data = {"network": "testnet-10", "require_device_auth": False,
                "require_velocity": True, "velocity_max_events": 1,
                "velocity_log": "velocity.jsonl"}
        data.update(over)
        path = os.path.join(folder, "policy.json")
        with open(path, "w") as f:
            json.dump(data, f)
        os.environ["PQ_POLICY"] = path
        return folder

    def counted(self, folder):
        path = os.path.join(folder, "velocity.jsonl")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return [json.loads(line) for line in f if line.strip()]


class TestVelocityAccumulates(OwnPolicy, unittest.TestCase):
    """Nothing recorded a spend, so the window the gate checked stayed empty."""

    def test_an_accepted_spend_is_counted_and_fills_the_window(self):
        folder = self.use_policy()
        self.assertEqual("", self.spend())
        self.assertEqual([("vault", 300_000_000, "00" * 32)],
                         [(r["kind"], r["amount"], r["txid"]) for r in self.counted(folder)])
        os.chdir(tempfile.mkdtemp())    # the window does not follow the operator
        self.assertIn("velocity", self.spend())
        self.assertEqual(self.submit.call_count, 1)

    def test_a_broadcast_the_node_rejects_is_not_counted(self):
        folder = self.use_policy()
        self.submit.side_effect = RuntimeError("submitTransaction error: rejected")
        with self.assertRaises(RuntimeError):
            self.spend()
        self.assertEqual([], self.counted(folder))

    def test_status_reports_the_window_the_spend_writes(self):
        self.use_policy(velocity_max_events=5)
        self.spend()
        os.chdir(tempfile.mkdtemp())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.cli.cmd_status_security(self.cli.ns())
        self.assertIn("velocity window      1 events", out.getvalue())

    def test_the_dashboard_reports_the_same_window(self):
        self.use_policy(velocity_max_events=5)
        self.spend()
        os.chdir(tempfile.mkdtemp())
        from wallet import tui
        self.assertEqual(tui.collect_state()["velocity"], 1)

    def test_the_token_runbook_reads_the_window_of_its_policy(self):
        from wallet.tn10 import token_runbook as rb
        from wallet.velocity import VelocityLog
        folder = self.use_policy(require_velocity=False, require_review_hash=False,
                                 velocity_max_events=2)
        for _ in range(2):
            VelocityLog(os.path.join(folder, "velocity.jsonl")).record("token", 1)
        spend = os.path.join(folder, "spend.json")
        with open(spend, "w") as f:
            json.dump({"tx": {"version": 1, "inputs": [], "outputs": []},
                       "meta": {"kas_in": 1}}, f)
        err = io.StringIO()
        with mock.patch.object(rb, "require_device_auth", return_value={"level": "pin"}), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
                self.assertRaises(SystemExit):
            rb.main(["submit", "--spend", spend, "--dry-run",
                     "--policy", os.environ["PQ_POLICY"]])
        self.assertIn("velocity", err.getvalue())

    def test_the_shipped_policy_counts_beside_itself(self):
        shipped = Policy.load(self.cli.VAULT_POLICY)
        self.assertEqual(shipped.velocity_path(),
                         os.path.join(os.path.dirname(self.cli.VAULT_POLICY), "velocity.jsonl"))


class TestSessionBeforeTheProof(OwnPolicy, unittest.TestCase):
    """X4: the device session was first looked at by the gate, after a proof
    of about 25 minutes. A missing or short session cost the whole proof."""

    def open_session(self, seconds_left):
        s = DeviceSession()                     # the throwaway SESSION_DIR
        now = time.time()
        rec = {"token": "test-only", "level": "pin", "ttl": 3600,
               "expires": now + seconds_left, "created": now,
               "machine": s._machine()}
        from wallet import biometric as B
        rec["mac"] = B._signature(rec, B.session_key().get(create=True))
        os.makedirs(os.path.dirname(s.path), exist_ok=True)
        with open(s.path, "w") as f:
            json.dump(rec, f)
        os.chmod(s.path, 0o600)

    def test_no_session_refuses_before_proving(self):
        self.assertIn("AUTH_DEVICE", self.spend())
        self.prover.assert_not_called()
        self.submit.assert_not_called()

    def test_a_session_that_would_end_during_the_proof_refuses_before_it(self):
        self.use_policy(require_device_auth=True)
        self.open_session(600)
        err = self.spend()
        self.assertIn("AUTH_DEVICE", err)
        self.assertIn("pq auth unlock", err)
        self.prover.assert_not_called()
        self.submit.assert_not_called()

    def test_a_session_long_enough_for_the_proof_is_sent(self):
        self.use_policy(require_device_auth=True)
        self.open_session(3600)
        self.assertEqual("", self.spend())
        self.assertEqual(self.prover.call_count, 1)
        self.assertEqual(self.submit.call_count, 1)


class TestAllowedHours(unittest.TestCase):
    """The policy's allowed UTC hours were read by no code."""

    def gate(self, windows, hour, minute=0):
        pol = Policy({"network": "testnet-10", "require_review_hash": False,
                      "windows": windows})
        with mock.patch("time.gmtime", return_value=utc(hour, minute)):
            return run_gate(tx=None, meta={}, policy=pol, network="testnet-10")

    def test_inside_the_window_passes(self):
        for hour, minute in ((7, 0), (12, 0), (19, 59)):
            res = self.gate({"allow_utc_hours": [7, 20]}, hour, minute)
            self.assertIn("utc_hours", [c["check"] for c in res["checks"]])

    def test_outside_the_window_is_refused(self):
        for hour, minute in ((0, 0), (6, 59), (20, 0), (21, 57)):
            with self.assertRaisesRegex(GateRefuse, "UTC_HOURS"):
                self.gate({"allow_utc_hours": [7, 20]}, hour, minute)

    def test_a_window_that_cannot_be_read_refuses(self):
        for bad in ([20, 7], [7, 7], [7], [7, 25], "07-20", ["7", "20"]):
            with self.assertRaisesRegex(GateRefuse, "UTC_HOURS", msg=repr(bad)):
                self.gate({"allow_utc_hours": bad}, 12)

    def test_a_policy_with_no_hours_has_no_rule(self):
        self.gate({}, 3)


class TestHoursOnSpend(OwnPolicy, unittest.TestCase):
    HOURS = {"allow_utc_hours": [7, 20]}

    def test_the_shipped_hours_refuse_before_proving(self):
        self.clock = utc(21, 57)
        self.assertIn("UTC_HOURS", self.spend())
        self.prover.assert_not_called()
        self.submit.assert_not_called()

    def test_a_proof_that_outlives_the_window_is_not_broadcast(self):
        folder = self.use_policy(windows=self.HOURS)
        self.clock = utc(19, 45)

        def prove(*a, **k):
            self.clock = utc(20, 12)
        self.prover.side_effect = prove
        self.assertIn("UTC_HOURS", self.spend())
        self.assertEqual(self.prover.call_count, 1)
        self.submit.assert_not_called()
        self.assertEqual([], self.counted(folder))


class TestVelocityInGate(unittest.TestCase):
    def test_velocity_blocks_third_spend(self):
        td = tempfile.mkdtemp()
        vpath = os.path.join(td, "v.jsonl")
        pol = Policy({
            "network": "testnet-10",
            "require_review_hash": False,
            "require_device_auth": False,
            "require_velocity": True,
            "velocity_log": vpath,
            "velocity_max_events": 1,
        })
        tx = {"version": 1, "inputs": [], "outputs": []}
        # first ok
        run_gate(tx=tx, meta={}, policy=pol, network="testnet-10",
                 amount_sompi=1, kind="vault")
        # second refused (window already has 1 event... check is >= max)
        # record one more via gate by passing amount; first call didn't record.
        # Velocity.check only checks; record separately:
        from wallet.velocity import VelocityLog
        VelocityLog(vpath).record("spend", 1)
        with self.assertRaises(GateRefuse):
            run_gate(tx=tx, meta={}, policy=pol, network="testnet-10",
                     amount_sompi=1, kind="vault")


class TestPinsAutoChecksum(unittest.TestCase):
    def test_mismatch_refused_on_load(self):
        td = tempfile.mkdtemp()
        pins_path = os.path.join(td, "pins.json")
        csum_path = os.path.join(td, "pins.sha256")
        pins = TemplatePins()
        pins.pin("final", "x", "ab" * 32, 1, 1)
        pins.save(pins_path, checksum_out=csum_path)
        # tamper
        with open(pins_path) as f:
            body = f.read()
        with open(pins_path, "w") as f:
            f.write(body.replace("ab" * 32, "cd" * 32))
        with self.assertRaises(PinRefuse):
            TemplatePins.load(pins_path)


class TestAuthTokenBind(unittest.TestCase):
    def test_message_binding(self):
        td = tempfile.mkdtemp()
        at = AuthToken(os.path.join(td, "a.jsonl"))
        msg = b"message_to_sign-bytes"
        rec = at.issue(msg, ttl_seconds=60)
        at.consume(rec["token"], msg)
        self.assertTrue(rec["token"])


if __name__ == "__main__":
    unittest.main()
