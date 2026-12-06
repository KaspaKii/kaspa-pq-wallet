#!/usr/bin/env python3
"""Tests for the custody tool: writing a rebuilt v1 secret back (X9) and the
v2 vault's secrets (X10). Every secret here is a labelled test-only value.

    python3 -m unittest wallet.tn10.test_custody -v

Copyright (c) 2026 KiiLabs.
"""
import contextlib
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

from wallet import pqvault as pv
from wallet.tn10 import custody
from wallet.v2 import veto as V


def test_only(label):
    return hashlib.sha256(b"test-only " + label.encode()).digest()


def write_json(path, obj, mode=0o600):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)
    os.chmod(path, mode)


def read_json(path):
    with open(path) as f:
        return json.load(f)


def file_mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def run(*argv):
    """custody's command line; returns (exit, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(sys, "argv", ["custody"] + list(argv)), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            custody.main()
            code = 0
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
            err.write(str(e.code) if not isinstance(e.code, int) else "")
    return code, out.getvalue(), err.getvalue()


class Folder(object):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)

    def p(self, *name):
        return os.path.join(self.d, *name)


class TestV1RebuildWritesBack(Folder, unittest.TestCase):
    """X9: `custody rebuild` checked the rebuilt secret and dropped it, and no
    tool wrote it into a descriptor. `--into` does, 0600, and refuses to
    replace a different value."""

    SECRET = test_only("v1 recovery secret")

    def setUp(self):
        super().setUp()
        self.desc = {"WARNING": "TESTNET-10 ONLY.", "address": "kaspatest:test-only-v1",
                     "recovery_secret_hex": self.SECRET.hex(),
                     "recovery_hash_hex": pv.sha256(self.SECRET).hex(),
                     "recovery_lock_daa": 1}
        write_json(self.p("full.json"), self.desc)
        code, _, err = run("split", "--descriptor", self.p("full.json"),
                           "--m", "2", "--n", "3", "--out", self.p("shares"))
        self.assertEqual(code, 0, err)
        self.shares = [self.p("shares", "share-%d-of-3.json" % i) for i in (1, 3)]
        self.stripped = {k: v for k, v in self.desc.items() if k != "recovery_secret_hex"}

    def test_into_writes_the_secret_0600(self):
        write_json(self.p("restored.json"), self.stripped, mode=0o644)
        code, _, err = run("rebuild", "--shares", *self.shares, "--into", self.p("restored.json"))
        self.assertEqual(code, 0, err)
        self.assertEqual(read_json(self.p("restored.json")), self.desc)
        self.assertEqual(file_mode(self.p("restored.json")), 0o600)

    def test_into_refuses_a_different_value(self):
        other = dict(self.desc, recovery_secret_hex=test_only("another value").hex())
        write_json(self.p("other.json"), other)
        code, _, err = run("rebuild", "--shares", *self.shares, "--into", self.p("other.json"))
        self.assertNotEqual(code, 0)
        self.assertIn("different", err)
        self.assertEqual(read_json(self.p("other.json")), other)

    def test_into_the_same_value_changes_nothing(self):
        code, out, err = run("rebuild", "--shares", *self.shares, "--into", self.p("full.json"))
        self.assertEqual(code, 0, err)
        self.assertIn("unchanged", out)
        self.assertEqual(read_json(self.p("full.json")), self.desc)

    def test_into_another_vault_is_refused(self):
        theirs = dict(self.stripped, recovery_hash_hex=pv.sha256(test_only("x")).hex())
        write_json(self.p("theirs.json"), theirs)
        code, _, err = run("rebuild", "--shares", *self.shares, "--into", self.p("theirs.json"))
        self.assertNotEqual(code, 0)
        self.assertEqual(read_json(self.p("theirs.json")), theirs)

    def test_without_into_nothing_is_written(self):
        before = sorted(os.listdir(self.d))
        code, out, _ = run("rebuild", "--shares", *self.shares)
        self.assertEqual(code, 0)
        self.assertNotIn(self.SECRET.hex(), out)
        self.assertEqual(sorted(os.listdir(self.d)), before)


class TestVerifyTakesFilesOrAFolder(Folder, unittest.TestCase):
    """X12b: `custody verify --shares <files>` ended in NotADirectoryError,
    because verify read --shares as one folder. It takes the share files, as
    rebuild does, or one folder of them; anything else is one line and a
    non-zero exit."""

    SECRET = test_only("v1 recovery secret")

    def setUp(self):
        super().setUp()
        write_json(self.p("full.json"), {
            "WARNING": "TESTNET-10 ONLY.", "address": "kaspatest:test-only-v1",
            "recovery_secret_hex": self.SECRET.hex(),
            "recovery_hash_hex": pv.sha256(self.SECRET).hex(), "recovery_lock_daa": 1})
        code, _, err = run("split", "--descriptor", self.p("full.json"),
                           "--m", "2", "--n", "3", "--out", self.p("shares"))
        self.assertEqual(code, 0, err)

    def verify(self, *shares):
        return run("verify", "--descriptor", self.p("full.json"), "--shares", *shares)

    def share(self, i):
        return self.p("shares", "share-%d-of-3.json" % i)

    def test_x12b_share_files_verify(self):
        code, out, err = self.verify(self.share(1), self.share(3))
        self.assertEqual(code, 0, err)
        self.assertIn("shares present: 2 of 3", out)
        self.assertIn("every one of the 1 threshold subsets", out)

    def test_x12b_one_share_file_proves_nothing_in_one_line(self):
        code, _, err = self.verify(self.share(2))
        self.assertNotEqual(code, 0)
        self.assertIn("NOTHING", err)

    def test_x12b_a_folder_still_verifies(self):
        code, out, err = self.verify(self.p("shares"))
        self.assertEqual(code, 0, err)
        self.assertIn("shares present: 3 of 3", out)

    def test_x12b_anything_else_is_one_line(self):
        """As the operator runs it: its own process, so stderr is all of it."""
        import subprocess
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        os.makedirs(self.p("empty"))
        for shares, says in (((self.p("no-such-folder"),), "--shares"),
                             ((self.p("shares"), self.share(1)), "--shares"),
                             ((self.p("empty"),), "no share files")):
            r = subprocess.run([sys.executable, "-m", "wallet.tn10.custody", "verify",
                                "--descriptor", self.p("full.json"), "--shares"] + list(shares),
                               cwd=root, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, shares)
            self.assertIn(says, r.stderr, shares)
            self.assertEqual(r.stderr.strip().count("\n"), 0, "%s: %r" % (shares, r.stderr))

    def test_x12b_v2_holder_files_verify(self):
        write_json(self.p("v2.json"), v2_descriptor())
        code, _, err = run("split", "--descriptor", self.p("v2.json"), "--out", self.p("held"))
        self.assertEqual(code, 0, err)
        held = [self.p("held", f) for f in sorted(os.listdir(self.p("held")))]
        code, out, err = run("verify", "--descriptor", self.p("v2.json"), "--shares", *held)
        self.assertEqual(code, 0, err)
        self.assertIn("veto", out)


class TestDrillAfterARestore(Folder, unittest.TestCase):
    """Export run, 6 December 2026: `pq unbackup --out keys/restored/...` left
    a restored descriptor, which carries the vault's recovery hash, in a
    folder of the key folder. `pq drill` took restored/ (sorted before
    shares-e-v1/) for the share set and printed FAILED and a cut-off
    traceback."""

    SECRET = test_only("v1 recovery secret")
    NAME = "e-v1.testnet-only.json"

    def setUp(self):
        super().setUp()
        from wallet import cli
        self.cli = cli
        for p in (mock.patch.object(cli, "KEYS", self.d),
                  mock.patch.object(cli, "_drill_extras", lambda name, path, d, ok: ok)):
            p.start()
            self.addCleanup(p.stop)
        self.desc = {"WARNING": "TESTNET-10 ONLY.", "address": "kaspatest:test-only-v1",
                     "policy_hash_hex": test_only("policy").hex(),
                     "image_id_hex": test_only("image").hex(),
                     "control_id_hex": test_only("control").hex(),
                     "recovery_secret_hex": self.SECRET.hex(),
                     "recovery_hash_hex": pv.sha256(self.SECRET).hex(),
                     "recovery_lock_daa": 1}
        write_json(self.p(self.NAME), self.desc)
        os.makedirs(self.p("restored"))
        write_json(self.p("restored", self.NAME), self.desc)

    def split(self):
        code, _, err = run("split", "--descriptor", self.p("restored", self.NAME),
                           "--m", "2", "--n", "3", "--out", self.p("shares-e-v1"))
        self.assertEqual(code, 0, err)

    def share_line(self):
        """The drill's share-set line and the line after it."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.cli.drill_v1("e-v1", self.p(self.NAME), self.desc, 0)
        lines = out.getvalue().splitlines()
        i = next(i for i, x in enumerate(lines) if x.strip().startswith("share set"))
        return lines[i:i + 2]

    def test_a_restored_copy_is_not_a_share_set(self):
        self.assertEqual("", self.cli.shares_dir(self.desc))
        self.assertIn("NOT SPLIT", self.share_line()[0])

    def test_the_share_set_beside_a_restored_copy_verifies(self):
        self.split()
        self.assertEqual(self.p("shares-e-v1"), self.cli.shares_dir(self.desc))
        self.assertTrue(self.share_line()[0].endswith("share set rebuilds the secret ok"))

    def test_a_real_failure_is_one_clear_line(self):
        self.split()
        os.remove(self.p("shares-e-v1", "share-2-of-3.json"))
        bad = read_json(self.p("shares-e-v1", "share-3-of-3.json"))
        bad["share_hex"] = test_only("not this share").hex()
        write_json(self.p("shares-e-v1", "share-3-of-3.json"), bad)
        line, why = self.share_line()
        self.assertTrue(line.endswith("FAILED"))
        self.assertIn("failed to rebuild the secret", why)
        self.assertNotIn("Traceback", why)

    def test_custody_verify_of_a_restored_folder_is_one_line(self):
        import subprocess
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        r = subprocess.run([sys.executable, "-m", "wallet.tn10.custody", "verify",
                            "--descriptor", self.p(self.NAME), "--shares", self.p("restored")],
                           cwd=root, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not a share file", r.stderr)
        self.assertEqual(r.stderr.strip().count("\n"), 0, r.stderr)


def v2_descriptor(recovery_n=3, recovery_m=2, veto_n=3, veto_m=2):
    rec = [test_only("v2 recovery %d" % i) for i in range(recovery_n)]
    seeds = [test_only("v2 veto seed %d" % i) for i in range(veto_n)]
    table_id = test_only("v2 veto table")
    return {"WARNING": "TESTNET-10 ONLY.", "address": "kaspatest:test-only-v2",
            "policy_version": 3,
            "recovery_secrets_hex": [s.hex() for s in rec],
            "recovery_hashes_hex": [pv.sha256(s).hex() for s in rec],
            "recovery_m": recovery_m, "recovery_lock_daa": 1,
            "veto_seeds_hex": [s.hex() for s in seeds],
            "veto_n": veto_n, "veto_m": veto_m,
            "veto_table_id_hex": table_id.hex(),
            "veto_root_hex": V.root(V.rows_from_seeds(seeds, table_id)).hex()}


class V2Folder(Folder):
    def setUp(self):
        super().setUp()
        self.desc = v2_descriptor()
        write_json(self.p("v2.json"), self.desc)

    def split(self, *extra):
        return run("split", "--descriptor", self.p("v2.json"), "--out", self.p("held"), *extra)

    def held(self, name):
        return self.p("held", name)


class TestV2Split(V2Folder, unittest.TestCase):
    """X10: `pq vault new --v2` says to distribute the secrets, and custody
    split failed on a v2 descriptor with KeyError 'recovery_secret_hex'."""

    def test_one_file_per_holder_0600(self):
        code, _, err = self.split()
        self.assertEqual(code, 0, err)
        names = sorted(os.listdir(self.p("held")))
        self.assertEqual(names, ["recovery-%d-of-3.json" % i for i in (1, 2, 3)]
                         + ["veto-%d-of-3.json" % i for i in (1, 2, 3)])
        for name in names:
            self.assertEqual(file_mode(self.held(name)), 0o600)
        for i in range(3):
            r = read_json(self.held("recovery-%d-of-3.json" % (i + 1)))
            self.assertEqual((r["role"], r["index"]), ("recovery", i))
            self.assertEqual(r["secret_hex"], self.desc["recovery_secrets_hex"][i])
            text = json.dumps(r)
            for j, other in enumerate(self.desc["recovery_secrets_hex"] + self.desc["veto_seeds_hex"]):
                if other != r["secret_hex"]:
                    self.assertNotIn(other, text)
            v = read_json(self.held("veto-%d-of-3.json" % (i + 1)))
            self.assertEqual((v["role"], v["index"]), ("veto", i))
            self.assertEqual(v["secret_hex"], self.desc["veto_seeds_hex"][i])

    def test_thresholds_come_from_the_vault(self):
        code, _, err = self.split("--m", "3", "--n", "5")
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.p("held")) and os.listdir(self.p("held")))

    def test_an_inconsistent_descriptor_writes_nothing(self):
        bad = dict(self.desc)
        bad["recovery_secrets_hex"] = [test_only("wrong").hex()] + bad["recovery_secrets_hex"][1:]
        write_json(self.p("v2.json"), bad)
        code, _, _ = self.split()
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.p("held")) and os.listdir(self.p("held")))

    def test_a_second_split_into_the_same_folder_is_refused(self):
        self.assertEqual(self.split()[0], 0)
        code, _, err = self.split()
        self.assertNotEqual(code, 0)
        self.assertIn("refusing", err)


class TestV2Verify(V2Folder, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.split()[0], 0)

    def verify(self):
        return run("verify", "--descriptor", self.p("v2.json"), "--shares", self.p("held"))

    def test_the_full_set_verifies(self):
        code, out, err = self.verify()
        self.assertEqual(code, 0, err)
        self.assertIn("recovery", out)
        self.assertIn("veto", out)

    def test_threshold_recovery_secrets_verify_with_a_warning(self):
        os.remove(self.held("recovery-2-of-3.json"))
        code, out, err = self.verify()
        self.assertEqual(code, 0, err)
        self.assertIn("WARNING", out)

    def test_below_the_recovery_threshold_proves_nothing(self):
        for i in (1, 2):
            os.remove(self.held("recovery-%d-of-3.json" % i))
        code, _, err = self.verify()
        self.assertNotEqual(code, 0)
        self.assertIn("NOTHING", err)

    def test_veto_seeds_need_the_whole_set(self):
        os.remove(self.held("veto-1-of-3.json"))
        code, _, err = self.verify()
        self.assertNotEqual(code, 0)
        self.assertIn("veto", err)

    def test_an_altered_file_is_refused(self):
        r = read_json(self.held("recovery-1-of-3.json"))
        r["secret_hex"] = test_only("altered").hex()
        write_json(self.held("recovery-1-of-3.json"), r)
        code, _, _ = self.verify()
        self.assertNotEqual(code, 0)

    def test_an_edited_threshold_is_refused(self):
        r = read_json(self.held("recovery-1-of-3.json"))
        r["threshold_m"] = 1
        write_json(self.held("recovery-1-of-3.json"), r)
        code, _, _ = self.verify()
        self.assertNotEqual(code, 0)


class TestV2Restore(V2Folder, unittest.TestCase):
    """Writing distributed v2 secrets back into a descriptor, as `--into`
    writes a rebuilt v1 secret back (X9)."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.split()[0], 0)
        self.stripped = {k: v for k, v in self.desc.items()
                         if k not in ("recovery_secrets_hex", "veto_seeds_hex")}
        write_json(self.p("restored.json"), self.stripped, mode=0o644)

    def restore(self, *names):
        return run("rebuild", "--shares", *[self.held(n) for n in names],
                   "--into", self.p("restored.json"))

    def test_threshold_recovery_secrets_restore_and_recover(self):
        code, _, err = self.restore("recovery-1-of-3.json", "recovery-3-of-3.json")
        self.assertEqual(code, 0, err)
        d = read_json(self.p("restored.json"))
        want = self.desc["recovery_secrets_hex"]
        self.assertEqual(d["recovery_secrets_hex"], [want[0], None, want[2]])
        self.assertEqual(file_mode(self.p("restored.json")), 0o600)
        from wallet.v2 import tn10
        self.assertEqual(tn10.held_recovery_secrets(d),
                         {0: bytes.fromhex(want[0]), 2: bytes.fromhex(want[2])})

    def test_below_the_threshold_recover_says_what_to_run(self):
        from wallet.v2 import tn10
        self.assertEqual(self.restore("recovery-2-of-3.json")[0], 0)
        with self.assertRaisesRegex(SystemExit, "custody rebuild"):
            tn10.held_recovery_secrets(read_json(self.p("restored.json")))
        with self.assertRaisesRegex(SystemExit, "custody rebuild"):
            tn10.held_recovery_secrets(self.stripped)

    def test_the_whole_veto_set_restores(self):
        code, _, err = self.restore(*["veto-%d-of-3.json" % i for i in (1, 2, 3)])
        self.assertEqual(code, 0, err)
        self.assertEqual(read_json(self.p("restored.json"))["veto_seeds_hex"],
                         self.desc["veto_seeds_hex"])

    def test_part_of_the_veto_set_is_refused(self):
        code, _, err = self.restore("veto-1-of-3.json", "veto-2-of-3.json")
        self.assertNotEqual(code, 0)
        self.assertEqual(read_json(self.p("restored.json")), self.stripped)

    def test_a_different_value_is_refused(self):
        other = dict(self.stripped, recovery_secrets_hex=[
            test_only("different").hex(), None, None])
        write_json(self.p("restored.json"), other)
        code, _, err = self.restore("recovery-1-of-3.json", "recovery-2-of-3.json")
        self.assertNotEqual(code, 0)
        self.assertIn("different", err)
        self.assertEqual(read_json(self.p("restored.json")), other)

    def test_another_vault_is_refused(self):
        theirs = dict(self.stripped, address="kaspatest:test-only-someone-else")
        write_json(self.p("restored.json"), theirs)
        code, _, _ = self.restore("recovery-1-of-3.json", "recovery-2-of-3.json")
        self.assertNotEqual(code, 0)
        self.assertEqual(read_json(self.p("restored.json")), theirs)

    def test_v2_secrets_are_restored_not_combined(self):
        code, _, err = run("rebuild", "--shares", self.held("recovery-1-of-3.json"),
                           self.held("recovery-2-of-3.json"))
        self.assertNotEqual(code, 0)
        self.assertIn("--into", err)


if __name__ == "__main__":
    unittest.main()
