#!/usr/bin/env python3
"""F2: a fresh clone could not create a vault before its first proof.

`pq vault new` takes the policy hash and the guest image id from the prover's
policy mode, but the control id only from a proof export, which a fresh clone
does not have. The command it named instead,
`cargo run --release --bin prove_vault_tn10`, stops at once: it needs the
outpoint and outputs of a spend (PQ_TXID and the rest).

The prover and the node are stubbed here. Every value is test-only.

Copyright (c) 2026 KiiLabs.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import tempfile
import unittest
from unittest import mock

from wallet import cli
from wallet import pqvault as pv
from wallet.kaspa_address import encode_p2sh_address

MEASURED = "7a8f24092c34ed3eb81b3d0a0b796c588c615d3488ef9e61c21dbd1e4b83ea6e"


def lock_file(version):
    return ('[[package]]\nname = "risc0-circuit-recursion"\nversion = "%s"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n' % version)


class FreshProver(object):
    def setUp(self):
        self.prover = tempfile.mkdtemp()
        p = mock.patch.object(cli, "PROVER", self.prover)
        p.start()
        self.addCleanup(p.stop)

    def circuit(self, version):
        with open(os.path.join(self.prover, "Cargo.lock"), "w") as f:
            f.write(lock_file(version))

    def control_id(self):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                return cli.control_id_from_exports(), err.getvalue()
            except SystemExit:
                return None, err.getvalue()


class TestControlIdWithoutAProof(FreshProver, unittest.TestCase):
    def test_the_pinned_circuit_gives_the_measured_id(self):
        self.circuit("4.0.4")
        self.assertEqual(self.control_id()[0], MEASURED)

    def test_proof_exports_still_win(self):
        self.circuit("4.0.4")
        export = os.path.join(self.prover, "proof-export", "test-only")
        os.makedirs(export)
        with open(os.path.join(export, "control_id.hex"), "w") as f:
            f.write("ab" * 32)
        self.assertEqual(self.control_id()[0], "ab" * 32)

    def test_another_circuit_says_exactly_what_to_run(self):
        self.circuit("9.9.9-test-only")
        got, err = self.control_id()
        self.assertIsNone(got)
        self.assertIn("9.9.9-test-only", err)
        self.assertIn("cargo run --release --bin prove_vault_tn10", err)
        env = dict(re.findall(r"\b(PQ_[A-Z0-9_]+)=(\S+)", err))
        for name in ("PQ_TXID", "PQ_INDEX", "PQ_AMOUNT", "PQ_OUT0", "PQ_OUT1", "PQ_EXPORT",
                     "PQ_KEYDIR"):
            self.assertIn(name, env)
        self.assertNotEqual(env["PQ_KEYDIR"], "keys/tn10-vault")   # not the vault's keys
        outs = [int(env[k].split(":")[2]) for k in ("PQ_OUT0", "PQ_OUT1")]
        self.assertLess(sum(outs), int(env["PQ_AMOUNT"]))         # the prover's own rule
        for k in ("PQ_OUT0", "PQ_OUT1"):
            ver, script, _ = env[k].split(":")
            bytes.fromhex(script)
        self.assertEqual(len(bytes.fromhex(env["PQ_TXID"])), 32)

    def test_no_prover_lock_file_says_what_to_run(self):
        got, err = self.control_id()
        self.assertIsNone(got)
        self.assertIn("PQ_TXID", err)


class TestVaultNewOnAFreshClone(FreshProver, unittest.TestCase):
    def test_a_vault_is_pinned_before_any_proof(self):
        self.circuit("4.0.4")
        keys = tempfile.mkdtemp()
        pk = sorted(hashlib.sha256(b"test-only policy key %d" % i).digest() for i in range(3))
        os.makedirs(os.path.join(self.prover, "keys", "tn10-vault"))
        with open(os.path.join(self.prover, "keys", "tn10-vault", "pk_hashes.json"), "w") as f:
            json.dump([h.hex() for h in pk], f)
        tail = ["policy_hash    = %s" % pv.policy_hash(2, 3, pk).hex(),
                "guest image id = %s" % ("22" * 32)]
        funding = encode_p2sh_address(b"\x11" * 32, "testnet")
        with mock.patch.object(cli, "KEYS", keys), \
                mock.patch.object(cli, "run", return_value=tail), \
                mock.patch.object(cli, "node"), \
                mock.patch.object(cli, "_rpc", return_value={"virtualDaaScore": "1000"}), \
                mock.patch.object(cli, "funding_wallet", return_value=(None, None, funding)), \
                contextlib.redirect_stdout(io.StringIO()):
            cli.cmd_vault_new(cli.ns(name="test-only-f2", recovery_blocks=500_000,
                                     v2=False, recovery_to=None,
                                     allow_bare_key_recovery=False))
        with open(os.path.join(keys, "test-only-f2.testnet-only.json")) as f:
            d = json.load(f)
        self.assertEqual(d["control_id_hex"], MEASURED)
        self.assertEqual(d["script_variant"], "control_id_in_witness")


if __name__ == "__main__":
    unittest.main()
