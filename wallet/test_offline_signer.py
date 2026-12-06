#!/usr/bin/env python3
"""HS-1: the v2 offline signer's request, and the CLI paths that keep seeds
off the networked machine.

The signer itself (`sign_proposal sign-v2`) is tested in Rust against the
real v2 guest (prover/host/tests/v2_offline.rs). These tests hold the
Python side to its part: the request is the prover's own environment plus
the key hashes, every value a string (the Rust reader refuses anything
else), and it never carries a veto seed or a recovery secret.

Copyright (c) 2026 KiiLabs.
"""
import json
import os
import tempfile
import unittest
from unittest import mock

from wallet import cli
from wallet import pqvault as pv
from wallet.v2 import binding as B
from wallet.v2 import tn10
from wallet.v2 import veto as V

SEEDS = [pv.sha256(b"test-only veto seed %d" % i) for i in range(3)]
RECOVERY = [pv.sha256(b"test-only recovery secret %d" % i) for i in range(3)]
TID = pv.sha256(b"test-only veto table id")
ROWS = V.rows_from_seeds(SEEDS, TID)
PK = sorted(pv.sha256(bytes([i])) for i in range(5))
COLD = pv.spk_to_bytes(0, bytes([0xAA, 0x20]) + b"\xc0" * 32 + bytes([0x87]))


def vault(**kw):
    d = {"policy_version": 3, "address": "kaspatest:test-only-vault",
         "tiers": "1000000000000:2:360,unbounded:3:4320",
         "policy_hash_hex": "ab" * 32, "pk_hashes_hex": [h.hex() for h in PK],
         "veto_seeds_hex": [s.hex() for s in SEEDS],
         "recovery_secrets_hex": [s.hex() for s in RECOVERY],
         "veto_n": 3, "veto_m": 2, "veto_table_id_hex": TID.hex(),
         "veto_root_hex": V.root(ROWS).hex(), "cold_spk_hex": COLD.hex(),
         "unvault_fee_cap": B.DEFAULT_UNVAULT_FEE_CAP,
         "staging_fee_cap": B.DEFAULT_STAGING_FEE_CAP}
    d.update(kw)
    return d


def proposal(k=7):
    return {"vault_outpoint": {"txid": "00" * 32, "index": 0}, "input_amount": 5,
            "staging_script_hex": "aa20" + "11" * 32 + "87", "staging_amount": 4,
            "valid_from": 1, "valid_until": 2, "proposal_id": "PROP-1", "memo": "m",
            "destinations": [["0000" + "20" + "cd" * 32 + "ac", 3]], "required_k": 2,
            "delay_blocks": 360, "staging_address": "kaspatest:test-only-staging",
            "veto_index": k, "veto_hashes_hex": [h.hex() for h in ROWS[k]],
            "veto_path_hex": [x.hex() for x in V.path(ROWS, k)]}


class TestSignRequest(unittest.TestCase):
    def test_request_is_the_prover_env_plus_the_key_hashes(self):
        v, p = vault(), proposal()
        req = tn10.sign_request(v, p)
        env = tn10.prover_env(v, p)
        self.assertEqual(set(req) - set(env), {"PQ_PK_HASHES"})
        self.assertEqual({k: req[k] for k in env}, env)
        self.assertEqual(req["PQ_PK_HASHES"].split(","), [h.hex() for h in PK])
        for k, val in req.items():
            self.assertIsInstance(val, str, k)

    def test_holds_no_veto_seed_and_no_recovery_secret(self):
        text = json.dumps(tn10.sign_request(vault(), proposal()))
        for secret in SEEDS + RECOVERY:
            self.assertNotIn(secret.hex(), text)

    def test_refuses_a_policy_the_signer_does_not_implement(self):
        old = {k: val for k, val in vault().items() if k != "policy_version"}
        self.assertFalse(tn10.is_v3(old))
        with self.assertRaises(ValueError):
            tn10.sign_request(old, proposal())


class TestCliKeepsSeedsOffline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.prop_path = os.path.join(self.tmp.name, "v-proposal.testnet-only.json")
        found = ("v", os.path.join(self.tmp.name, "v.testnet-only.json"), vault(),
                 self.prop_path, proposal())
        self.patches = [mock.patch.object(cli, "_v2_proposal", return_value=found)]
        for p in self.patches:
            p.start()
        # S3: the unvault answers to the spend policy; this one asks nothing
        policy = os.path.join(self.tmp.name, "policy.json")
        with open(policy, "w") as f:
            json.dump({"network": "testnet-10", "require_device_auth": False,
                       "require_velocity": False, "max_vault_spend_sompi": 10 ** 15}, f)
        p = mock.patch.dict(os.environ, {"PQ_POLICY": policy})
        p.start()
        self.patches.append(p)

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def unvault_env(self, sigs):
        seen = {}
        with mock.patch.object(cli, "run", side_effect=lambda cmd, **kw: seen.update(kw["env"])), \
                mock.patch.object(cli.v2, "require_open_window"), \
                mock.patch.object(cli.v2, "cmd_unvault"), mock.patch("builtins.print"):
            cli.cmd_vault_unvault(cli.ns(name="v", yes=True, sigs=sigs))
        return seen

    def test_unvault_with_signatures_names_no_keydir(self):
        env = self.unvault_env(["a.json", "b.json"])
        self.assertNotIn("PQ_KEYDIR", env)
        self.assertEqual(env["PQ_PK_HASHES"].split(","), [h.hex() for h in PK])
        self.assertEqual(env["PQ_SIGS"].split(","),
                         [os.path.abspath("a.json"), os.path.abspath("b.json")])

    def test_unvault_without_signatures_is_unchanged(self):
        env = self.unvault_env(None)
        self.assertEqual(env["PQ_KEYDIR"], cli.V2_KEYDIR)
        self.assertNotIn("PQ_SIGS", env)
        self.assertNotIn("PQ_PK_HASHES", env)

    def test_sign_request_command_writes_the_request_beside_the_proposal(self):
        with mock.patch("builtins.print"):
            cli.cmd_vault_sign_request(cli.ns(name="v", out=None))
        out = os.path.join(self.tmp.name, "v-proposal-sign-request.json")
        self.assertEqual(json.load(open(out)), tn10.sign_request(vault(), proposal()))


if __name__ == "__main__":
    unittest.main()
