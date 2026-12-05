#!/usr/bin/env python3
"""WC-RT-66, WC-RT-67, WC-RT-70: staging and Path A shapes, and the v2 veto table.

  WC-RT-70  v1 Path A refuses a second input, so two authorizations for the
            same outputs cannot be merged
  WC-RT-66  the v2 staging VETO pays cold with a capped fee on one input, and
            COMPLETE takes one input
  WC-RT-67  each staging takes its own row of veto hashes from a table whose
            root, with veto N and M, a table id, cold and two fee caps, is in
            the policy hash the v2 guest recomputes; and the unvault publishes
            the staging script so a vetoer can act on a staging it was never
            shown (red team S-1)

Legacy shapes are pinned by golden digests taken from the scripts before this
change. The engine half is wallet/conformance/staging_bound_conformance.rs;
the guest half is the prover's test_v2_guest exerciser.

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import json
import os
import tempfile
import unittest

from wallet import pqvault as pv
from wallet.v2 import binding as B
from wallet.v2 import scripts as S
from wallet.v2 import veto as V

KAS = pv.SOMPI_PER_KAS
COLD = pv.spk_to_bytes(0, bytes([0xAA, 0x20]) + b"\xc0" * 32 + bytes([0x87]))
SEEDS = [pv.sha256(b"test-only veto seed %d" % i) for i in range(3)]
TID = pv.sha256(b"test-only veto table id")
ROWS = V.rows_from_seeds(SEEDS, TID)
ROOT = V.root(ROWS)
TIERS = [B.Tier(10_000 * KAS, 2, 360), B.Tier(B.UNBOUNDED, 5, 17280)]
PK = sorted(pv.sha256(bytes([i])) for i in range(5))
FEE = B.DEFAULT_STAGING_FEE_CAP


def policy(**kw):
    a = dict(veto_n=3, veto_m=2, table_id=TID, veto_root=ROOT, cold_spk=COLD,
             unvault_fee_cap=B.DEFAULT_UNVAULT_FEE_CAP, staging_fee_cap=FEE)
    a.update(kw)
    return B.StagingPolicy(**a)


def b2b(b):
    return hashlib.blake2b(b, digest_size=32).hexdigest()


def staging(hashes=None, bound=True):
    return S.StagingParams(b"\x11" * 32, 3, 360,
                           hashes or [pv.sha256(bytes([i])) for i in range(3)], 2, COLD,
                           veto_max_fee=FEE if bound else None)


class TestPathASingleInput(unittest.TestCase):
    def params(self, single):
        return pv.VaultParams(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32, b"\x33" * 32,
                              b"\x44" * 32, 470_000_000, single_input_path_a=single)

    def test_default_is_the_original_bytes(self):
        # the WC-RT-65 golden for this param set, unchanged
        self.assertEqual(b2b(pv.redeem_script(self.params(False))),
                         "b4837fe61866dbce5c5f19c306b6ddf7f829927ca54ab95d59e4c1672e570ef2")

    def test_flag_prefixes_path_a_with_the_input_count(self):
        on, off = pv.path_a_fragment(self.params(True)), pv.path_a_fragment(self.params(False))
        prefix = bytes([pv.OP_TX_INPUT_COUNT, 0x01, 0x01, pv.OP_NUMEQUALVERIFY])
        self.assertEqual(on, prefix + off)
        self.assertNotEqual(pv.vault_address(self.params(True)),
                            pv.vault_address(self.params(False)))

    def test_journal_and_probe_are_unchanged(self):
        # The guest, its journal and the reconstruction probe do not move, so
        # the v1 image id and every funded vault's Path A stay as they were.
        self.assertEqual(pv.journal_reconstruction_fragment(self.params(True)),
                         pv.journal_reconstruction_fragment(self.params(False)))

    def test_descriptor_and_proposal_carry_it(self):
        from wallet.tn10.vault_params import params_from
        from wallet.pipeline import proposal as P
        base = {"policy_hash_hex": "11" * 32, "image_id_hex": "22" * 32,
                "control_id_hex": "33" * 32, "recovery_hash_hex": "44" * 32,
                "recovery_lock_daa": 470_000_000, "script_variant": "control_id_in_witness"}
        self.assertFalse(params_from(dict(base)).single_input_path_a)
        self.assertTrue(params_from(dict(base, path_a_single_input=True)).single_input_path_a)
        keys = sorted(hashlib.sha256(bytes([i])).digest().hex() for i in range(3))
        prop = {"version": 1, "scheme": 1, "policy": {"k": 2, "n": 3, "pk_hashes": keys},
                "vault": {"image_id": "22" * 32, "control_id": "33" * 32,
                          "recovery_hash": "44" * 32, "recovery_lock_daa": 470_000_000,
                          "single_input": True},
                "spend": {"outpoint": {"txid": "00" * 32, "index": 0}, "input_amount": 10_000,
                          "outputs": [{"spk_version": 0, "spk_hex": "51", "amount": 4_000},
                                      {"spk_version": 0, "spk_hex": "52", "amount": 4_000}]}}
        self.assertTrue(P.to_params(P.validate(prop)).single_input_path_a)


class TestStagingShapes(unittest.TestCase):
    def test_legacy_shape_is_the_original_bytes(self):
        self.assertEqual(b2b(S.staging_script(staging(bound=False))),
                         "c6b8899164b0262aa7778ed076ac347580c07cf903957b4058f8091759921af8")

    def test_bound_complete_takes_one_input(self):
        s = S.staging_script(staging())
        self.assertEqual(s[:5], bytes([S.OP_IF, S.OP_TX_INPUT_COUNT, 0x01, 0x01,
                                       S.OP_NUMEQUALVERIFY]))

    def test_bound_veto_ends_in_the_output_binding(self):
        s = S.staging_script(staging())
        tail = pv.recovery_output_binding_fragment(COLD, FEE) + pv.push_number(1) + bytes([S.OP_ENDIF])
        self.assertTrue(s.endswith(tail))

    def test_only_the_two_changes(self):
        legacy, bound = S.staging_script(staging(bound=False)), S.staging_script(staging())
        # legacy VETO tail: count 1, output 0 spk == cold, then push(1) ENDIF
        legacy_veto_tail = (bytes([S.OP_TX_OUTPUT_COUNT]) + pv.push_number(1)
                            + bytes([S.OP_NUMEQUALVERIFY]) + pv.push_number(0)
                            + bytes([S.OP_TX_OUTPUT_SPK]) + pv.push_data(COLD)
                            + bytes([S.OP_EQUALVERIFY]))
        end = pv.push_number(1) + bytes([S.OP_ENDIF])
        self.assertTrue(legacy.endswith(legacy_veto_tail + end))
        rebuilt = (bound[:1] + bound[5:-len(pv.recovery_output_binding_fragment(COLD, FEE)) - len(end)]
                   + legacy_veto_tail + end)
        self.assertEqual(rebuilt, legacy)

    def test_witnesses_unchanged(self):
        r = S.staging_script(staging())
        self.assertEqual(S.unlock_staging_complete(r), bytes([pv.OP_1]) + pv.push_data(r))

    def test_bad_cap(self):
        with self.assertRaises(ValueError):
            S.StagingParams(b"\x11" * 32, 1, 1, [b"\x01" * 32], 1, COLD, veto_max_fee=0)


class TestVetoTable(unittest.TestCase):
    def test_every_row_verifies_at_its_own_index_only(self):
        for k in (0, 1, 2, 511, 512, 1022, 1023):
            p = V.path(ROWS, k)
            self.assertEqual(len(p), V.TABLE_DEPTH)
            self.assertTrue(V.verify(k, ROWS[k], p, ROOT))
            self.assertFalse(V.verify(k ^ 1, ROWS[k], p, ROOT))
            self.assertFalse(V.verify(k, ROWS[(k + 1) % V.TABLE_SIZE], p, ROOT))

    def test_rows_are_fresh(self):
        # A revealed secret for row k is no use at any other row.
        self.assertEqual(len({h for row in ROWS for h in row}), V.TABLE_SIZE * len(SEEDS))
        self.assertEqual(pv.sha256(V.veto_secret(SEEDS[0], TID, 7)), ROWS[7][0])

    def test_table_id_separates_vaults(self):
        # S-7: the same seed in another vault gives unrelated secrets.
        other = pv.sha256(b"test-only another table")
        self.assertNotEqual(V.veto_secret(SEEDS[0], TID, 7), V.veto_secret(SEEDS[0], other, 7))

    def test_columns_and_the_setup_check(self):
        # S-4: each vetoer checks its own column in every row before funding.
        cols = [V.column(sd, TID) for sd in SEEDS]
        self.assertEqual(V.rows_from_columns(cols), ROWS)
        self.assertTrue(all(V.check_column(ROWS, i, sd, TID) for i, sd in enumerate(SEEDS)))
        forged = [list(r) for r in ROWS]
        forged[500][1] = pv.sha256(b"someone else's hash")
        self.assertFalse(V.check_column(forged, 1, SEEDS[1], TID))
        with self.assertRaises(ValueError):
            V.rows_from_seeds([SEEDS[0], SEEDS[0]], TID)    # a shared seed

    def test_domain_separation(self):
        # A leaf can never be read as a node, nor a node as a leaf.
        self.assertNotEqual(V.leaf(0, ROWS[0]), V.node(ROWS[0][0], ROWS[0][1]))
        with self.assertRaises(ValueError):
            V.veto_secret(b"\x00" * 31, TID, 0)
        with self.assertRaises(ValueError):
            V.veto_secret(SEEDS[0], TID, V.TABLE_SIZE)

    def test_short_path_refused(self):
        self.assertFalse(V.verify(3, ROWS[3], V.path(ROWS, 3)[:-1], ROOT))


class TestPolicyV3(unittest.TestCase):
    def ph(self, **kw):
        return B.policy_hash_v3(TIERS, PK, policy(**kw))

    def test_v2_hash_unchanged(self):
        self.assertEqual(B.policy_hash_v2(TIERS, PK).hex(),
                         "dbbfa048dac87391693775e681687ca97aafb2a87f7203f41fe1fb301f40d7c9")

    def test_every_veto_field_is_committed(self):
        base = self.ph()
        other_cold = pv.spk_to_bytes(0, bytes([0xAA, 0x20]) + b"\xc1" * 32 + bytes([0x87]))
        for kw in ({"veto_n": 4}, {"veto_m": 3}, {"veto_root": b"\x00" * 32},
                   {"table_id": b"\x00" * 32}, {"cold_spk": other_cold},
                   {"unvault_fee_cap": B.DEFAULT_UNVAULT_FEE_CAP + 1},
                   {"staging_fee_cap": FEE + 1}):
            self.assertNotEqual(self.ph(**kw), base, kw)
        self.assertNotEqual(base, B.policy_hash_v2(TIERS, PK))

    def test_structural_checks_always_apply(self):
        for kw in ({"veto_m": 0}, {"veto_m": 4}, {"veto_n": 17, "veto_m": 2},
                   {"veto_root": b"\x00" * 31}, {"table_id": b""},
                   {"unvault_fee_cap": 0}, {"cold_spk": b"\x00"}):
            with self.assertRaises(ValueError, msg=str(kw)):
                policy(**kw)

    def test_creation_bounds_apply_at_creation_only(self):
        # S-10: a recorded policy always re-derives; the bounds hold at pin.
        odd = policy(staging_fee_cap=B.MIN_STAGING_FEE_CAP - 1)
        B.policy_hash_v3(TIERS, PK, odd)
        self.assertEqual(B.check_new_staging_policy(policy()), "p2sh")
        for kw in ({"staging_fee_cap": B.MIN_STAGING_FEE_CAP - 1},
                   {"staging_fee_cap": B.MAX_STAGING_FEE_CAP + 1},
                   {"unvault_fee_cap": B.MIN_UNVAULT_FEE_CAP - 1},
                   {"unvault_fee_cap": B.MAX_UNVAULT_FEE_CAP + 1},
                   {"cold_spk": pv.spk_to_bytes(0, b"\x51")}):
            with self.assertRaises(ValueError, msg=str(kw)):
                B.check_new_staging_policy(policy(**kw))
        bare = pv.spk_to_bytes(0, b"\x20" + b"\x02" * 32 + b"\xac")
        with self.assertRaises(ValueError):
            B.check_new_staging_policy(policy(cold_spk=bare))
        self.assertEqual(B.check_new_staging_policy(policy(cold_spk=bare), True), "p2pk")


class TestStagingReveal(unittest.TestCase):
    """Red team S-1: the unvault publishes the staging redeem, and the vault
    script checks it is output 0's preimage."""

    def vp(self, reveal):
        return S.VaultParamsV2(policy_hash=b"\x11" * 32, image_id=b"\x22" * 32,
                               control_id=b"\x33" * 32,
                               recovery_hashes=[pv.sha256(bytes([i])) for i in range(3)],
                               recovery_m=2, recovery_lock_daa=470_000_000,
                               staging_in_witness=reveal)

    def test_legacy_vault_script_unchanged(self):
        # the WC-RT-65 golden for this param set
        self.assertEqual(b2b(S.vault_script(self.vp(False))),
                         "0a63d1c09be27c9466a1b27c51e77c3cee5e2b4cef2d67e346ec50e5a5e372e6")

    def test_reveal_check_in_the_unvault_branch(self):
        r = S.vault_script(self.vp(True))
        check = (bytes([S.OP_BLAKE2B]) + pv.push_data(b"\x00\x00\xaa\x20")
                 + bytes([S.OP_SWAP, S.OP_CAT]) + pv.push_data(b"\x87")
                 + bytes([S.OP_CAT, pv.OP_0, S.OP_TX_OUTPUT_SPK, S.OP_EQUALVERIFY]))
        self.assertIn(check, r)
        self.assertNotIn(check, S.vault_script(self.vp(False)))

    def test_witness_carries_the_redeem_and_reads_back(self):
        vp, staging_redeem = self.vp(True), S.staging_script(staging(ROWS[3]))
        redeem = S.vault_script(vp)
        args = (vp, b"\x01" * 32, 5, b"\x02" * 64, b"\x03" * 800, 470_000_100, 470_009_000,
                b"\x04" * 32, redeem)
        with self.assertRaises(ValueError):
            S.unlock_vault_unvault_for(*args)          # this shape needs the redeem
        u = S.unlock_vault_unvault_for(*args, staging_redeem=staging_redeem)
        self.assertEqual(S.staging_redeem_from_unvault(u), staging_redeem)
        with self.assertRaises(ValueError):
            S.unlock_vault_unvault_for(self.vp(False), *args[1:-1],
                                       S.vault_script(self.vp(False)),
                                       staging_redeem=staging_redeem)

    def test_a_vetoer_finds_its_row_in_a_published_redeem(self):
        staging_redeem = S.staging_script(staging(ROWS[617]))
        for sd in SEEDS:
            self.assertEqual(V.find_row(staging_redeem, sd, TID), 617)
        self.assertIsNone(V.find_row(staging_redeem, pv.sha256(b"test-only stranger"), TID))


class TestTooling(unittest.TestCase):
    def vault(self):
        from wallet.v2 import tn10
        d = {"policy_version": 3, "address": "kaspatest:test-only-vault",
             "veto_seeds_hex": [s.hex() for s in SEEDS], "veto_n": 3, "veto_m": 2,
             "veto_table_id_hex": TID.hex(), "veto_root_hex": ROOT.hex(),
             "cold_spk_hex": COLD.hex(), "unvault_fee_cap": B.DEFAULT_UNVAULT_FEE_CAP,
             "staging_fee_cap": FEE}
        self.assertTrue(tn10.is_v3(d))
        return d

    def prop(self, k, row=None):
        return {"destinations_digest_hex": "11" * 32, "destinations": [["00", 1]] * 3,
                "delay_blocks": 360, "veto_index": k,
                "veto_hashes_hex": [h.hex() for h in (row or ROWS[k])],
                "veto_path_hex": [x.hex() for x in V.path(ROWS, k)]}

    def test_staging_params_take_the_row_and_refuse_a_foreign_one(self):
        from wallet.v2 import tn10
        sp = tn10.staging_params(self.vault(), self.prop(9))
        self.assertTrue(sp.bound)
        self.assertEqual(sp.veto_hashes, ROWS[9])
        with self.assertRaises(SystemExit):
            tn10.staging_params(self.vault(), self.prop(9, row=ROWS[10]))
        other = V.rows_from_seeds([pv.sha256(b"test-only other %d" % i) for i in range(3)], TID)
        with self.assertRaises(SystemExit):
            tn10.staging_params(self.vault(), self.prop(9, row=other[9]))

    def test_next_veto_index_never_reuses_a_row(self):
        from wallet.v2 import tn10
        with tempfile.TemporaryDirectory() as d:
            v = self.vault()
            self.assertEqual(tn10.next_veto_index(v, os.path.join(d, "p.json")), 0)
            for name, k in (("a.json", 0), ("b.json", 4), ("c.json", 2)):
                with open(os.path.join(d, name), "w") as f:
                    json.dump({"vault_address": v["address"], "veto_index": k}, f)
            with open(os.path.join(d, "other.json"), "w") as f:
                json.dump({"vault_address": "kaspatest:another", "veto_index": 9}, f)
            self.assertEqual(tn10.next_veto_index(v, os.path.join(d, "p.json")), 5)

    def test_prover_env_carries_the_policy_and_the_row(self):
        from wallet.v2 import tn10
        p = dict(self.prop(9), vault_outpoint={"txid": "00" * 32, "index": 0},
                 input_amount=1, staging_script_hex="51", staging_amount=1,
                 valid_from=1, valid_until=2, proposal_id="x", memo="")
        env = tn10.prover_env(dict(self.vault(), tiers="unbounded:1:1"), p)
        for k in ("PQ_VETO_N", "PQ_VETO_M", "PQ_VETO_TABLE_ID", "PQ_VETO_ROOT",
                  "PQ_COLD_SPK", "PQ_UNVAULT_FEE_CAP", "PQ_STAGING_FEE_CAP", "PQ_DESTS",
                  "PQ_VETO_INDEX", "PQ_VETO_HASHES", "PQ_VETO_PATH"):
            self.assertIn(k, env)
        self.assertNotIn("PQ_DEST_DIGEST", env)     # the guest derives it now
        self.assertEqual(len(env["PQ_VETO_PATH"].split(",")), V.TABLE_DEPTH)

    def test_rogue_staging_from_an_unvault_witness(self):
        from wallet.v2 import tn10
        v = dict(self.vault(), network="testnet")
        staging_redeem = S.staging_script(staging(ROWS[42]))
        vp = S.VaultParamsV2(policy_hash=b"\x11" * 32, image_id=b"\x22" * 32,
                             control_id=b"\x33" * 32, recovery_hashes=[b"\x05" * 32],
                             recovery_m=1, recovery_lock_daa=1, staging_in_witness=True)
        u = S.unlock_vault_unvault_for(vp, b"\x01" * 32, 5, b"\x02" * 64, b"\x03" * 800,
                                       470_000_100, 470_009_000, b"\x04" * 32,
                                       S.vault_script(vp), staging_redeem=staging_redeem)
        redeem, k, addr = tn10.rogue_staging(v, u)
        self.assertEqual((redeem, k), (staging_redeem, 42))
        self.assertTrue(addr.startswith("kaspatest:"))

    def test_guest_vectors_generate(self):
        from wallet.v2 import gen_guest_vectors as G
        import sys
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "v.json")
            argv, sys.argv = sys.argv, ["gen", out]
            try:
                G.main()
            finally:
                sys.argv = argv
            with open(out) as f:
                v = json.load(f)
        self.assertEqual(v["veto_root"], ROOT.hex())
        self.assertIn("ok", {c["expect"] for c in v["cases"]})
        self.assertIn("reject", {c["expect"] for c in v["cases"]})


if __name__ == "__main__":
    unittest.main()
