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
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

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


def use_policy(case, **over):
    """S3: `pq vault unvault` answers to the spend policy. A policy of the
    test's own in a folder of its own: by default no device session, hours or
    velocity, so a test about something else is not refused by those."""
    folder = tempfile.mkdtemp()
    data = {"network": "testnet-10", "require_device_auth": False,
            "require_velocity": False, "max_vault_spend_sompi": 10 ** 15}
    data.update(over)
    path = os.path.join(folder, "policy.json")
    with open(path, "w") as f:
        json.dump(data, f)
    p = mock.patch.dict(os.environ, {"PQ_POLICY": path})
    p.start()
    case.addCleanup(p.stop)
    return folder


class TestUnvaultWindow(unittest.TestCase):
    """`valid_until` cannot be written into a script (Kaspa can say not before,
    never not after), so the coordinator is what refuses a stale unvault
    (docs/V2-ARCHITECTURE.md). Neither command did: on testnet-10 an unvault
    was submitted, and accepted, long after its window had closed.

    The node is stubbed. The proposal, the receipt checks, the transaction
    builder and the submit step are the real ones, over a made-up receipt."""

    OPENS, CLOSES = 900, 1000

    def setUp(self):
        from wallet.v2 import tn10
        self.tn10 = tn10
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        v = dict(TestTooling.vault(self), tiers="unbounded:1:360",
                 pk_hashes_hex=[h.hex() for h in PK], image_id_hex="22" * 32,
                 control_id_hex="33" * 32, script_variant="control_id_in_witness",
                 recovery_hashes_hex=["05" * 32], recovery_m=1, recovery_lock_daa=1)
        v["policy_hash_hex"] = B.policy_hash_v3(
            tn10.parse_tiers(v["tiers"]), PK, tn10.staging_policy(v)).hex()
        p = dict(TestTooling.prop(self, 9),
                 vault_outpoint={"txid": "00" * 32, "index": 0},
                 input_amount=450_000_000, staging_amount=350_000_000,
                 valid_from=self.OPENS, valid_until=self.CLOSES,
                 context_digest_hex="44" * 32, proposal_id="x", memo="",
                 required_k=1, staging_address="kaspatest:test-only-staging",
                 destinations=[["0000" + "20" + "cd" * 32 + "ac", 100_000_000]] * 3)
        p["staging_script_hex"] = S.staging_address_spk(tn10.staging_params(v, p))[0].hex()
        context = {"policy_hash_hex": v["policy_hash_hex"],
                   "staging_script_hex": p["staging_script_hex"],
                   "txid_hex": "00" * 32, "outpoint_index": 0,
                   "input_amount": p["input_amount"], "staging_amt": p["staging_amount"],
                   "staging_ver": 0, "valid_from": self.OPENS, "valid_until": self.CLOSES,
                   "context_digest_hex": p["context_digest_hex"]}
        self.vault_file = os.path.join(tmp.name, "v.json")
        self.proposal_file = os.path.join(tmp.name, "p.json")
        for path, obj in ((self.vault_file, v), (self.proposal_file, p),
                          (os.path.join(tmp.name, "v2_context.json"), context)):
            with open(path, "w") as f:
                json.dump(obj, f)
        for name, blob in (("image", b"\x22" * 32), ("control_id", b"\x33" * 32),
                           ("claim", b"\x01" * 32), ("control_index", b"\x05\0\0\0"),
                           ("control_digests", b"\x02" * 64), ("seal", b"\x03" * 800)):
            with open(os.path.join(tmp.name, name + ".hex"), "w") as f:
                f.write(blob.hex())
        self.export = tmp.name
        self.found = ("v", self.vault_file, v, self.proposal_file, p)
        use_policy(self)

    @contextlib.contextmanager
    def node_at(self, daa):
        """A node whose virtual DAA score is `daa`; yields what was sent to it."""
        sent = []

        def rpc(ws, method, params):
            if method == "getBlockDagInfo":
                return {"virtualDaaScore": str(daa)}
            sent.append(method)
            return {"transactionId": "00" * 32}

        with mock.patch.object(self.tn10, "connect"), \
                mock.patch.object(self.tn10, "_rpc", side_effect=rpc), \
                contextlib.redirect_stdout(io.StringIO()):
            yield sent

    def unvault(self, submit=True, replace=False):
        from wallet import cli
        self.tn10.cmd_unvault(cli.ns(vault=self.vault_file, proposal=self.proposal_file,
                                     export_dir=self.export, submit=submit,
                                     replace=replace))

    def test_a_closed_window_is_not_submitted(self):
        for replace in (False, True):
            with self.node_at(self.CLOSES + 1) as sent:
                with self.assertRaisesRegex(SystemExit, "window closed at DAA 1000"):
                    self.unvault(replace=replace)
            self.assertEqual(sent, [])

    def test_the_last_score_of_the_window_is_still_submitted(self):
        with self.node_at(self.CLOSES) as sent:
            self.unvault()
        self.assertEqual(sent, ["submitTransaction"])

    def test_a_dry_run_does_not_depend_on_the_window(self):
        with self.node_at(self.CLOSES + 1) as sent:
            self.unvault(submit=False)
        self.assertEqual(sent, [])

    def test_pq_refuses_a_closed_window_before_the_proof(self):
        from wallet import cli
        prover = mock.Mock()
        with mock.patch.object(cli, "_v2_proposal", return_value=self.found), \
                mock.patch.object(cli, "run", prover), \
                mock.patch.object(cli.v2, "cmd_unvault"), \
                self.node_at(self.CLOSES + 1) as sent:
            with self.assertRaisesRegex(SystemExit, "window closed"):
                cli.cmd_vault_unvault(cli.ns(name="v", yes=True))
        prover.assert_not_called()
        self.assertEqual(sent, [])


class TestRefusalsAreOneLine(unittest.TestCase):
    """X12: an early `pq vault complete`, a `--replace` with nothing pending
    and an UNVAULT fee over the cap ended in a traceback or a prover panic.
    Each is an expected refusal: one line, non-zero exit, nothing sent."""

    OPENS, CLOSES = TestUnvaultWindow.OPENS, TestUnvaultWindow.CLOSES
    STAGED_AT, DELAY = 5000, 360           # TestUnvaultWindow's proposal delay

    def setUp(self):
        TestUnvaultWindow.setUp(self)
        utxo = {"txid": b"\x07" * 32, "index": 0, "amount": 350_000_000,
                "daa": self.STAGED_AT}
        p = mock.patch.object(self.tn10, "fetch_utxos", return_value=[utxo])
        p.start()
        self.addCleanup(p.stop)

    def node_at(self, daa):
        return TestUnvaultWindow.node_at(self, daa)

    def complete(self):
        from wallet import cli
        self.tn10.cmd_complete(cli.ns(vault=self.vault_file, proposal=self.proposal_file,
                                      submit=True))

    def test_complete_before_the_delay_is_refused_before_sending(self):
        with self.node_at(self.STAGED_AT + self.DELAY) as sent:
            with self.assertRaisesRegex(SystemExit, "veto window has not elapsed") as cm:
                self.complete()
        self.assertEqual(sent, [])
        self.assertEqual(str(cm.exception.code).count("\n"), 0)

    def test_complete_after_the_delay_is_sent(self):
        with self.node_at(self.STAGED_AT + self.DELAY + 1) as sent:
            self.complete()
        self.assertEqual(sent, ["submitTransaction"])

    def finish(self, replace, node_text):
        from wallet import cli
        method = "submitTransactionReplacement" if replace else "submitTransaction"

        def rpc(ws, m, params):
            raise RuntimeError("%s error: {'code': 0, 'message': 'Rejected transaction "
                               "%s: %s', 'data': None}" % (m, "ab" * 32, node_text))

        with mock.patch.object(self.tn10, "connect"), \
                mock.patch.object(self.tn10, "_rpc", side_effect=rpc) as called:
            with self.assertRaises(SystemExit) as cm:
                self.tn10._finish(cli.ns(submit=True, replace=replace), {}, "VETO")
        self.assertEqual(called.call_args[0][1], method)
        return str(cm.exception.code)

    def test_a_node_refusal_is_one_line(self):
        said = self.finish(False, "transaction input #0 is not finalized")
        self.assertEqual(said, "VETO refused by the node: transaction input #0 is not "
                               "finalized")

    def test_replace_with_nothing_pending_says_so(self):
        said = self.finish(True, "replace by fee found no double spending "
                                 "transaction in the mempool")
        self.assertIn("nothing is pending to replace", said)
        self.assertEqual(said.count("\n"), 0)

    def test_pq_refuses_an_unvault_fee_over_the_cap_before_the_proof(self):
        from wallet import cli
        name, path, v, prop, p = self.found
        fee = p["input_amount"] - p["staging_amount"]
        found = (name, path, dict(v, unvault_fee_cap=fee - 1), prop, p)
        prover = mock.Mock()
        with mock.patch.object(cli, "_v2_proposal", return_value=found), \
                mock.patch.object(cli, "run", prover), \
                mock.patch.object(cli.v2, "cmd_unvault"), \
                self.node_at(self.OPENS) as sent, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                cli.cmd_vault_unvault(cli.ns(name="v", yes=True))
        self.assertIn("cap", err.getvalue())
        self.assertEqual(err.getvalue().strip().count("\n"), 0)
        prover.assert_not_called()
        self.assertEqual(sent, [])



class TestUnvaultAnswersToTheSpendPolicy(unittest.TestCase):
    """S3: `pq vault unvault` moves a v2 vault's whole balance towards its
    destinations, and no spend policy applied to it: no device session,
    allowed hours, value cap or velocity count, which the v1 spend (AUD-39)
    and the SLH-DSA spend (S1) have. The proposal, receipt checks, transaction
    builder, gate and submit step are the real ones; node and prover are not."""

    OPENS, CLOSES = TestUnvaultWindow.OPENS, TestUnvaultWindow.CLOSES
    node_at = TestUnvaultWindow.node_at

    def setUp(self):
        TestUnvaultWindow.setUp(self)
        from wallet import cli
        self.cli = cli
        # `pq vault unvault` reads the proof from PROVER/proof-export/pq-<name>
        prover = tempfile.mkdtemp()
        os.makedirs(os.path.join(prover, "proof-export"))
        os.symlink(self.export, os.path.join(prover, "proof-export", "pq-v"))
        self.prover = mock.Mock()
        for patch in (mock.patch.object(cli, "PROVER", prover),
                      mock.patch.object(cli, "run", self.prover),
                      mock.patch.object(cli, "_v2_proposal", return_value=self.found)):
            patch.start()
            self.addCleanup(patch.stop)
        self.input = self.found[4]["input_amount"]

    def unvault(self):
        """(stderr, what the node was sent)"""
        err = io.StringIO()
        with self.node_at(self.OPENS) as sent, contextlib.redirect_stderr(err):
            try:
                self.cli.cmd_vault_unvault(self.cli.ns(name="v", yes=True))
            except SystemExit:
                pass
        return err.getvalue(), sent

    def counted(self, folder):
        path = os.path.join(folder, "velocity.jsonl")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return [json.loads(line) for line in f if line.strip()]

    @staticmethod
    def at(hour):
        import time
        return mock.patch("time.gmtime", return_value=time.struct_time(
            (2026, 12, 6, hour, 0, 0, 6, 340, 0)))

    def test_outside_the_allowed_hours_nothing_is_proved(self):
        use_policy(self, windows={"allow_utc_hours": [7, 20]})
        with self.at(5):
            err, sent = self.unvault()
        self.assertIn("UTC_HOURS", err)
        self.prover.assert_not_called()
        self.assertEqual(sent, [])

    def test_over_the_value_cap_nothing_is_proved(self):
        use_policy(self, max_vault_spend_sompi=self.input - 1)
        err, sent = self.unvault()
        self.assertIn("exceeds cap", err)
        self.prover.assert_not_called()
        self.assertEqual(sent, [])

    def test_without_a_device_session_nothing_is_proved(self):
        from wallet import biometric as bio
        use_policy(self, require_device_auth=True, min_auth_level="pin")
        with mock.patch.object(bio, "SESSION_DIR", tempfile.mkdtemp()):
            err, sent = self.unvault()
        self.assertIn("AUTH_DEVICE", err)
        self.prover.assert_not_called()
        self.assertEqual(sent, [])

    def test_the_gate_runs_before_the_send_and_the_unvault_is_counted(self):
        folder = use_policy(self, require_velocity=True, velocity_max_events=2)
        err, sent = self.unvault()
        self.assertNotIn("error:", err)     # unittest's ResourceWarnings may print
        self.assertNotIn("REFUSED", err)
        self.prover.assert_called_once()
        self.assertEqual(sent, ["submitTransaction"])
        self.assertEqual([("vault", self.input)],
                         [(r["kind"], r["amount"]) for r in self.counted(folder)])

    def test_a_full_velocity_window_is_refused_at_the_gate_and_nothing_is_sent(self):
        from wallet.network import Policy
        from wallet.velocity import VelocityLog
        folder = use_policy(self, require_velocity=True, velocity_max_events=1)
        VelocityLog.for_policy(Policy.load(os.path.join(folder, "policy.json"))).record(
            "vault", 1, "00" * 32)
        err, sent = self.unvault()
        self.assertIn("GATE REFUSED", err)
        self.assertEqual(sent, [])
        self.assertEqual(len(self.counted(folder)), 1, "a refused unvault was counted")

if __name__ == "__main__":
    unittest.main()
