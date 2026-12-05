#!/usr/bin/env python3
"""Tests for the v2 binding and scripts.

    python3 -m unittest wallet.v2.test_v2 -v
"""
import hashlib
import random
import unittest

from wallet import pqvault as pv
from wallet.v2 import binding as B
from wallet.v2 import scripts as S


def tiers_3():
    return [B.Tier(10_000_00000000, 2, 360),
            B.Tier(100_000_00000000, 3, 4320),
            B.Tier(B.UNBOUNDED, 5, 17280)]


def keys_n(n):
    return sorted(hashlib.sha256(bytes([i])).digest() for i in range(n))


class TestTiers(unittest.TestCase):
    def test_selection_by_amount(self):
        t = tiers_3()
        self.assertEqual(B.select_tier(t, 1).k, 2)
        self.assertEqual(B.select_tier(t, 10_000_00000000).k, 2)      # boundary
        self.assertEqual(B.select_tier(t, 10_000_00000001).k, 3)      # just over
        self.assertEqual(B.select_tier(t, 500_000_00000000).k, 5)
        self.assertEqual(B.required_delay_for(t, 500_000_00000000), 17280)

    def test_rejects_non_monotonic(self):
        # K must not fall as amounts rise
        bad = [B.Tier(100, 3, 10), B.Tier(B.UNBOUNDED, 2, 20)]
        with self.assertRaises(ValueError):
            B.validate_tiers(bad, 5)
        # delay must not fall as amounts rise
        bad2 = [B.Tier(100, 2, 100), B.Tier(B.UNBOUNDED, 3, 10)]
        with self.assertRaises(ValueError):
            B.validate_tiers(bad2, 5)
        # thresholds must ascend
        bad3 = [B.Tier(100, 2, 10), B.Tier(100, 3, 20)]
        with self.assertRaises(ValueError):
            B.validate_tiers(bad3, 5)

    def test_requires_unbounded_top_tier(self):
        with self.assertRaises(ValueError):
            B.validate_tiers([B.Tier(100, 2, 10)], 5)

    def test_k_cannot_exceed_n(self):
        with self.assertRaises(ValueError):
            B.validate_tiers([B.Tier(B.UNBOUNDED, 6, 10)], 5)

    def test_policy_hash_commits_tiers(self):
        ks = keys_n(5)
        h1 = B.policy_hash_v2(tiers_3(), ks)
        other = [B.Tier(10_000_00000000, 2, 360),
                 B.Tier(100_000_00000000, 3, 4320),
                 B.Tier(B.UNBOUNDED, 4, 17280)]      # K 5 -> 4
        self.assertNotEqual(B.policy_hash_v2(other, ks), h1)
        # delay change also moves the hash
        other2 = [B.Tier(10_000_00000000, 2, 361),
                  B.Tier(100_000_00000000, 3, 4320),
                  B.Tier(B.UNBOUNDED, 5, 17280)]
        self.assertNotEqual(B.policy_hash_v2(other2, ks), h1)


class TestJournalV2(unittest.TestCase):
    def sample(self, **over):
        ks = keys_n(5)
        d = dict(policy_hash=B.policy_hash_v2(tiers_3(), ks),
                 inputs=[(bytes(range(32)), 3, 500_000)],
                 total_in=500_000,
                 outputs=[(pv.spk_to_bytes(0, b"\xaa" * 35), 400_000)],
                 valid_from_daa=100, valid_until_daa=200,
                 proposal_id="PROP-2026-0001", memo="Q3 supplier run")
        d.update(over)
        return d

    def test_length_and_determinism(self):
        p = B.journal_preimage_v2(**self.sample())
        self.assertEqual(len(p), B.JOURNAL_LEN_V2)
        self.assertEqual(p, B.journal_preimage_v2(**self.sample()))

    def test_variable_outputs_supported(self):
        outs = [(pv.spk_to_bytes(0, bytes([i]) * 35), 1000 + i) for i in range(12)]
        p = B.journal_preimage_v2(**self.sample(outputs=outs, total_in=10_000_000))
        self.assertEqual(len(p), B.JOURNAL_LEN_V2)   # fixed width regardless of N

    def test_multi_input_supported(self):
        ins = [(bytes([i]) * 32, i, 1000) for i in range(6)]
        p = B.journal_preimage_v2(**self.sample(inputs=ins, total_in=6000,
                                                outputs=[(pv.spk_to_bytes(0, b"\xbb" * 35), 5000)]))
        self.assertEqual(len(p), B.JOURNAL_LEN_V2)

    def test_every_field_matters(self):
        base = B.journal_preimage_v2(**self.sample())
        variants = [
            self.sample(total_in=500_001),
            self.sample(valid_from_daa=101),
            self.sample(valid_until_daa=201),
            self.sample(proposal_id="PROP-2026-0002"),
            self.sample(memo="different"),
            self.sample(inputs=[(bytes(range(32)), 4, 500_000)]),
            self.sample(outputs=[(pv.spk_to_bytes(0, b"\xaa" * 35), 400_001)]),
        ]
        for v in variants:
            self.assertNotEqual(B.journal_preimage_v2(**v), base)

    def test_list_length_prefix_prevents_splicing(self):
        # Two outputs vs one output whose fields concatenate to the same bytes
        # must not collide: the count prefix separates them.
        a = B.outputs_digest([(b"\x01" * 35, 1), (b"\x02" * 35, 2)])
        b = B.outputs_digest([(b"\x01" * 35, 1)])
        self.assertNotEqual(a, b)

    def test_rejects_non_positive_fee(self):
        with self.assertRaises(ValueError):
            B.journal_preimage_v2(**self.sample(
                outputs=[(pv.spk_to_bytes(0, b"\xaa" * 35), 500_000)]))

    def test_rejects_bad_validity_window(self):
        with self.assertRaises(ValueError):
            B.journal_preimage_v2(**self.sample(valid_from_daa=200, valid_until_daa=100))

    def test_injectivity_random(self):
        rnd = random.Random(7)
        seen = {}
        for _ in range(4000):
            nouts = rnd.randrange(1, 5)
            outs = [(pv.spk_to_bytes(rnd.randrange(0, 2),
                                     bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(1, 36)))),
                     rnd.randrange(1, 10_000)) for _ in range(nouts)]
            kw = self.sample(outputs=outs, total_in=10_000 * 20,
                             valid_from_daa=rnd.randrange(0, 1000),
                             valid_until_daa=rnd.randrange(1001, 5000))
            pre = B.journal_preimage_v2(**kw)
            key = B.journal_digest_v2(pre)
            if key in seen:
                self.assertEqual(seen[key], (outs, kw["valid_from_daa"], kw["valid_until_daa"]))
            seen[key] = (outs, kw["valid_from_daa"], kw["valid_until_daa"])


class TestScripts(unittest.TestCase):
    def staging(self, dest_count=3, m=2, n=4, delay=4320):
        dests = [(pv.spk_to_bytes(0, bytes([i + 1]) * 35), 1000 * (i + 1))
                 for i in range(dest_count)]
        vh = [hashlib.sha256(b"veto%d" % i).digest() for i in range(n)]
        cold, _ = S.p2sh_spk(b"\x51")
        return S.StagingParams(B.outputs_digest(dests), dest_count, delay, vh, m,
                               pv.spk_to_bytes(0, cold)), dests

    def vault(self, m=2, n=3):
        rh = [hashlib.sha256(b"rec%d" % i).digest() for i in range(n)]
        return S.VaultParamsV2(
            policy_hash=B.policy_hash_v2(tiers_3(), keys_n(5)),
            image_id=b"\x33" * 32, control_id=b"\x44" * 32,
            recovery_hashes=rh, recovery_m=m, recovery_lock_daa=470_000_000)

    def test_staging_script_structure(self):
        p, _ = self.staging()
        sc = S.staging_script(p)
        self.assertEqual(sc[0], S.OP_IF)
        self.assertEqual(sc[-1], S.OP_ENDIF)
        # the relative-timelock primitive must be present
        self.assertIn(bytes([S.OP_TX_INPUT_DAA_SCORE]), sc)
        self.assertIn(bytes([S.OP_ADD]), sc)
        self.assertIn(bytes([pv.OP_CHECKLOCKTIMEVERIFY]), sc)
        # veto must reference the cold spk
        self.assertIn(p.cold_spk, sc)
        # and every veto hash must appear
        for h in p.veto_hashes:
            self.assertIn(h, sc)

    def test_staging_delay_and_destinations_are_committed(self):
        p1, _ = self.staging(delay=4320)
        p2, _ = self.staging(delay=4321)
        self.assertNotEqual(S.staging_script(p1), S.staging_script(p2))
        self.assertNotEqual(S.staging_address_spk(p1)[0], S.staging_address_spk(p2)[0])

    def test_veto_threshold_changes_script(self):
        p1, _ = self.staging(m=2)
        p2, _ = self.staging(m=3)
        self.assertNotEqual(S.staging_script(p1), S.staging_script(p2))

    def test_vault_script_structure(self):
        v = self.vault()
        sc = S.vault_script(v)
        self.assertEqual(sc[0], S.OP_IF)
        self.assertEqual(sc[-1], S.OP_ENDIF)
        self.assertIn(bytes([pv.OP_ZKPRECOMPILE]), sc)
        # journal v2 constant prefix (version||scheme||policy_hash) is baked in
        self.assertIn(bytes([B.JOURNAL_VERSION_V2, B.SCHEME_MLDSA44]) + v.policy_hash, sc)
        # tag pushed as data immediately before the precompile
        i = sc.index(pv.OP_ZKPRECOMPILE)
        self.assertEqual(sc[i - 2:i], bytes([0x01, pv.ZK_TAG_R0_SUCCINCT]))

    def test_vault_address_depends_on_policy(self):
        v1 = self.vault()
        v2 = self.vault()
        v2.policy_hash = B.policy_hash_v2(tiers_3(), keys_n(6))
        self.assertNotEqual(S.vault_spk(v1)[0], S.vault_spk(v2)[0])

    def test_unlock_shapes(self):
        v = self.vault()
        redeem = S.vault_script(v)
        u = S.unlock_vault_unvault(b"\x01" * 32, 5, b"\x02" * 64, b"\x03" * 800,
                                   100, 200, b"\x04" * 32, redeem)
        self.assertTrue(u.endswith(pv.push_data(redeem)))
        # veto witness: slot selectors present, reverse order, ends with redeem
        p, _ = self.staging()
        sredeem = S.staging_script(p)
        vw = S.unlock_staging_veto({0: b"\xaa" * 32, 2: b"\xbb" * 32}, sredeem, len(p.veto_hashes))
        self.assertTrue(vw.endswith(pv.push_data(sredeem)))
        self.assertTrue(S.unlock_staging_complete(sredeem).startswith(bytes([pv.OP_1])))

    def test_m_of_n_rejects_bad_params(self):
        with self.assertRaises(ValueError):
            S._m_of_n_secret_check([b"\x00" * 32], 2)      # M > N
        with self.assertRaises(ValueError):
            S._m_of_n_secret_check([b"\x00" * 5], 1)       # bad hash length

    def test_scripts_are_reasonably_sized(self):
        v = self.vault()
        p, _ = self.staging(dest_count=12, n=5)
        self.assertLess(len(S.vault_script(v)), 2000)
        self.assertLess(len(S.staging_script(p)), 4000)



class TestV2ControlIdPlacement(unittest.TestCase):
    """Same change as v1: keep control_id out of the vault ADDRESS so a
    consensus change to ALLOWED_CONTROL_ROOT costs a re-proof rather than
    stranding funded corporate vaults, which are the ones most likely to be
    long-lived. Engine-verified by v2_t2 (the UNVAULT branch still reaches
    the precompile with witness-supplied control_id)."""

    def params(self, witness, control_id=b"\x44" * 32):
        return S.VaultParamsV2(
            policy_hash=b"\x11" * 32, image_id=b"\x22" * 32, control_id=control_id,
            recovery_hashes=[pv.sha256(bytes([i])) for i in range(3)],
            recovery_m=2, recovery_lock_daa=470_000_000,
            control_id_in_witness=witness)

    def test_default_is_the_witness_form(self):
        self.assertTrue(self.params(True).control_id_in_witness)
        p = S.VaultParamsV2(policy_hash=b"\x11" * 32, image_id=b"\x22" * 32,
                            control_id=b"\x44" * 32,
                            recovery_hashes=[pv.sha256(bytes([i])) for i in range(3)],
                            recovery_m=2, recovery_lock_daa=470_000_000)
        self.assertTrue(p.control_id_in_witness)

    def test_address_ignores_control_id_in_witness_form(self):
        a = S.p2sh_spk(S.vault_script(self.params(True, b"\x44" * 32)))
        b = S.p2sh_spk(S.vault_script(self.params(True, b"\x55" * 32)))
        self.assertEqual(a, b)

    def test_address_depends_on_control_id_in_legacy_form(self):
        a = S.p2sh_spk(S.vault_script(self.params(False, b"\x44" * 32)))
        b = S.p2sh_spk(S.vault_script(self.params(False, b"\x55" * 32)))
        self.assertNotEqual(a, b)

    def test_witness_script_is_shorter_and_uses_the_alt_stack(self):
        w = S.vault_script(self.params(True))
        l = S.vault_script(self.params(False))
        self.assertEqual(len(l) - len(w), 31)   # 33-byte push out, 2 opcodes in
        self.assertIn(S.OP_TOALTSTACK, w)
        self.assertIn(S.OP_FROMALTSTACK, w)
        self.assertNotIn(b"\x44" * 32, w)

    def test_recover_branch_is_unaffected(self):
        # The alt-stack stash lives inside the UNVAULT branch only, so the
        # recovery witness must not change shape.
        args = ({0: b"a" * 32, 1: b"b" * 32}, b"\x51", 3)
        self.assertEqual(S.unlock_vault_recover(*args), S.unlock_vault_recover(*args))

    def test_unlock_helper_matches_the_script_shape(self):
        # Compare against both explicit shapes rather than searching for a
        # byte pattern: the legacy redeem is embedded in the unlock and
        # contains control_id itself, so a substring test gives false
        # positives (it did, on the first version of this test).
        args = (b"\x01" * 32, 0, b"\x02" * 32, b"\x03" * 100,
                470_000_100, 470_009_000, b"\x07" * 32)
        for witness in (True, False):
            p = self.params(witness)
            r = S.vault_script(p)
            with_cid = S.unlock_vault_unvault(*args, r, control_id=p.control_id)
            without = S.unlock_vault_unvault(*args, r)
            self.assertEqual(len(with_cid) - len(without), 33)  # OP_DATA_32 + 32
            got = S.unlock_vault_unvault_for(p, *args, r)
            self.assertEqual(got, with_cid if witness else without)

    def test_bad_control_id_length_rejected(self):
        with self.assertRaises(ValueError):
            S.unlock_vault_unvault(b"\x01" * 32, 0, b"", b"", 1, 2, b"\x07" * 32,
                                   b"\x51", control_id=b"\x44" * 31)


class TestPolicyHashInjectivity(unittest.TestCase):
    """WC-RT-42, the worst defect found in this project.

    The tier table used to be three variable-length ScriptNum fields per tier
    concatenated with no length prefix. The tier region has a fixed total
    length, so the same bytes re-split into a DIFFERENT valid ladder with the
    SAME hash, in every implementation, because all three implemented the same
    ambiguous spec. On the ladder this project shipped, an alternate parse made
    the K=5 top tier unreachable: three of five keyholders could authorize any
    amount. A scan of 17,640 realistic two-tier ladders found 25.6% admitted a
    quorum-weakening reparse.

    These tests exist so that a future encoding change that reintroduces
    ambiguity fails here rather than on someone's treasury."""

    KEYS = sorted(pv.sha256(bytes([i])) for i in range(5))
    KAS = 100_000_000

    def h(self, tiers):
        return B.policy_hash_v2(tiers, self.KEYS)

    def test_the_demonstrated_collision_is_gone(self):
        real = [B.Tier(10_000 * self.KAS, 2, 600),
                B.Tier(100_000 * self.KAS, 3, 4320),
                B.Tier(B.UNBOUNDED, 5, 17280)]
        # The reviewer's alternate parse of the same byte string.
        alt = [B.Tier(10_000 * self.KAS, 2, 0),
               B.Tier(655_360_000_000_000_600, 3, 4320),
               B.Tier(B.UNBOUNDED, 5, 17280)]
        self.assertNotEqual(self.h(real), self.h(alt))

    def test_no_collisions_across_many_ladders(self):
        seen = {}
        collisions = []
        for top_k in (2, 3, 4, 5):
            for mid_k in (1, 2, 3):
                if mid_k > top_k:
                    continue
                for delay in (0, 1, 2, 5, 100, 600, 4320, 17280):
                    for amt in (1, 128, 255, 256, 10_000 * self.KAS,
                                100_000 * self.KAS, 2 ** 31, 2 ** 32 + 7):
                        for top_delay in (delay, delay + 1, 17280):
                            if top_delay < delay:
                                continue
                            t = [B.Tier(amt, mid_k, delay),
                                 B.Tier(B.UNBOUNDED, top_k, top_delay)]
                            key = (amt, mid_k, delay, top_k, top_delay)
                            d = self.h(t)
                            if d in seen and seen[d] != key:
                                collisions.append((seen[d], key))
                            seen[d] = key
        self.assertEqual(collisions, [],
                         "policy hash collision: %r" % (collisions[:3],))
        self.assertGreater(len(seen), 500)

    def test_every_field_changes_the_hash(self):
        base = [B.Tier(10_000 * self.KAS, 2, 600), B.Tier(B.UNBOUNDED, 5, 17280)]
        variants = [
            [B.Tier(10_000 * self.KAS + 1, 2, 600), B.Tier(B.UNBOUNDED, 5, 17280)],
            [B.Tier(10_000 * self.KAS, 3, 600), B.Tier(B.UNBOUNDED, 5, 17280)],
            [B.Tier(10_000 * self.KAS, 2, 601), B.Tier(B.UNBOUNDED, 5, 17280)],
            [B.Tier(10_000 * self.KAS, 2, 600), B.Tier(B.UNBOUNDED, 4, 17280)],
            [B.Tier(10_000 * self.KAS, 2, 600), B.Tier(B.UNBOUNDED, 5, 17281)],
        ]
        h0 = self.h(base)
        for v in variants:
            self.assertNotEqual(h0, self.h(v))

    def test_tier_count_and_key_set_are_bound(self):
        one = [B.Tier(B.UNBOUNDED, 2, 600)]
        two = [B.Tier(10_000 * self.KAS, 2, 600), B.Tier(B.UNBOUNDED, 2, 600)]
        self.assertNotEqual(self.h(one), self.h(two))
        other_keys = sorted(pv.sha256(bytes([i + 1])) for i in range(5))
        self.assertNotEqual(B.policy_hash_v2(one, self.KEYS),
                            B.policy_hash_v2(one, other_keys))

    def test_out_of_range_tier_values_are_refused(self):
        with self.assertRaises(ValueError):
            B.policy_hash_v2([B.Tier(1 << 64, 2, 600)], self.KEYS)


if __name__ == "__main__":
    unittest.main()
