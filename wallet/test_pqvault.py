#!/usr/bin/env python3
"""Tests for pqvault. Stdlib only: python3 -m unittest wallet.test_pqvault -v

The decisive test is test_claim_digest_matches_committed_receipt: it
recomputes the RISC Zero receipt claim from the image id and journal digest of
a REAL succinct receipt committed as an engine fixture, and finds that claim in
the spend's unlock script. Local proof exports are checked the same way when
present. If this passes, the wallet's journal->claim math is what rusty-kaspa's
tag-0x21 precompile asserts.
"""
import binascii
import hashlib
import os
import re
import struct
import unittest

from wallet import pqvault as pv

# Real receipt material. The committed fixture is an August 2026 v1 receipt
# (its guest image has since been superseded; the claim maths does not depend
# on the image). Local proof exports are checked too, when present.
_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ART_DIRS = [os.path.join(_REPO, "prover", "proof-export", n)
            for n in ("mldsa", "slhdsa", "wallet")]
E2E_FIXTURE = os.path.join(_REPO, "wallet", "conformance", "fixtures", "fixture_e2e.rs")
E2E_IMAGE_ID = "b27473636e07e8630b9d838f00723e363a9e65aa21276a508929025d2eac21eb"


def read_hex(d, name):
    with open(os.path.join(d, name + ".hex")) as f:
        return binascii.unhexlify(f.read().strip().replace("\n", ""))


class TestScriptNum(unittest.TestCase):
    def test_vectors(self):
        # Mirrors serialize_i64: minimal LE, sign byte when top bit set.
        cases = {
            0: b"",
            1: b"\x01",
            2: b"\x02",
            127: b"\x7f",
            128: b"\x80\x00",
            255: b"\xff\x00",
            256: b"\x00\x01",
            32767: b"\xff\x7f",
            32768: b"\x00\x80\x00",
            5_000_000_000: b"\x00\xf2\x05\x2a\x01",
        }
        for v, want in cases.items():
            self.assertEqual(pv.scriptnum_encode(v), want, "value %d" % v)

    def test_negative_refused(self):
        with self.assertRaises(ValueError):
            pv.scriptnum_encode(-1)


class TestPushes(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(pv.push_data(b""), b"\x00")
        self.assertEqual(pv.push_data(b"\xaa"), b"\x01\xaa")
        self.assertEqual(pv.push_data(b"x" * 75)[:1], b"\x4b")
        self.assertEqual(pv.push_data(b"x" * 76)[:2], b"\x4c\x4c")
        self.assertEqual(pv.push_data(b"x" * 255)[:2], b"\x4c\xff")
        self.assertEqual(pv.push_data(b"x" * 256)[:3], b"\x4d\x00\x01")
        big = pv.push_data(b"x" * 70000)
        self.assertEqual(big[:5], b"\x4e" + struct.pack("<I", 70000))


class TestClaimMath(unittest.TestCase):
    def test_claim_digest_matches_committed_receipt(self):
        with open(E2E_FIXTURE) as f:
            text = f.read()

        def const(name):
            return re.search(r'const %s: &str = "([0-9a-f]+)"' % name, text).group(1)

        claim = pv.receipt_claim_digest(binascii.unhexlify(E2E_IMAGE_ID),
                                        binascii.unhexlify(const("JOURNAL_DIGEST_HEX")))
        self.assertIn(E2E_IMAGE_ID, const("REDEEM_HEX"))
        self.assertIn(claim.hex(), const("UNLOCK_A_HEX"))

    def test_claim_digest_matches_local_exports(self):
        checked = 0
        for d in ART_DIRS:
            if not os.path.isdir(d):
                continue
            image = read_hex(d, "image")
            journal_digest = read_hex(d, "journal")
            claim = read_hex(d, "claim")
            got = pv.receipt_claim_digest(image, journal_digest)
            self.assertEqual(got, claim, "claim mismatch in %s" % d)
            checked += 1
        if not checked:
            self.skipTest("no local proof export")

    def test_tagged_struct_shape(self):
        # Deterministic, order-sensitive: swapping digests must change output.
        a, b = b"\x01" * 32, b"\x02" * 32
        self.assertNotEqual(pv.tagged_struct("t", [a, b], []),
                            pv.tagged_struct("t", [b, a], []))
        self.assertNotEqual(pv.tagged_struct("t", [a], [1]),
                            pv.tagged_struct("t", [a], [2]))


class TestJournal(unittest.TestCase):
    def outputs(self, a1=5_000_000_000, a2=4_000_000_000):
        spk1 = pv.spk_to_bytes(0, b"\xaa" * 35)
        spk2 = pv.spk_to_bytes(0, b"\xbb" * 35)
        return [(spk1, a1), (spk2, a2)]

    def test_length_and_determinism(self):
        p = pv.journal_preimage(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32,
                                0, 10_000_000_000, self.outputs())
        self.assertEqual(len(p), pv.JOURNAL_LEN)
        p2 = pv.journal_preimage(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32,
                                 0, 10_000_000_000, self.outputs())
        self.assertEqual(p, p2)

    def test_injectivity_boundary_cases(self):
        # The classic variable-length pitfall: (idx=1, amt=0x0203...) vs
        # (idx=0x0102, amt=...) must produce different preimages because each
        # variable field is hashed to fixed width first.
        base = dict(scheme=pv.SCHEME_MLDSA44, pk_hash=b"\x11" * 32,
                    outpoint_txid=b"\x22" * 32, outputs=self.outputs())
        p1 = pv.journal_preimage(outpoint_index=0x01, input_amount=0x0203,
                                 **base)
        p2 = pv.journal_preimage(outpoint_index=0x0102, input_amount=0x03,
                                 **base)
        self.assertNotEqual(p1, p2)

    def test_every_field_matters(self):
        base = dict(scheme=pv.SCHEME_MLDSA44, pk_hash=b"\x11" * 32,
                    outpoint_txid=b"\x22" * 32, outpoint_index=1,
                    input_amount=7, outputs=self.outputs())
        ref = pv.journal_preimage(**base)
        for k, v in [("scheme", pv.SCHEME_FALCON512), ("pk_hash", b"\x12" * 32),
                     ("outpoint_txid", b"\x23" * 32), ("outpoint_index", 2),
                     ("input_amount", 8), ("outputs", self.outputs(a2=1))]:
            mod = dict(base)
            mod[k] = v
            self.assertNotEqual(pv.journal_preimage(**mod), ref, k)

    def test_spk_version_is_big_endian(self):
        # Regression for the 2 Aug conformance finding: SpkEncoding uses
        # version.to_be_bytes(). Version 0 masks the difference; use 1.
        self.assertEqual(pv.spk_to_bytes(1, b"\xaa")[:2], b"\x00\x01")
        self.assertNotEqual(pv.spk_to_bytes(1, b"\xaa"),
                            b"\x01\x00" + b"\xaa")

    def test_two_outputs_enforced(self):
        with self.assertRaises(AssertionError):
            pv.journal_preimage(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32,
                                0, 1, [(b"x", 1)])


class TestPolicy(unittest.TestCase):
    def hashes(self, n):
        return sorted(hashlib.sha256(bytes([i])).digest() for i in range(n))

    def test_single_and_threshold(self):
        h1 = pv.policy_hash(1, 1, self.hashes(1))
        h23 = pv.policy_hash(2, 3, self.hashes(3))
        self.assertEqual(len(h1), 32)
        self.assertNotEqual(h1, h23)
        # K is part of the commitment: 2-of-3 differs from 3-of-3
        self.assertNotEqual(pv.policy_hash(3, 3, self.hashes(3)), h23)

    def test_canonical_form_enforced(self):
        hs = self.hashes(3)
        with self.assertRaises(ValueError):
            pv.policy_hash(2, 3, list(reversed(hs)))      # unsorted
        with self.assertRaises(ValueError):
            pv.policy_hash(2, 3, [hs[0], hs[0], hs[1]])   # duplicate key
        with self.assertRaises(ValueError):
            pv.policy_hash(4, 3, hs)                      # K > N
        with self.assertRaises(ValueError):
            pv.policy_hash(1, 9, self.hashes(9))          # N over bound
        with self.assertRaises(ValueError):
            pv.policy_hash(0, 1, self.hashes(1))          # K = 0

    def test_known_construction(self):
        hs = self.hashes(2)
        want = hashlib.sha256(bytes([pv.POLICY_TYPE_THRESHOLD, 1, 2])
                              + hs[0] + hs[1]).digest()
        self.assertEqual(pv.policy_hash(1, 2, hs), want)


class TestScripts(unittest.TestCase):
    def params(self, lock=470_000_000):
        return pv.VaultParams(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x33" * 32,
                              b"\x44" * 32, b"\x55" * 32, lock)

    def test_redeem_structure(self):
        r = pv.redeem_script(self.params())
        self.assertEqual(r[0], pv.OP_IF)
        # Path B pushes its own truthy INSIDE the else branch; Path A's
        # truthy comes from OpZkPrecompile itself (clean-stack rule).
        self.assertEqual(r[-1], pv.OP_ENDIF)
        self.assertEqual(r[-2], pv.OP_1)
        self.assertIn(pv.OP_ZKPRECOMPILE, r)
        self.assertIn(pv.OP_CHECKLOCKTIMEVERIFY, r)
        # tag pushed as data (0x01 0x21) immediately before the precompile
        i = r.index(pv.OP_ZKPRECOMPILE)
        self.assertEqual(r[i - 2:i], bytes([0x01, pv.ZK_TAG_R0_SUCCINCT]))
        # hashfn pushed as a 1-byte data push of 0x01, before control? no:
        # order ... image, control, hashfn, tag, op: check hashfn push
        self.assertEqual(r[i - 4:i - 2], bytes([0x01, pv.HASHFN_POSEIDON2]))

    def test_redeem_fits_element_and_script_caps(self):
        r = pv.redeem_script(self.params())
        self.assertLess(len(r), 1000)   # tiny; the seal lives in the unlock

    def test_p2sh(self):
        r = pv.redeem_script(self.params())
        spk, h = pv.p2sh_script_public_key(r)
        self.assertEqual(len(spk), 35)
        self.assertEqual(spk[0], pv.OP_BLAKE2B)
        self.assertEqual(spk[1], 0x20)
        self.assertEqual(spk[-1], pv.OP_EQUAL)
        self.assertEqual(h, hashlib.blake2b(r, digest_size=32).digest())

    def test_unlock_path_a_layout(self):
        r = pv.redeem_script(self.params())
        seal = b"\x66" * 222_668
        u = pv.unlock_script_path_a(b"\x01" * 32, 5, b"\x02" * 64, seal, r)
        # seal must be a PUSHDATA4 (222,668 > 65,535)
        self.assertIn(bytes([pv.OP_PUSHDATA4]) + struct.pack("<I", len(seal)),
                      u)
        # selector OP_1 sits right before the redeem push
        rp = pv.push_data(r)
        self.assertTrue(u.endswith(bytes([pv.OP_1]) + rp))
        # combined scripts stay under the post-Toccata script cap
        self.assertLess(len(u) + len(r), 1_000_000)

    def test_unlock_path_b_layout(self):
        r = pv.redeem_script(self.params())
        u = pv.unlock_script_path_b(b"\x77" * 32, r)
        self.assertTrue(u.startswith(pv.push_data(b"\x77" * 32)))
        self.assertIn(bytes([pv.OP_0]), u)

    def test_vault_address_is_p2sh_of_redeem(self):
        from wallet import kaspa_address
        p = self.params()
        for net in ("testnet", "mainnet"):
            addr = pv.vault_address(p, net)
            self.assertTrue(addr.startswith(kaspa_address.PREFIXES[net] + ":"))
            ver, h = kaspa_address.decode_address(addr)
            self.assertEqual(ver, kaspa_address.VERSION_P2SH)
            _, redeem_hash = pv.p2sh_script_public_key(pv.redeem_script(p))
            self.assertEqual(h, redeem_hash)

    def test_control_digests_multiple_of_32(self):
        r = pv.redeem_script(self.params())
        with self.assertRaises(ValueError):
            pv.unlock_script_path_a(b"\x01" * 32, 0, b"\x02" * 33, b"s", r)


class TestFees(unittest.TestCase):
    """The real v1 spend shape, through the single mass model. The weaker
    spend_masses() duplicate was removed (WC-RT-31); these now exercise the
    same function every builder uses."""

    INPUTS = [(223_162, 35, 5_000_000_000)]
    OUTPUTS = [(34, 3_000_000_000), (34, 1_900_000_000)]

    def masses(self):
        return pv.transaction_masses(1, self.INPUTS, self.OUTPUTS, budget_units=2500)

    def test_block_fit_and_capacity(self):
        m = self.masses()
        self.assertTrue(pv.block_fit_full(m))
        # compute is the binding constraint and allows exactly one per block
        self.assertLess(m["compute"], pv.BLOCK_COMPUTE_LIMIT)
        self.assertGreater(m["compute"], pv.BLOCK_COMPUTE_LIMIT // 2)

    def test_fee_magnitude(self):
        fee = pv.min_relay_fee_sompi(self.masses()["normalized"])
        kas = fee / pv.SOMPI_PER_KAS
        self.assertGreater(kas, 0.40)
        self.assertLess(kas, 0.55)

    def test_sigop_declaration_covers_zk_cost(self):
        self.assertGreaterEqual(pv.SIGOPS_FOR_PQ_VERIFY * pv.MASS_PER_SIG_OP,
                                pv.ZK_R0_SUCCINCT_GRAMS)

    def test_compute_budget_is_charged_per_input(self):
        # The removed duplicate forgot this and under-reported multi-input
        # spends by 100 * budget * (n - 1) grams.
        one = pv.transaction_masses(1, [(100, 34, 10**9)], [(34, 9 * 10**8)], budget_units=10)
        two = pv.transaction_masses(1, [(100, 34, 10**9)] * 2, [(34, 19 * 10**8)], budget_units=10)
        self.assertEqual(two["compute"] - one["compute"],
                         (two["size"] - one["size"]) + 10 * pv.GRAMS_PER_COMPUTE_BUDGET_UNIT)


class TestRecoveryLockEncoding(unittest.TestCase):
    """WC-RT-27. The Path B horizon must be ScriptNum, not a truncated
    little-endian integer. The old encoding turned every horizon at or above
    2^31 into a negative number (CLTV rejects it, so Path B is dead) and 2^31
    itself into negative zero (CLTV passes against anything, so the timelock
    is GONE). Kaspa's DAA reaches 2^31 in about five years."""

    def params(self, lock):
        return pv.VaultParams(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32,
                              b"\x33" * 32, b"\x44" * 32, lock)

    def pushed_lock(self, lock):
        # The Path B branch opens with the lock-time push.
        frag = pv.path_b_fragment(self.params(lock))
        n = frag[0]
        self.assertLessEqual(n, 75, "expected a direct push")
        return frag[1:1 + n]

    def test_horizons_below_2_31_are_unchanged(self):
        # The vaults already funded must keep deriving the same address.
        import struct
        for lock in (470_000_000, 536_200_000, 536_300_000, 540_720_000):
            old = struct.pack("<Q", lock).rstrip(b"\x00") or b"\x00"
            self.assertEqual(self.pushed_lock(lock), old,
                             "address would change for horizon %d" % lock)

    def test_high_bit_horizons_get_a_sign_byte(self):
        for lock in (128, 255, 32768, 2 ** 31, 3_000_000_000, 2 ** 39):
            got = self.pushed_lock(lock)
            self.assertEqual(got[-1] & 0x80, 0,
                             "horizon %d still encodes as negative" % lock)
            self.assertEqual(pv.scriptnum_decode(got) if hasattr(pv, "scriptnum_decode")
                             else int.from_bytes(got, "little"), lock)

    def test_two_to_the_31_is_not_negative_zero(self):
        # The worst case: the old encoding was 00000080, which reads as 0, so
        # CLTV passed against any lock time and the vault was sweepable by
        # anyone holding the preimage the moment it was funded.
        self.assertNotEqual(self.pushed_lock(2 ** 31), bytes.fromhex("00000080"))
        self.assertEqual(self.pushed_lock(2 ** 31), bytes.fromhex("0000008000"))

    def test_out_of_range_horizon_is_refused(self):
        with self.assertRaises(ValueError):
            self.params(2 ** 63)
        with self.assertRaises(ValueError):
            self.params(-1)


class TestUnlockPairingGuard(unittest.TestCase):
    """WC-RT-28/29. Pairing a redeem script with a witness built for different
    params fails deep inside the precompile with an unhelpful error, so the
    helper rebuilds and compares rather than trusting what it is handed."""

    def make(self, witness, lock=470_000_000):
        return pv.VaultParams(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32,
                              b"\x33" * 32, b"\x44" * 32, lock,
                              control_id_in_witness=witness)

    def test_mismatched_shape_is_refused(self):
        a, b = self.make(True), self.make(False)
        with self.assertRaises(ValueError):
            pv.unlock_script_path_a_for(a, b"\x01" * 32, 0, b"", b"", pv.redeem_script(b))

    def test_mismatched_horizon_is_refused(self):
        a, b = self.make(True), self.make(True, lock=470_000_001)
        with self.assertRaises(ValueError):
            pv.unlock_script_path_a_for(a, b"\x01" * 32, 0, b"", b"", pv.redeem_script(b))

    def test_matching_params_are_accepted(self):
        a = self.make(True)
        pv.unlock_script_path_a_for(a, b"\x01" * 32, 0, b"", b"", pv.redeem_script(a))


class TestControlIdPlacement(unittest.TestCase):
    """control_id in the witness rather than the redeem script. The property
    that matters is that the ADDRESS stops committing to it, so a consensus
    change to ALLOWED_CONTROL_ROOT costs a re-proof instead of the funds.
    Engine-verified in wallet/conformance/witness_control_conformance.rs."""

    def params(self, witness):
        return pv.VaultParams(
            scheme=pv.SCHEME_MLDSA44, pk_hash=b"\x11" * 32, image_id=b"\x22" * 32,
            control_id=b"\x33" * 32, recovery_hash=b"\x44" * 32,
            recovery_lock_time=470_000_000, control_id_in_witness=witness)

    def test_default_is_the_witness_form(self):
        p = pv.VaultParams(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32,
                           b"\x33" * 32, b"\x44" * 32, 470_000_000)
        self.assertTrue(p.control_id_in_witness)

    def test_witness_form_address_does_not_commit_to_control_id(self):
        a = self.params(True)
        b = pv.VaultParams(pv.SCHEME_MLDSA44, a.pk_hash, a.image_id, b"\x99" * 32,
                           a.recovery_hash, a.recovery_lock_time, control_id_in_witness=True)
        self.assertEqual(pv.vault_address(a), pv.vault_address(b),
                         "witness form must not put control_id in the address")

    def test_legacy_form_address_does_commit_to_control_id(self):
        a = self.params(False)
        b = pv.VaultParams(pv.SCHEME_MLDSA44, a.pk_hash, a.image_id, b"\x99" * 32,
                           a.recovery_hash, a.recovery_lock_time, control_id_in_witness=False)
        self.assertNotEqual(pv.vault_address(a), pv.vault_address(b))

    def test_the_two_forms_are_different_vaults(self):
        self.assertNotEqual(pv.vault_address(self.params(True)),
                            pv.vault_address(self.params(False)))

    def test_witness_redeem_is_shorter_and_uses_the_alt_stack(self):
        w, l = pv.redeem_script(self.params(True)), pv.redeem_script(self.params(False))
        self.assertLess(len(w), len(l))
        self.assertIn(pv.OP_TOALTSTACK, w)
        self.assertIn(pv.OP_FROMALTSTACK, w)
        self.assertNotIn(pv.OP_TOALTSTACK, l)
        # The 32-byte constant is gone from the witness-form script.
        self.assertNotIn(b"\x33" * 32, w)
        self.assertIn(b"\x33" * 32, l)

    def test_unlock_helper_pairs_the_right_shapes(self):
        # The unlock embeds the redeem, which in the legacy form also contains
        # control_id, so a bare "is it in there" check proves nothing. What
        # distinguishes the witness form is control_id pushed IMMEDIATELY
        # before the Path A selector.
        marker = pv.push_data(b"\x33" * 32) + bytes([pv.OP_1])
        for witness in (True, False):
            p = self.params(witness)
            r = pv.redeem_script(p)
            u = pv.unlock_script_path_a_for(p, b"\x01" * 32, 5, b"\x02" * 64, b"\x03" * 800, r)
            self.assertEqual(marker in u, witness,
                             "witness=%s unlock has the wrong shape" % witness)

    def test_witness_unlock_is_exactly_one_push_longer(self):
        p = self.params(True)
        r = pv.redeem_script(p)
        args = (b"\x01" * 32, 5, b"\x02" * 64, b"\x03" * 800, r)
        with_cid = pv.unlock_script_path_a(*args, control_id=p.control_id)
        without = pv.unlock_script_path_a(*args)
        self.assertEqual(len(with_cid) - len(without), 33)  # OP_DATA_32 + 32

    def test_bad_control_id_length_rejected(self):
        with self.assertRaises(ValueError):
            pv.unlock_script_path_a(b"\x01" * 32, 0, b"", b"", b"", control_id=b"\x33" * 31)


class TestSpendMassBudget(unittest.TestCase):
    """The declared compute budget is charged into compute mass at 100 grams
    per unit, and a real Path A spend already sits near the per-block compute
    limit. Padding the budget "for safety" makes the transaction unminable,
    which is the opposite of safe. These pin that the measured 2,500 fits and
    that a padded 3,000 does not."""

    # A real succinct receipt: 222,668-byte seal plus the other tag-0x21
    # fields and the redeem script.
    SIG_SCRIPT = 223_000
    OUT_SPKS = [34, 34]

    def masses_for(self, budget):
        return pv.transaction_masses(
            1, [(self.SIG_SCRIPT, 35, 5_000_000_000)],
            [(n, 2_450_000_000) for n in self.OUT_SPKS], budget_units=budget)

    def test_measured_budget_fits_a_block(self):
        m = self.masses_for(pv.compute_budget_units())
        self.assertTrue(pv.block_fit_full(m), m)
        self.assertLessEqual(m["compute"], pv.BLOCK_COMPUTE_LIMIT)
        self.assertLessEqual(m["transient"], pv.BLOCK_TRANSIENT_LIMIT)

    def test_padded_budget_does_not_fit(self):
        self.assertFalse(pv.block_fit_full(self.masses_for(3000)))

    def test_headroom_is_small_and_known(self):
        # Roughly 5% of the block's compute limit. If this moves a lot,
        # something upstream changed and the fee model needs re-deriving.
        m = self.masses_for(pv.compute_budget_units())
        headroom = pv.BLOCK_COMPUTE_LIMIT - m["compute"]
        self.assertGreater(headroom, 0)
        self.assertLess(headroom, 40_000, "unexpected compute headroom: %d" % headroom)

    def test_storage_mass_is_dominated_by_the_smallest_output(self):
        # KIP-9 prices UTXO proliferation, so it depends on the AMOUNTS and
        # barely on the bytes. Pinned against consensus by
        # wallet/conformance/sighash_conformance.rs.
        one_big = pv.storage_mass([(35, 5_000_000_000)], [(34, 4_900_000_000)])
        with_dust = pv.storage_mass([(35, 5_000_000_000)],
                                    [(34, 4_899_999_000), (34, 1000)])
        self.assertLess(one_big, 100)
        self.assertGreater(with_dust, 100_000_000)

    def test_storage_mass_relaxed_paths(self):
        # |O| = 1, |I| = 1 and |O| = |I| = 2 use the harmonic form on both
        # sides; anything else uses the arithmetic mean for inputs.
        self.assertEqual(pv.storage_mass([(34, 1_000_000_000)] * 3,
                                         [(34, 2_900_000_000)]), 0)
        self.assertEqual(pv.storage_mass([(34, 1_000_000_000), (34, 2_000_000_000)],
                                         [(34, 1_400_000_000), (34, 1_500_000_000)]), 0)

    def test_plurality_counts_hundred_byte_units(self):
        self.assertEqual(pv.utxo_plurality(34), 1)     # standard P2PK
        self.assertEqual(pv.utxo_plurality(35), 1)     # standard P2SH
        self.assertEqual(pv.utxo_plurality(37), 1)     # 63 + 37 == 100 exactly
        self.assertEqual(pv.utxo_plurality(38), 2)
        self.assertEqual(pv.utxo_plurality(200), 3)

    def test_gate_refuses_an_unminable_spend(self):
        real = [(223_162, 35, 5_000_000_000)]
        outs = [(34, 3_000_000_000), (34, 1_900_000_000)]
        pv.gate_spend(1, real, outs, 100_000_000, budget_units=2500)   # fine
        with self.assertRaises(ValueError) as cm:
            pv.gate_spend(1, real, outs, 100_000_000, budget_units=3000)
        self.assertIn("compute mass", str(cm.exception))

    def test_gate_refuses_a_dust_storm(self):
        outs = [(34, 1000)] * 20 + [(34, 4_899_980_000)]
        fee = 5_000_000_000 - sum(a for _, a in outs)
        with self.assertRaises(ValueError) as cm:
            pv.gate_spend(1, [(35, 35, 5_000_000_000)], outs, fee, budget_units=10)
        self.assertIn("storage mass", str(cm.exception))

    def test_gate_refuses_an_underpaid_fee(self):
        outs = [(34, 3_000_000_000), (34, 1_999_999_000)]
        with self.assertRaises(ValueError) as cm:
            pv.gate_spend(1, [(223_162, 35, 5_000_000_000)], outs, 1000, budget_units=2500)
        self.assertIn("minimum relay fee", str(cm.exception))

    def test_relay_floor_ignores_storage_mass(self):
        """WC-RT-69. The v2.1.0 mempool prices the relay fee on
        max(compute, normalized transient) and leaves storage out
        (mining/src/mempool/check_transaction_standard.rs), so a gate that
        priced storage into the floor refused small-amount spends the network
        relays: recovering a 0.03 KAS vault wanted 0.052 KAS of fee out of
        0.03 KAS, so the shape could never run. The floor is now the mempool's
        fee_mass; storage stays a block-fit limit."""
        # v1 Path B recovery of a 0.03 KAS vault: small unlock, one small
        # output. Storage mass explodes, compute and transient do not.
        sig, spk_in, out_spk, held = 1_830, 35, 34, 3_000_000
        out_amt = 2_594_000
        fee = held - out_amt
        m = pv.transaction_masses(1, [(sig, spk_in, held)], [(out_spk, out_amt)],
                                  budget_units=10)
        self.assertGreater(m["storage"], m["fee_mass"],
                           "this shape only proves the point if storage dominates")
        floor = pv.min_relay_fee_sompi(m["fee_mass"])
        old_floor = pv.min_relay_fee_sompi(m["normalized"])
        self.assertLess(floor, old_floor)
        self.assertEqual(fee, floor, "this shape is the knife edge: the fee "
                         "the vault can spare is exactly the mempool floor")
        self.assertGreater(old_floor, held,
                           "the old floor was more than the vault held")
        # The gate now accepts it.
        pv.gate_spend(1, [(sig, spk_in, held)], [(out_spk, out_amt)],
                      fee, budget_units=10)

    def test_fee_mass_leaves_storage_out(self):
        m = pv.transaction_masses(1, [(100, 34, 10**9)], [(34, 9 * 10**8)],
                                  budget_units=10)
        nt = -(-m["transient"] * pv.BLOCK_COMPUTE_LIMIT // pv.BLOCK_TRANSIENT_LIMIT)
        self.assertEqual(m["fee_mass"], max(m["compute"], nt))
        self.assertEqual(m["normalized"],
                         max(m["compute"], nt, m["storage"]))

    def test_gate_refuses_value_that_is_not_conserved(self):
        """WC-RT-49. gate_spend claimed every builder went through it and that
        it refused anything unrelayable, but it never compared inputs to
        outputs plus fee, so a builder bug that inflated an output was waved
        through by the one function meant to catch it."""
        with self.assertRaises(ValueError) as cm:
            pv.gate_spend(1, [(100, 34, 1_000_000_000)],
                          [(34, 900_000_000_000)], 1_000_000, budget_units=10)
        self.assertIn("not conserved", str(cm.exception))

    def test_gate_refuses_a_zero_output(self):
        with self.assertRaises(ValueError):
            pv.gate_spend(1, [(100, 34, 1_000_000_000)],
                          [(34, 999_000_000), (34, 0)], 1_000_000, budget_units=10)

    def test_storage_mass_does_not_divide_by_zero(self):
        # WC-RT-48: consensus clamps the input mean at 1; we did not, and the
        # caller got a ZeroDivisionError from inside the mass model.
        self.assertEqual(pv.storage_mass([(500, 1)] * 3, [(35, 1000)] * 3), 0)

    def test_compute_mass_counts_the_spk_version(self):
        # Consensus charges 2 + script_len per output, not script_len.
        m = pv.transaction_masses(1, [(0, 34, 1_000_000_000)],
                                  [(34, 900_000_000)], budget_units=10)
        expected_spk = (2 + 34) * pv.MASS_PER_SPK_BYTE
        self.assertEqual(m["compute"], m["size"] + expected_spk + 10 * 100)

    def test_serialized_size_is_not_the_wire_size(self):
        # Pinned against consensus by wallet/conformance/sighash_conformance.rs.
        self.assertEqual(pv.estimated_serialized_size(1, [0], [34, 34]), 252)
        self.assertEqual(pv.estimated_serialized_size(0, [0], [34, 34]), 250)
        self.assertEqual(pv.estimated_serialized_size(1, [223_000], [34, 34]), 223_252)


if __name__ == "__main__":
    unittest.main()
