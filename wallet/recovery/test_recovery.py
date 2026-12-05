#!/usr/bin/env python3
"""Tests for Shamir sharing and per-roll recovery derivation.

    python3 -m unittest wallet.recovery.test_recovery -v
"""
import itertools
import random
import unittest

from wallet.recovery import shamir, recovery


class TestShamir(unittest.TestCase):
    def test_roundtrip_all_k_subsets(self):
        rnd = random.Random(0xBEEF)
        secret = bytes(rnd.getrandbits(8) for _ in range(32))
        det = lambda size, _s=[0]: bytes((_s.__setitem__(0, _s[0] + 1) or
                                          ((_s[0] * 37) & 0xff)) for _ in range(size))
        shares = shamir.split(secret, 3, 5, rng=lambda n: bytes(rnd.getrandbits(8) for _ in range(n)))
        # every 3-of-5 subset reconstructs
        for combo in itertools.combinations(shares, 3):
            self.assertEqual(shamir.combine(list(combo)), secret)
        # a 4-subset and the full set also work
        self.assertEqual(shamir.combine(shares[:4]), secret)
        self.assertEqual(shamir.combine(shares), secret)

    def test_below_threshold_does_not_reveal(self):
        # With k=3, any 2 shares must be consistent with many secrets: check
        # that combining 2 shares does NOT return the true secret (almost surely).
        rnd = random.Random(1)
        secret = bytes(rnd.getrandbits(8) for _ in range(16))
        shares = shamir.split(secret, 3, 5, rng=lambda n: bytes(rnd.getrandbits(8) for _ in range(n)))
        self.assertNotEqual(shamir.combine(shares[:2]), secret)

    def test_gf_mul_identities(self):
        self.assertEqual(shamir._mul(0, 123), 0)
        self.assertEqual(shamir._mul(1, 123), 123)
        # a * a^-1 == 1
        for a in (1, 2, 87, 200, 255):
            inv = shamir._div(1, a)
            self.assertEqual(shamir._mul(a, inv), 1)

    def test_rejects_bad_params(self):
        with self.assertRaises(ValueError):
            shamir.split(b"x", 3, 2)          # k > n
        with self.assertRaises(ValueError):
            shamir.split(b"", 2, 3)           # empty
        with self.assertRaises(ValueError):
            shamir.combine([(1, b"aa"), (1, b"bb")])  # duplicate x


class TestRecovery(unittest.TestCase):
    def test_preimage_and_hash_deterministic_and_distinct(self):
        import hashlib
        seed = b"master-recovery-seed-32-bytes-xx!"
        p0 = recovery.recovery_preimage(seed, 0)
        p1 = recovery.recovery_preimage(seed, 1)
        self.assertEqual(len(p0), 32)
        self.assertEqual(p0, recovery.recovery_preimage(seed, 0))   # deterministic
        self.assertNotEqual(p0, p1)                                 # per-roll distinct
        self.assertEqual(recovery.recovery_hash(seed, 0), hashlib.sha256(p0).digest())

    def test_split_combine_matches_preimage(self):
        seed = b"another-master-seed-000000000000"
        shares = recovery.split_preimage(seed, 7, 3, 5)
        self.assertEqual(recovery.combine_preimage(shares[:3]),
                         recovery.recovery_preimage(seed, 7))

    def test_short_seed_rejected(self):
        with self.assertRaises(ValueError):
            recovery.recovery_preimage(b"short", 0)



class TestShamirHardening(unittest.TestCase):
    """WC-RT-47. split never emits x = 0, but combine accepted it, and x = 0
    IS the secret: a share file carrying index 0 is the plaintext. combine
    also had no notion of k, so fewer than k shares returned a plausible wrong
    secret rather than an error."""

    def test_index_zero_is_refused(self):
        with self.assertRaises(ValueError):
            shamir.combine([(0, b"the secret itself")])

    def test_below_threshold_is_refused_when_k_is_known(self):
        secret = bytes(range(32))
        shares = shamir.split(secret, 3, 5)
        with self.assertRaises(ValueError):
            shamir.combine(shares[:2], k=3)
        self.assertEqual(shamir.combine(shares[:3], k=3), secret)

    def test_split_never_emits_index_zero(self):
        for n in (2, 5, 16, 255):
            for x, _ in shamir.split(b"x" * 32, 2, n):
                self.assertNotEqual(x, 0)

    def test_wrong_subset_size_gives_a_wrong_secret_silently_without_k(self):
        # Documenting the residual: the library alone cannot detect this, which
        # is why custody.py checks the reconstructed secret against the
        # committed hash rather than trusting combine.
        secret = bytes(range(32))
        shares = shamir.split(secret, 3, 5)
        self.assertNotEqual(shamir.combine(shares[:2]), secret)


if __name__ == "__main__":
    unittest.main()
