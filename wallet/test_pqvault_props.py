#!/usr/bin/env python3
"""Property / fuzz tests for pqvault. Deterministic (seeded), stdlib only.

    python3 -m unittest wallet.test_pqvault_props -v

These complement the fixed-vector unit tests and the engine conformance
suite with randomized invariants: ScriptNum round-trips, push parse-back,
journal injectivity, and policy-hash canonical-form robustness.
"""
import hashlib
import random
import struct
import unittest

from wallet import pqvault as pv

SEED = 0xC0FFEE  # fixed for reproducibility (no wall-clock/entropy in tests)


# ---- reference decoders (independent of pqvault's encoders) ----

def scriptnum_decode(b):
    """Decode Kaspa minimal ScriptNum (non-negative domain) back to int."""
    if not b:
        return 0
    v = 0
    for i, byte in enumerate(b):
        v |= byte << (8 * i)
    # strip the sign byte if present (top bit convention)
    return v


def parse_one_push(script, i):
    """Parse a single data push at offset i; return (data, next_i)."""
    op = script[i]
    i += 1
    if op == 0x00:
        return b"", i
    if op <= 0x4B:
        n = op
    elif op == 0x4C:
        n = script[i]; i += 1
    elif op == 0x4D:
        n = struct.unpack_from("<H", script, i)[0]; i += 2
    elif op == 0x4E:
        n = struct.unpack_from("<I", script, i)[0]; i += 4
    else:
        raise ValueError("not a push opcode: %#x" % op)
    return script[i:i + n], i + n


class TestScriptNumProps(unittest.TestCase):
    def test_roundtrip_random(self):
        rnd = random.Random(SEED)
        for _ in range(20000):
            v = rnd.randrange(0, 2 ** rnd.randrange(1, 63))
            enc = pv.scriptnum_encode(v)
            self.assertEqual(scriptnum_decode(enc), v, "roundtrip %d" % v)

    def test_minimality(self):
        # No non-zero encoding ends in a 0x00 byte unless it is the sign byte
        # (i.e. the preceding byte has its top bit set).
        rnd = random.Random(SEED + 1)
        for _ in range(20000):
            v = rnd.randrange(1, 2 ** 60)
            enc = pv.scriptnum_encode(v)
            if len(enc) >= 2 and enc[-1] == 0x00:
                self.assertTrue(enc[-2] & 0x80,
                                "spurious trailing zero for %d: %s" % (v, enc.hex()))

    def test_boundary_values(self):
        for v in [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000,
                  0xFFFF, 0x10000, 2 ** 32 - 1, 2 ** 32, 2 ** 53]:
            self.assertEqual(scriptnum_decode(pv.scriptnum_encode(v)), v)


class TestPushProps(unittest.TestCase):
    def test_parse_back_random(self):
        rnd = random.Random(SEED + 2)
        lengths = [0, 1, 74, 75, 76, 77, 254, 255, 256, 257,
                   65534, 65535, 65536, 65537, 100000]
        for _ in range(3000):
            n = rnd.choice(lengths) if rnd.random() < 0.5 else rnd.randrange(0, 2000)
            data = bytes(rnd.getrandbits(8) for _ in range(n))
            enc = pv.push_data(data)
            back, end = parse_one_push(enc, 0)
            self.assertEqual(back, data, "parse-back len %d" % n)
            self.assertEqual(end, len(enc), "exact consume len %d" % n)

    def test_canonical_minimal_form(self):
        # push_data must pick the SHORTEST push opcode for each length class.
        self.assertEqual(pv.push_data(b"a")[0], 0x01)
        self.assertEqual(pv.push_data(b"a" * 75)[0], 0x4B)
        self.assertEqual(pv.push_data(b"a" * 76)[0], 0x4C)
        self.assertEqual(pv.push_data(b"a" * 256)[0], 0x4D)
        self.assertEqual(pv.push_data(b"a" * 65536)[0], 0x4E)


class TestJournalInjectivityProps(unittest.TestCase):
    def rand_outputs(self, rnd):
        def spk():
            ver = rnd.choice([0, 1, 2])
            return pv.spk_to_bytes(ver, bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(1, 40))))
        return [(spk(), rnd.randrange(0, 2 ** 50)), (spk(), rnd.randrange(0, 2 ** 50))]

    def rand_tuple(self, rnd):
        return dict(
            scheme=rnd.choice([pv.SCHEME_MLDSA44, pv.SCHEME_FALCON512]),
            pk_hash=bytes(rnd.getrandbits(8) for _ in range(32)),
            outpoint_txid=bytes(rnd.getrandbits(8) for _ in range(32)),
            outpoint_index=rnd.randrange(0, 2 ** 32),
            input_amount=rnd.randrange(0, 2 ** 50),
            outputs=self.rand_outputs(rnd),
        )

    def test_no_collisions_over_random_corpus(self):
        rnd = random.Random(SEED + 3)
        seen = {}
        for _ in range(30000):
            t = self.rand_tuple(rnd)
            pre = pv.journal_preimage(**t)
            self.assertEqual(len(pre), pv.JOURNAL_LEN)
            key = pv.journal_digest(pre)
            if key in seen:
                # only allowed if the tuples are genuinely identical
                self.assertEqual(seen[key], t, "digest collision on distinct tuples")
            seen[key] = t

    def test_single_field_perturbation_always_changes_digest(self):
        rnd = random.Random(SEED + 4)
        for _ in range(2000):
            t = self.rand_tuple(rnd)
            base = pv.journal_digest(pv.journal_preimage(**t))
            m = dict(t)
            m["input_amount"] = t["input_amount"] ^ 1  # flip one bit
            self.assertNotEqual(pv.journal_digest(pv.journal_preimage(**m)), base)


class TestPolicyProps(unittest.TestCase):
    def test_canonical_form_and_uniqueness(self):
        rnd = random.Random(SEED + 5)
        for _ in range(5000):
            n = rnd.randrange(1, pv.MAX_POLICY_KEYS + 1)
            k = rnd.randrange(1, n + 1)
            hs = sorted({bytes(rnd.getrandbits(8) for _ in range(32)) for _ in range(n)})
            if len(hs) != n:
                continue  # rare dup draw, skip
            h = pv.policy_hash(k, n, hs)
            self.assertEqual(len(h), 32)
            # unsorted must be rejected
            if n >= 2:
                bad = list(hs)
                bad[0], bad[1] = bad[1], bad[0]
                with self.assertRaises(ValueError):
                    pv.policy_hash(k, n, bad)

    def test_k_is_committed(self):
        rnd = random.Random(SEED + 6)
        for _ in range(2000):
            n = rnd.randrange(2, pv.MAX_POLICY_KEYS + 1)
            hs = sorted({bytes(rnd.getrandbits(8) for _ in range(32)) for _ in range(n)})
            if len(hs) != n:
                continue
            k1 = rnd.randrange(1, n)
            k2 = k1 + 1
            self.assertNotEqual(pv.policy_hash(k1, n, hs), pv.policy_hash(k2, n, hs))


if __name__ == "__main__":
    unittest.main()
