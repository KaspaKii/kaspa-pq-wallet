#!/usr/bin/env python3
"""Property and negative tests: journal injectivity, harden, gate, runbook."""
from __future__ import annotations

import os
import tempfile
import unittest

from wallet.harden import (
    HardenError,
    ct_eq,
    read_json_limited,
    require_file_mode,
    require_hex32,
    require_safe_filename,
    write_secret_file,
)
from wallet.ma_journal import JOURNAL_LEN_MA, journal_digest, journal_preimage, spk_serialized
from wallet.network import Policy
from wallet.pqvault import scriptnum_encode, sha256


def mk_pre(**kw):
    base = dict(
        policy_hash=b"\x01" * 32,
        outpoint_txid=b"\x02" * 32,
        outpoint_index=0,
        vault_kas_in=100,
        token_in_spk=spk_serialized(b"tin"),
        token_out_spk=spk_serialized(b"tout"),
        token_cov_id=b"\x03" * 32,
        outputs=[(spk_serialized(b"a"), 1), (spk_serialized(b"b"), 2)],
    )
    base.update(kw)
    return journal_preimage(
        base["policy_hash"], base["outpoint_txid"], base["outpoint_index"],
        base["vault_kas_in"], base["token_in_spk"], base["token_out_spk"],
        base["token_cov_id"], base["outputs"])


class TestJournalProperties(unittest.TestCase):
    def test_length_always_257(self):
        for i in range(50):
            pre = mk_pre(outpoint_index=i, vault_kas_in=i * 7 + 1,
                         token_in_spk=spk_serialized(b"x" * (i % 5 + 1)),
                         token_out_spk=spk_serialized(b"y" * (i % 3 + 1)))
            self.assertEqual(len(pre), JOURNAL_LEN_MA)

    def test_injective_on_each_field(self):
        base = mk_pre()
        variants = [
            mk_pre(policy_hash=b"\x01" * 31 + b"\x02"),
            mk_pre(outpoint_txid=b"\x02" * 31 + b"\x03"),
            mk_pre(outpoint_index=1),
            mk_pre(vault_kas_in=101),
            mk_pre(token_in_spk=spk_serialized(b"tin2")),
            mk_pre(token_out_spk=spk_serialized(b"tout2")),
            mk_pre(token_cov_id=b"\x03" * 31 + b"\x04"),
            mk_pre(outputs=[(spk_serialized(b"a"), 1), (spk_serialized(b"b"), 3)]),
            mk_pre(outputs=[(spk_serialized(b"a"), 1), (spk_serialized(b"c"), 2)]),
        ]
        for v in variants:
            self.assertNotEqual(base, v)
            self.assertNotEqual(journal_digest(base), journal_digest(v))

    def test_boundary_shift_rejected_or_distinct(self):
        # (idx=1, amt=2) vs (idx=12, amt=empty-ish) must not collide
        a = mk_pre(outpoint_index=1, vault_kas_in=2)
        b = mk_pre(outpoint_index=12, vault_kas_in=0)
        self.assertNotEqual(a, b)

    def test_scriptnum_minimal(self):
        self.assertEqual(scriptnum_encode(0), b"")
        self.assertEqual(scriptnum_encode(127), b"\x7f")
        self.assertEqual(scriptnum_encode(128), b"\x80\x00")


class TestHarden(unittest.TestCase):
    def test_ct_eq(self):
        self.assertTrue(ct_eq(b"abc", b"abc"))
        self.assertFalse(ct_eq(b"abc", b"abd"))

    def test_hex32(self):
        require_hex32("ab" * 32)
        with self.assertRaises(HardenError):
            require_hex32("ab" * 31)
        with self.assertRaises(HardenError):
            require_hex32("zz" * 32)

    def test_filename(self):
        require_safe_filename("pins.json")
        for bad in ("../x", "/etc/passwd", "a/b", "", "."):
            with self.assertRaises(HardenError):
                require_safe_filename(bad)

    def test_json_limit(self):
        td = tempfile.mkdtemp()
        p = os.path.join(td, "big.json")
        with open(p, "w") as f:
            f.write("[" + ",".join(["1"] * 100000) + "]")
        with self.assertRaises(HardenError):
            read_json_limited(p, max_bytes=100)

    def test_secret_file_mode(self):
        td = tempfile.mkdtemp()
        p = os.path.join(td, "s.bin")
        write_secret_file(p, b"secret", exclusive=True)
        require_file_mode(p)
        os.chmod(p, 0o644)
        with self.assertRaises(HardenError):
            require_file_mode(p)


class TestPolicyNegative(unittest.TestCase):
    def test_krc20_spend_disabled(self):
        p = Policy()
        with self.assertRaises(Exception):
            p.require_krc20_spend()

    def test_unknown_network(self):
        p = Policy()
        with self.assertRaises(Exception):
            p.require_network("regtest")


class TestTokenRunbookPin(unittest.TestCase):
    def test_pin_roundtrip(self):
        from wallet.tn10.token_runbook import main
        td = tempfile.mkdtemp()
        art = os.path.join(td, "art.json")
        # minimal final artifact
        import json
        fields = ["amount", "owner", "owner_scheme", "borrow_scheme",
                  "borrow_guard", "extension_commitment"]
        state_len = 8 + 1 + 32 + 1 + 1 + 1 + 1 + 32 + 1 + 32  # pushes
        # simpler: encode via TokenTemplate
        from wallet.kcc20 import TokenTemplate, encode_final_state
        t = TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final",
                          template_hash=b"\xaa" * 32)
        st = encode_final_state(1, b"\x00" * 32, 3, 0, b"\x00" * 32, b"\x00" * 32)
        bytecode = t.prefix + st + t.suffix
        art_obj = {"contracts": {"KCC20": {
            "runtime_state": {"fields": [{"name": n} for n in fields]},
            "entries": {"transfer": {}, "transfer_delegator": {}},
            "compiled": {
                "bytecode": bytecode.hex(),
                "state_span": {"offset": len(t.prefix), "len": len(st)},
                "template_hash": t.template_hash.hex(),
            },
        }}}
        with open(art, "w") as f:
            json.dump(art_obj, f)
        pins = os.path.join(td, "pins.json")
        csum = os.path.join(td, "pins.sha256")
        rc = main(["pin", "--artifact", art, "--name", "tok",
                   "--pins", pins, "--checksum", csum])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(pins))
        self.assertTrue(os.path.exists(csum))


if __name__ == "__main__":
    unittest.main()
