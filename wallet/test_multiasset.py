#!/usr/bin/env python3
"""Tests for multi-asset model, KCC-20 state/SPK, and scheme-0x03 journal."""
from __future__ import annotations

import unittest

from wallet.assets import (
    AssetId,
    AssetKind,
    IdentifierType,
    Inventory,
    TokenPosition,
    classify_artifact_kind,
    coverage_matrix,
    vault_script_hash,
)
from wallet.kcc20 import (
    Kcc20Template,
    TokenTemplateError,
    decode_kcc20_state_tuple,
    encode_kcc20_state,
    parse_pushes,
    require_non_minter_delivery,
)
from wallet.ma_journal import (
    spk_serialized,
    JOURNAL_LEN_MA,
    JOURNAL_VERSION_SCHEME_TOKEN,
    expected_token_out_spk,
    journal_digest,
    journal_preimage,
    outputs_digest,
    verify_token_spend_binding,
)
from wallet.pqvault import VaultParams, ma_journal_reconstruction_fragment, redeem_script
from wallet.token_spend import (
    TokenKrc20NotPq,
    TokenMinterNotVault,
    build_token_spend,
    receive_position,
    refuse_krc20_spend,
    script_hash_owner_from_params,
)

OWNER = bytes(range(32))
DEST = bytes(range(32, 64))
COV = bytes(range(64, 96))
POLICY = b"\x11" * 32
TXID = b"\x22" * 32


def sample_template():
    prefix = b"\xaa" * 7
    suffix = b"\xbb" * 5
    return Kcc20Template(prefix, suffix, template_hash=b"\xcc" * 32)


def sample_params():
    return VaultParams(
        scheme=0x01,
        pk_hash=POLICY,
        image_id=b"\x33" * 32,
        control_id=b"\x44" * 32,
        recovery_hash=b"\x55" * 32,
        recovery_lock_time=500_000_000, token_spend=True,
    )


class TestAssetModel(unittest.TestCase):
    def test_kas_singleton(self):
        a = AssetId(AssetKind.KAS)
        self.assertTrue(a.kind.pq_spendable)
        self.assertTrue(a.kind.consensus_secured)
        self.assertEqual(a.label(), "KAS")

    def test_krc20_not_pq(self):
        a = AssetId(AssetKind.KRC20, ticker="KAT")
        self.assertFalse(a.kind.pq_spendable)
        self.assertFalse(a.kind.consensus_secured)
        inv = Inventory()
        inv.add(TokenPosition(a, 10, consensus_secured=False))
        w = inv.warnings()
        self.assertTrue(any("not PQ" in x or "indexer-only" in x for x in w))

    def test_inventory_roundtrip(self):
        aid = AssetId(AssetKind.KCC20, template_hash=b"\xaa" * 32, covenant_id=COV)
        inv = Inventory(kas_sompi=5)
        inv.add(TokenPosition(aid, 7, outpoints=[(TXID.hex(), 0)],
                              owner_identifier=OWNER))
        text = inv.to_json()
        inv2 = Inventory.from_json(text)
        self.assertEqual(inv2.kas_sompi, 5)
        self.assertEqual(inv2.positions[0].amount, 7)
        self.assertEqual(inv2.positions[0].asset, aid)

    def test_coverage_matrix(self):
        m = coverage_matrix()
        self.assertFalse(m["rows"]["krc20"]["pq_spend"])
        self.assertTrue(m["rows"]["kcc20"]["pq_spend"])
        self.assertEqual(m["rows"]["kcc20"]["engine_conformance"], "unit+journal")

    def test_classify_kcc20(self):
        art = {
            "contracts": {
                "KCC20": {
                    "runtime_state": {"fields": [
                        {"name": "ownerIdentifier"},
                        {"name": "identifierType"},
                        {"name": "amount"},
                        {"name": "isMinter"},
                    ]},
                    "entries": {"__leader_transfer": {}, "__delegate": {}},
                    "compiled": {
                        "bytecode": "aa" + "00" * 40 + "bb",
                        "state_span": {"offset": 1, "len": 40},
                        "template_hash": "cc" * 32,
                    },
                }
            }
        }
        self.assertEqual(classify_artifact_kind(art), AssetKind.KCC20)


class TestKcc20State(unittest.TestCase):
    def test_state_roundtrip(self):
        st = encode_kcc20_state(OWNER, IdentifierType.SCRIPT_HASH, 12345, False)
        owner, it, amt, minter = decode_kcc20_state_tuple(st)
        self.assertEqual(owner, OWNER)
        self.assertEqual(it, IdentifierType.SCRIPT_HASH)
        self.assertEqual(amt, 12345)
        self.assertFalse(minter)

    def test_amount_is_fixed_i64le_not_scriptnum(self):
        st = encode_kcc20_state(OWNER, IdentifierType.PUBKEY, 256, False)
        pushes = parse_pushes(st)
        self.assertEqual(pushes[2], (256).to_bytes(8, "little", signed=True))

    def test_spk_commits_to_state(self):
        t = sample_template()
        a = t.token_spk(OWNER, IdentifierType.SCRIPT_HASH, 1, False)
        b = t.token_spk(DEST, IdentifierType.SCRIPT_HASH, 1, False)
        c = t.token_spk(OWNER, IdentifierType.SCRIPT_HASH, 2, False)
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)

    def test_template_requires_four_fields(self):
        with self.assertRaises(TokenTemplateError):
            Kcc20Template.from_artifact({"contracts": {"X": {
                "runtime_state": {"fields": [{"name": "a"}]},
                "entries": {"__leader_transfer": {}, "__delegate": {}},
                "compiled": {"bytecode": "aa00bb", "state_span": {"offset": 1, "len": 1}},
            }}})

    def test_non_minter_delivery(self):
        require_non_minter_delivery(False)
        with self.assertRaises(Exception):
            require_non_minter_delivery(True)


class TestMaJournal(unittest.TestCase):
    def test_spk_serialization_is_never_inferred(self):
        """AUD-38. A bare script beginning OP_0 OP_0 is byte-identical to a
        version-0 prefix, so guessing whether the argument is already
        serialized hashed it unprefixed. The classification is now the
        caller's to state: raw scripts always get prefixed.

        The residual, stated plainly: require_spk_serialized is only a
        sanity check, and a bare script that mimics the prefix is
        indistinguishable from the real thing by content. That is why the
        caller must state the contract instead of the function guessing it.
        """
        bare = b"\x00\x00" + b"\xaa" * 33          # OP_0 OP_0 then a script
        got = spk_serialized(bare)
        self.assertEqual(got, b"\x00\x00" + bare,
                         "a raw script must be prefixed whatever it starts with")
        self.assertNotEqual(got, bare)
        from wallet.ma_journal import require_spk_serialized
        # The sanity check accepts anything shaped like a version-0 spk ...
        self.assertEqual(require_spk_serialized(got), got)
        # ... but it does reject what is plainly not one.
        with self.assertRaises(ValueError):
            require_spk_serialized(b"")
        with self.assertRaises(ValueError):
            require_spk_serialized(b"\x05\x00" + b"\xaa" * 33)

    def test_preimage_length(self):
        t = sample_template()
        out0 = t.token_spk(DEST, IdentifierType.SCRIPT_HASH, 10, False)
        out1 = b"\x01\x02\x03"
        tin = spk_serialized(b"in-spk")
        o0 = spk_serialized(out0)
        o1 = spk_serialized(out1)
        pre = journal_preimage(POLICY, TXID, 1, 100_000_000, tin, o0, COV,
                               [(o0, 200_000_000), (o1, 1)])
        self.assertEqual(len(pre), JOURNAL_LEN_MA)
        self.assertEqual(pre[0], JOURNAL_VERSION_SCHEME_TOKEN)

    def test_injective_on_token_spk(self):
        t = sample_template()
        out0 = t.token_spk(DEST, IdentifierType.SCRIPT_HASH, 10, False)
        out1 = b"\x01\x02\x03"
        outs = [(out0, 200_000_000), (out1, 1)]
        outs = [(spk_serialized(out0), 200_000_000), (spk_serialized(b"chg"), 1)]
        a = journal_preimage(POLICY, TXID, 1, 5, spk_serialized(b"inA"), spk_serialized(out0), COV, outs)
        b = journal_preimage(POLICY, TXID, 1, 5, spk_serialized(b"inB"), spk_serialized(out0), COV, outs)
        self.assertNotEqual(a, b)

    def test_verify_rejects_wrong_dest(self):
        t = sample_template()
        dest_spk = t.token_spk(DEST, IdentifierType.SCRIPT_HASH, 10, False)
        other = t.token_spk(OWNER, IdentifierType.SCRIPT_HASH, 10, False)
        outs = [(spk_serialized(dest_spk), 200_000_000), (spk_serialized(b"chg"), 1)]
        with self.assertRaises(ValueError):
            verify_token_spend_binding(
                POLICY, TXID, 0, 9, spk_serialized(b"tin"), spk_serialized(other), COV, outs,
                t, DEST, 10)

    def test_verify_accepts_matching_delivery(self):
        t = sample_template()
        # expected_token_out_spk already returns the serialized form, so it
        # is passed as is (AUD-38: no function infers that for you).
        dest_spk = expected_token_out_spk(t, DEST, 10)
        outs = [(dest_spk, 200_000_000), (spk_serialized(b"chg"), 1)]
        pre = verify_token_spend_binding(
            POLICY, TXID, 0, 9, spk_serialized(b"tin"), dest_spk, COV, outs,
            t, DEST, 10)
        self.assertEqual(len(pre), JOURNAL_LEN_MA)

    def test_outputs_digest_length(self):
        d = outputs_digest([(spk_serialized(b"a"), 1), (spk_serialized(b"b"), 2)])
        self.assertEqual(len(d), 32)

    def test_script_fragment_has_token_opcodes(self):
        frag = ma_journal_reconstruction_fragment(sample_params())
        self.assertIn(bytes([0xBF]), frag)  # OpTxInputSpk
        self.assertIn(bytes([0xCF]), frag)  # OpInputCovenantId
        self.assertIn(bytes([0x03]), frag)


class TestBuilders(unittest.TestCase):
    def test_receive_position(self):
        t = sample_template()
        p = sample_params()
        pos = receive_position(t, 50, p, outpoints=[(TXID.hex(), 0)])
        self.assertEqual(pos.amount, 50)
        self.assertEqual(pos.identifier_type, IdentifierType.SCRIPT_HASH)
        self.assertEqual(pos.owner_identifier, script_hash_owner_from_params(p))
        self.assertTrue(pos.consensus_secured)

    def test_receive_minter_controller_refused(self):
        t = Kcc20Template(b"\xaa" * 4, b"\xbb" * 4, kind=AssetKind.KCC20_MINTER)
        with self.assertRaises(TokenMinterNotVault):
            receive_position(t, 1, sample_params())

    def test_token_spend_binds_journal(self):
        # The legacy builder emits input 1's unlock, so it needs a template
        # with a checked ABI: the compiled silverscript artifact.
        import json
        import os
        with open(os.path.join(os.path.dirname(__file__), "tokens",
                               "kcc20-legacy-silverscript-v1.0.0.json")) as f:
            t = Kcc20Template.from_artifact(json.load(f))
        p = sample_params()
        owner = script_hash_owner_from_params(p)
        tin = t.token_spk(owner, IdentifierType.SCRIPT_HASH, 10, False)
        tx, meta = build_token_spend(
            t, p, tin, 10, COV, DEST, 10,
            vault_utxo={"txid": TXID.hex(), "index": 0, "amount": 300_000_000,
                        "token_txid": TXID.hex(), "token_index": 1},
            token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
            fee_sompi=60_000_000,
        )
        self.assertEqual(meta["scheme"], JOURNAL_VERSION_SCHEME_TOKEN)
        self.assertEqual(len(meta["journal_preimage"]) // 2, JOURNAL_LEN_MA)
        self.assertEqual(len(tx["inputs"]), 2)
        self.assertEqual(len(tx["outputs"]), 2)

    def test_krc20_spend_refused(self):
        with self.assertRaises(TokenKrc20NotPq):
            refuse_krc20_spend()

    def test_partial_token_spend_refused(self):
        t = sample_template()
        p = sample_params()
        owner = script_hash_owner_from_params(p)
        tin = t.token_spk(owner, IdentifierType.SCRIPT_HASH, 10, False)
        with self.assertRaises(Exception):
            build_token_spend(
                t, p, tin, 10, COV, DEST, 5,
                vault_utxo={"txid": TXID.hex(), "index": 0, "amount": 300_000_000},
                token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
                fee_sompi=1,
            )


class TestVaultScriptHash(unittest.TestCase):
    def test_owner_matches_p2sh_hash(self):
        p = sample_params()
        redeem = redeem_script(p)
        self.assertEqual(script_hash_owner_from_params(p), vault_script_hash(redeem))


if __name__ == "__main__":
    unittest.main()
