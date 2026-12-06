#!/usr/bin/env python3
"""Tests: Final KCC-20, pins, review-hash, broadcast, KRC-20 dual index, backup."""
from __future__ import annotations

import unittest

from wallet.backup import BackupError, pack_backup, unpack_backup
from wallet.broadcast import (
    BroadcastMismatch,
    SighashRefuse,
    kaspa_txid,
    require_sighash_all,
    verify_broadcast,
)
from wallet.kcc20 import (
    BORROW_DISABLED,
    OWNER_P2SH,
    TokenShapeError,
    TokenTemplate,
    decode_final_state,
    decode_legacy_state,
    encode_final_state,
    encode_legacy_state,
    push_explicit,
)
from wallet.krc20_index import IndexerDisagreement, fetch_krc20_balances
from wallet.pins import PinRefuse, TemplatePins
from wallet.review import (
    ReviewMismatch,
    format_spend_review,
    review_digest,
    signed_message,
    verify_review,
)
from wallet.token_spend import (
    TokenUnpinned,
    build_final_token_spend,
    require_pinned_template,
)
from wallet.pqvault import VaultParams
from wallet.assets import IdentifierType


def sample_final_template(th=b"\xaa" * 32):
    return TokenTemplate(b"\x11" * 6, b"\x22" * 4, shape="final",
                         template_hash=th, name="kcc20-final")


def sample_params():
    return VaultParams(
        scheme=0x01, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32,
        control_id=b"\x55" * 32, recovery_hash=b"\x66" * 32,
        recovery_lock_time=500_000_000, token_spend=True)


class TestFinalState(unittest.TestCase):
    def test_push_explicit_one_byte(self):
        self.assertEqual(push_explicit(b"\x01"), b"\x01\x01")

    def test_final_roundtrip(self):
        st = encode_final_state(
            1000, b"\x11" * 32, OWNER_P2SH, BORROW_DISABLED,
            b"\xf4\x01" + b"\x00" * 30, b"\x00" * 32)
        d = decode_final_state(st)
        self.assertEqual(d["amount"], 1000)
        self.assertEqual(d["owner"], b"\x11" * 32)
        self.assertEqual(d["owner_scheme"], OWNER_P2SH)
        self.assertEqual(d["borrow_scheme"], BORROW_DISABLED)

    def test_final_kcc20_vector_shape(self):
        # kcc-0020 abbreviated EncodeState: 6 PushExplicit fields, 112 bytes
        st = encode_final_state(
            1000, b"\x11" * 32, 1, 1,
            bytes.fromhex("f401000000000000") + b"\x00" * 24, b"\x00" * 32)
        self.assertEqual(st[0], 0x08)  # amount push length
        self.assertEqual(st[1:9], (1000).to_bytes(8, "little", signed=True))
        self.assertEqual(len(st), 112)

    def test_legacy_roundtrip(self):
        st = encode_legacy_state(b"\xab" * 32, IdentifierType.SCRIPT_HASH, 5, False)
        d = decode_legacy_state(st)
        self.assertEqual(d["amount"], 5)
        self.assertFalse(d["isMinter"])

    def test_legacy_state_matches_silverscript_encoding(self):
        """AUD-37 (MEDIUM). The guest rebuilds the legacy four-field KCC-20
        state assuming an 8-byte little-endian push for `amount` and `01 00`
        for `isMinter`, and that was unverified against the SilverScript
        encoder a legacy KCC-20 implementation uses. A mismatch fails closed: every real legacy
        delivery would be refused.

        Verified 2026-11-03 against the encoder that implementation calls,
        silverscript-abi `encode_runtime_state_script` (silverscript-v1.0.0/
        silverscript-abi/src/lib.rs). Per field it emits one explicit data
        push, and for the two fields in question:
          amount   (SilverScript Int)  -> serialize_i64(value, Some(8)),
                                          the kaspa_txscript ScriptNum codec
          isMinter (SilverScript Bool) -> one byte 0 or 1
        which is exactly what we build here.

        The one place the two could diverge is that ScriptNum is
        sign-magnitude while struct.pack("<q") is two's complement. They
        coincide for every non-negative value, and this test pins that: the
        sign byte ScriptNum would append is absorbed by the fixed-width zero
        pad, and it can only push past 8 bytes at v >= 2**63, which is
        outside the non-negative i64 range this encoder accepts. Negative
        amounts genuinely differ, and encode_legacy_state refuses them, so
        they never reach the wire.
        """

        def scriptnum_i64(value, size=8):
            """Faithful port of kaspa_txscript::serialize_i64, the encoder
            silverscript-abi uses for a SilverScript Int
            (crypto/txscript/src/data_stack.rs)."""
            sign = 0 if value == 0 else (1 if value > 0 else -1)
            positive = abs(value)
            out = []
            last_saturated = False
            while True:
                if positive == 0:
                    if last_saturated:
                        last_saturated = False
                        out.append(0)
                    else:
                        break
                else:
                    byte = positive & 0xFF
                    last_saturated = (byte & 0x80) != 0
                    positive >>= 8
                    out.append(byte)
            if len(out) > size:
                raise ValueError("number too long for %d bytes" % size)
            out.extend([0] * (size - len(out)))
            if sign == -1:
                out[-1] |= 0x80
            return bytes(out)

        import struct
        cases = [0, 1, 5, 127, 128, 255, 256, 2**55 - 1, 2**55, 2**55 + 128,
                 2**56 - 1, 2**62, 2**63 - 2, 2**63 - 1]
        for v in cases:
            self.assertEqual(
                scriptnum_i64(v), struct.pack("<q", v),
                "ScriptNum and little-endian diverge at %d: %s vs %s"
                % (v, scriptnum_i64(v).hex(), struct.pack("<q", v).hex()))

        # The whole field stack, byte for byte, as the ABI builds it.
        owner, it, amount, minter = (
            b"\xab" * 32, IdentifierType.SCRIPT_HASH, 128, False)
        st = encode_legacy_state(owner, it, amount, minter)
        want = (b"\x20" + owner
                + b"\x01" + bytes([it.value])
                + b"\x08" + scriptnum_i64(amount)
                + b"\x01" + (b"\x01" if minter else b"\x00"))
        self.assertEqual(st, want)

        # A real minter flag pushes 01 01, and the decoder rejects a flag
        # that is neither 0 nor 1, matching the ABI's bool check.
        st_m = encode_legacy_state(owner, it, amount, True)
        self.assertEqual(st_m[-2:], b"\x01\x01")
        with self.assertRaises(Exception):
            decode_legacy_state(st[:-1] + b"\x02")

        # Negatives are the one divergence, and they are refused, which is
        # what makes the little-endian assumption safe.
        for bad in (-1, -5, 2**63):
            with self.assertRaises(Exception):
                encode_legacy_state(owner, it, bad, False)

    def test_unknown_borrow_scheme(self):
        with self.assertRaises(Exception):
            encode_final_state(1, b"\x00" * 32, 0, 0x7f, b"\x00" * 32, b"\x00" * 32)

    def test_shape_classify(self):
        art = {"contracts": {"KCC20": {
            "runtime_state": {"fields": [
                {"name": n} for n in
                ("amount", "owner", "owner_scheme", "borrow_scheme",
                 "borrow_guard", "extension_commitment")]},
            "entries": {"transfer": {}, "transfer_delegator": {}},
            "compiled": {"bytecode": "aa00bb", "state_span": {"offset": 1, "len": 1},
                         "template_hash": "cc" * 32},
        }}}
        t = TokenTemplate.from_artifact(art)
        self.assertEqual(t.shape, "final")


class TestPins(unittest.TestCase):
    def test_unpinned_refused(self):
        pins = TemplatePins()
        with self.assertRaises(PinRefuse):
            pins.require_pinned("final", "ab" * 32)

    def test_pin_then_allow(self):
        pins = TemplatePins()
        pins.pin("final", "tok", "ab" * 32, 6, 4)
        pins.require_pinned("final", "ab" * 32)
        self.assertTrue(pins.is_pinned("final", "AB" * 32))

    def test_token_spend_requires_pin(self):
        t = sample_final_template()
        pins = TemplatePins()  # nothing pinned
        with self.assertRaises(TokenUnpinned):
            build_final_token_spend(
                t, sample_params(), b"in" * 16, 5, b"\x01" * 32, b"\x02" * 32, 5,
                vault_utxo={"txid": "00" * 32, "index": 0, "amount": 300_000_000},
                token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
                fee_sompi=1, pins=pins)


class TestReview(unittest.TestCase):
    def test_review_binds(self):
        jp = b"journal-preimage-bytes"
        text = format_spend_review(
            vault="corp", address="addr", network="testnet-10",
            amount_sompi=10, fee_sompi=1, outputs=[{"amount": 1, "spk": "aa"}])
        msg = signed_message(jp, text)
        self.assertIn(b"pq-review-v1", msg)
        verify_review(jp, text, review_digest(text))

    def test_review_mismatch(self):
        jp = b"x"
        t1 = format_spend_review(vault="a", address="b", network="n",
                                 amount_sompi=1, fee_sompi=1, outputs=[])
        t2 = t1.replace("1", "2", 1)
        with self.assertRaises(ReviewMismatch):
            verify_review(jp, t2, review_digest(t1))


class TestBroadcast(unittest.TestCase):
    def test_sighash_all_only(self):
        require_sighash_all(0x01)
        for bad in (0x02, 0x04, 0x82, 0x84, 0x00):
            with self.assertRaises(SighashRefuse):
                require_sighash_all(bad)

    def test_txid_stable(self):
        tx = {
            "version": 1,
            "inputs": [{"previousOutpoint": {"transactionId": "11" * 32, "index": 0},
                        "sequence": 0}],
            "outputs": [{"value": 5, "scriptPublicKey": "0001aa", "covenant": None}],
            "lockTime": 0, "payload": "",
        }
        a = kaspa_txid(tx)
        b = kaspa_txid(tx)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)

    def test_verify_broadcast_short_id(self):
        with self.assertRaises(BroadcastMismatch):
            verify_broadcast({"version": 1, "inputs": [], "outputs": []}, "abc")


class TestKrc20Dual(unittest.TestCase):
    def test_agree(self):
        a = lambda addr: {"KAT": 10, "DOG": 0}
        b = lambda addr: {"KAT": 10, "DOG": 0}
        rows = fetch_krc20_balances(a, b, "addr")
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0].consensus_secured)

    def test_disagree(self):
        a = lambda addr: {"KAT": 10}
        b = lambda addr: {"KAT": 11}
        with self.assertRaises(IndexerDisagreement):
            fetch_krc20_balances(a, b, "addr")


class TestBackup(unittest.TestCase):
    def test_roundtrip(self):
        blob = pack_backup({"vault": "corp", "shares": ["aa"]}, "correct horse")
        out = unpack_backup(blob, "correct horse")
        self.assertEqual(out["vault"], "corp")

    def test_wrong_password(self):
        blob = pack_backup({"x": 1}, "password-one")
        with self.assertRaises(BackupError):
            unpack_backup(blob, "password-two")

    def test_bad_magic(self):
        with self.assertRaises(BackupError):
            unpack_backup(b"NOPE", "x")


class TestFinalSpendIntegration(unittest.TestCase):
    def test_pinned_final_spend_with_review(self):
        th = b"\xaa" * 32
        t = sample_final_template(th)
        pins = TemplatePins()
        pins.pin("final", "kcc20-final-v1", th.hex(), 6, 4)
        p = sample_params()
        from wallet.token_spend import script_hash_owner_from_params
        owner = script_hash_owner_from_params(p)
        tin = t.token_spk_final(5, owner, OWNER_P2SH)
        tx, meta = build_final_token_spend(
            t, p, tin, 5, b"\x01" * 32, b"\x02" * 32, 5,
            vault_utxo={"txid": "22" * 32, "index": 0, "amount": 300_000_000},
            token_utxo={"txid": "33" * 32, "index": 1, "amount": 200_000_000},
            fee_sompi=60_000_000, pins=pins)
        self.assertEqual(meta["token_shape"], "final")
        self.assertTrue(meta["review_digest"])
        self.assertTrue(meta["message_to_sign"])
        self.assertEqual(review_digest(meta["review_text"]).hex(), meta["review_digest"])
        self.assertEqual(len(meta["journal_preimage"]) // 2, 257)


if __name__ == "__main__":
    unittest.main()
