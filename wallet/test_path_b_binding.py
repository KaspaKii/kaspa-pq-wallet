#!/usr/bin/env python3
"""WC-RT-65: Path B (v1) and RECOVER (v2) bind their output.

The unbound shapes let anyone who sees a broadcast recovery preimage spend the
same outpoint to themselves. The bound shapes pin one input, one output to a
recorded script, and a fee cap. These tests pin the script bytes, the legacy
shapes (byte for byte, because funded vaults depend on them), the descriptor
and proposal plumbing, and the builders' refusal to use a preimage on a
transaction the script would reject. The engine half is
wallet/conformance/pathb_bound_conformance.rs.

Copyright (c) 2026 KiiLabs.
"""
import contextlib
import hashlib
import io
import unittest

from wallet import pqvault as pv
from wallet.v2 import scripts as S

DEST = pv.spk_to_bytes(0, bytes([0xAA, 0x20]) + b"\xd0" * 32 + bytes([0x87]))
OTHER = pv.spk_to_bytes(0, bytes([0xAA, 0x20]) + b"\xe0" * 32 + bytes([0x87]))


def v1(bound=True, witness=True, fee=pv.DEFAULT_RECOVERY_MAX_FEE):
    kw = {"recovery_spk": DEST, "recovery_max_fee": fee} if bound else {}
    return pv.VaultParams(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32, b"\x33" * 32,
                          b"\x44" * 32, 470_000_000, control_id_in_witness=witness, **kw)


def v2(bound=True):
    kw = {"recovery_spk": DEST, "recovery_max_fee": pv.DEFAULT_RECOVERY_MAX_FEE} if bound else {}
    return S.VaultParamsV2(policy_hash=b"\x11" * 32, image_id=b"\x22" * 32,
                           control_id=b"\x33" * 32,
                           recovery_hashes=[pv.sha256(bytes([i])) for i in range(3)],
                           recovery_m=2, recovery_lock_daa=470_000_000, **kw)


def b2b(b):
    return hashlib.blake2b(b, digest_size=32).hexdigest()


class TestLegacyShapesUnchanged(unittest.TestCase):
    """Golden digests from the scripts as they stood at 2e546c0, before this
    change. A funded vault's address is the blake2b of its redeem, so these
    are the funded vaults' addresses staying put."""

    def test_v1_witness_form(self):
        self.assertEqual(b2b(pv.redeem_script(v1(bound=False))),
                         "b4837fe61866dbce5c5f19c306b6ddf7f829927ca54ab95d59e4c1672e570ef2")

    def test_v1_script_form(self):
        self.assertEqual(b2b(pv.redeem_script(v1(bound=False, witness=False))),
                         "7e4149f9a20b8cccbf35e57affc739a43e46f76ca7ab04d6d493a2813cbc6705")

    def test_v2_vault_script(self):
        self.assertEqual(b2b(S.vault_script(v2(bound=False))),
                         "0a63d1c09be27c9466a1b27c51e77c3cee5e2b4cef2d67e346ec50e5a5e372e6")

    def test_unbound_flags(self):
        self.assertFalse(v1(bound=False).path_b_bound)
        self.assertFalse(v2(bound=False).recover_bound)


class TestBoundScript(unittest.TestCase):
    def test_fragment_bytes(self):
        f = pv.recovery_output_binding_fragment(DEST, 10_000_000)
        want = (bytes([pv.OP_TX_INPUT_COUNT, 0x01, 0x01, pv.OP_NUMEQUALVERIFY,
                       pv.OP_TX_OUTPUT_COUNT, 0x01, 0x01, pv.OP_NUMEQUALVERIFY,
                       pv.OP_0, pv.OP_TX_OUTPUT_SPK])
                + pv.push_data(DEST)
                + bytes([pv.OP_EQUALVERIFY, pv.OP_0, pv.OP_TX_OUTPUT_AMOUNT])
                + pv.push_number(10_000_000)
                + bytes([pv.OP_ADD, pv.OP_TX_INPUT_INDEX, pv.OP_TX_INPUT_AMOUNT,
                         pv.OP_GREATERTHANOREQUAL, pv.OP_VERIFY]))
        self.assertEqual(f, want)
        self.assertEqual(len(f), 61)

    def test_v1_path_b_appends_the_binding_and_nothing_else(self):
        bound, legacy = pv.path_b_fragment(v1()), pv.path_b_fragment(v1(bound=False))
        self.assertEqual(bound, legacy + pv.recovery_output_binding_fragment(
            DEST, pv.DEFAULT_RECOVERY_MAX_FEE))

    def test_v1_path_a_bytes_are_untouched(self):
        for w in (True, False):
            b, l = pv.redeem_script(v1(witness=w)), pv.redeem_script(v1(bound=False, witness=w))
            cut = 1 + len(pv.path_a_fragment(v1(witness=w)))
            self.assertEqual(b[:cut], l[:cut])
            self.assertEqual(b[cut], pv.OP_ELSE)
            self.assertEqual(b[-2:], bytes([pv.OP_1, pv.OP_ENDIF]))

    def test_v2_recover_appends_the_binding_and_unvault_is_untouched(self):
        b, l = S.vault_script(v2()), S.vault_script(v2(bound=False))
        frag = pv.recovery_output_binding_fragment(DEST, pv.DEFAULT_RECOVERY_MAX_FEE)
        # RECOVER ends "... OP_VERIFY | binding | push(1) OP_ENDIF", and
        # push(1) is the two bytes 01 01 here, not OP_1.
        self.assertEqual(l[-3:], bytes([0x01, 0x01, pv.OP_ENDIF]))
        self.assertEqual(b, l[:-3] + frag + l[-3:])
        self.assertTrue(v2().recover_bound)

    def test_every_bound_vault_has_a_new_address(self):
        self.assertNotEqual(pv.vault_address(v1()), pv.vault_address(v1(bound=False)))
        other = pv.VaultParams(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32, b"\x33" * 32,
                               b"\x44" * 32, 470_000_000, recovery_spk=OTHER,
                               recovery_max_fee=pv.DEFAULT_RECOVERY_MAX_FEE)
        self.assertNotEqual(pv.vault_address(v1()), pv.vault_address(other))
        self.assertNotEqual(pv.vault_address(v1()), pv.vault_address(v1(fee=20_000_000)))
        self.assertNotEqual(S.vault_spk(v2()), S.vault_spk(v2(bound=False)))

    def test_redeem_stays_a_one_byte_length_push(self):
        r = pv.redeem_script(v1())
        self.assertEqual(len(r), 158 + 61)
        self.assertLessEqual(len(r), 0xFF)

    def test_witness_unchanged(self):
        r = pv.redeem_script(v1())
        self.assertEqual(pv.unlock_script_path_b(b"\x77" * 32, r),
                         pv.push_data(b"\x77" * 32) + bytes([pv.OP_0]) + pv.push_data(r))


class TestBindingValidation(unittest.TestCase):
    def test_cap_is_never_filled_in(self):
        # The cap is part of the address; a silently applied default would tie
        # the address to a constant that may change.
        with self.assertRaises(ValueError):
            pv.recovery_binding(DEST, None)

    def test_cap_without_destination_refused(self):
        with self.assertRaises(ValueError):
            pv.VaultParams(pv.SCHEME_MLDSA44, b"\x11" * 32, b"\x22" * 32, b"\x33" * 32,
                           b"\x44" * 32, 470_000_000, recovery_max_fee=10_000_000)

    def test_raw_script_refused(self):
        # WC-RT-34 trap: OpTxOutputSpk pushes the version-prefixed form.
        with self.assertRaises(ValueError):
            pv.recovery_binding(b"\x51", None)

    def test_cap_bounds_apply_at_creation_only(self):
        # Re-derivation accepts any cap the script can carry, so tightening
        # the creation bounds later cannot strand a funded descriptor.
        self.assertEqual(pv.recovery_binding(DEST, 1), (DEST, 1))
        with self.assertRaises(ValueError):
            pv.recovery_binding(DEST, 0)
        for bad in (pv.MIN_RECOVERY_MAX_FEE - 1, pv.MAX_RECOVERY_MAX_FEE + 1):
            with self.assertRaises(ValueError):
                pv.check_new_recovery_binding(DEST, bad)
        for good in (pv.MIN_RECOVERY_MAX_FEE, pv.MAX_RECOVERY_MAX_FEE):
            self.assertEqual(pv.check_new_recovery_binding(DEST, good), "p2sh")

    def test_new_binding_needs_a_standard_destination(self):
        fee = pv.DEFAULT_RECOVERY_MAX_FEE
        for bad in (pv.spk_to_bytes(1, DEST[2:]),            # spk version 1
                    pv.spk_to_bytes(0, b"\x51"),             # OP_TRUE
                    pv.spk_to_bytes(0, DEST[2:] + b"\x00")):  # not P2SH-shaped
            with self.assertRaises(ValueError):
                pv.check_new_recovery_binding(bad, fee)

    def test_new_binding_refuses_a_bare_key_unless_allowed(self):
        fee = pv.DEFAULT_RECOVERY_MAX_FEE
        schnorr = pv.spk_to_bytes(0, b"\x20" + b"\x02" * 32 + b"\xac")
        ecdsa = pv.spk_to_bytes(0, b"\x21" + b"\x02" * 33 + b"\xab")
        for spk, cls in ((schnorr, "p2pk"), (ecdsa, "p2pk_ecdsa")):
            with self.assertRaises(ValueError):
                pv.check_new_recovery_binding(spk, fee)
            self.assertEqual(pv.check_new_recovery_binding(spk, fee, allow_bare_key=True), cls)

    def test_v2_validates_the_same_way(self):
        with self.assertRaises(ValueError):
            S.VaultParamsV2(policy_hash=b"\x11" * 32, image_id=b"\x22" * 32,
                            control_id=b"\x33" * 32, recovery_hashes=[b"\x01" * 32],
                            recovery_m=1, recovery_lock_daa=1, recovery_spk=b"\x51")

    def test_floor_relays_a_bound_recovery_with_headroom(self):
        """The smallest cap a new vault can pin must pay today's minimum relay
        fee for a bound recovery with room for relay policy to rise (it has
        risen 100x before), or Path B can be stranded by a policy change."""
        r = pv.redeem_script(v1())
        unlock = len(pv.unlock_script_path_b(b"\x77" * 32, r))
        amount = 1_000 * pv.SOMPI_PER_KAS
        fee = pv.MIN_RECOVERY_MAX_FEE
        _, min_fee = pv.gate_spend(1, [(unlock, 35, amount)], [(35, amount - fee)], fee,
                                   budget_units=10)
        self.assertLess(min_fee * 50, fee)
        self.assertLess(min_fee * 500, pv.DEFAULT_RECOVERY_MAX_FEE)


class TestCheckRecoverySpend(unittest.TestCase):
    IN = 50 * pv.SOMPI_PER_KAS

    def test_exact_shape_passes(self):
        p = v1()
        self.assertTrue(pv.check_recovery_spend(p, self.IN, [(DEST, self.IN - 1_000_000)]))
        self.assertTrue(pv.check_recovery_spend(p, self.IN, [(DEST, self.IN - p.recovery_max_fee)]))
        self.assertTrue(pv.check_recovery_spend(v2(), self.IN, [(DEST, self.IN - 1_000_000)]))

    def test_refusals(self):
        p = v1()
        for outs, n in (([(OTHER, self.IN - 1_000_000)], 1),
                        ([(DEST, self.IN - p.recovery_max_fee - 1)], 1),
                        ([(DEST, self.IN // 2), (OTHER, self.IN // 2 - 1_000_000)], 1),
                        ([(DEST, self.IN - 1_000_000)], 2)):
            with self.assertRaises(ValueError):
                pv.check_recovery_spend(p, self.IN, outs, n_inputs=n)

    def test_unbound_has_nothing_to_check(self):
        self.assertFalse(pv.check_recovery_spend(v1(bound=False), self.IN, [(OTHER, 1)]))


class TestDescriptors(unittest.TestCase):
    BASE = {"policy_hash_hex": "11" * 32, "image_id_hex": "22" * 32,
            "control_id_hex": "33" * 32, "recovery_hash_hex": "44" * 32,
            "recovery_lock_daa": 470_000_000, "script_variant": "control_id_in_witness"}

    def test_absent_means_legacy(self):
        from wallet.tn10.vault_params import params_from
        p = params_from(dict(self.BASE))
        self.assertFalse(p.path_b_bound)
        self.assertEqual(pv.redeem_script(p), pv.redeem_script(v1(bound=False)))

    def test_present_means_bound(self):
        from wallet.tn10.vault_params import params_from
        d = dict(self.BASE, recovery_spk_hex=DEST.hex(), recovery_max_fee=10_000_000)
        self.assertEqual(pv.redeem_script(params_from(d)), pv.redeem_script(v1(fee=10_000_000)))

    def test_half_a_binding_refused(self):
        from wallet.tn10.vault_params import params_from
        for half in ({"recovery_spk_hex": DEST.hex()}, {"recovery_max_fee": 10_000_000}):
            with self.assertRaises(ValueError):
                params_from(dict(self.BASE, **half))

    def test_recovery_destination_fields(self):
        from wallet import kaspa_address
        from wallet.tn10.vault_params import recovery_destination
        addr = kaspa_address.encode_p2sh_address(b"\xd0" * 32, "testnet")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            d = recovery_destination(addr, pv.DEFAULT_RECOVERY_MAX_FEE)
        self.assertEqual(d["recovery_spk_hex"], DEST.hex())
        self.assertEqual(d["recovery_max_fee"], pv.DEFAULT_RECOVERY_MAX_FEE)
        self.assertEqual(out.getvalue(), "")
        pk = kaspa_address.encode_p2pk_address(b"\x02" * 32, "testnet")
        with self.assertRaises(ValueError):
            recovery_destination(pk, pv.DEFAULT_RECOVERY_MAX_FEE)
        with contextlib.redirect_stdout(out):
            recovery_destination(pk, pv.DEFAULT_RECOVERY_MAX_FEE, allow_bare_key=True)
        self.assertIn("bare public key", out.getvalue())
        with self.assertRaises(ValueError):
            recovery_destination(addr, 1)

    def test_v2_descriptor(self):
        from wallet.v2.tn10 import vault_params
        d = {"policy_hash_hex": "11" * 32, "image_id_hex": "22" * 32,
             "control_id_hex": "33" * 32, "recovery_m": 2, "recovery_lock_daa": 470_000_000,
             "recovery_hashes_hex": [pv.sha256(bytes([i])).hex() for i in range(3)]}
        self.assertEqual(S.vault_script(vault_params(d)),
                         S.vault_script(S.VaultParamsV2(
                             policy_hash=b"\x11" * 32, image_id=b"\x22" * 32,
                             control_id=b"\x33" * 32,
                             recovery_hashes=[pv.sha256(bytes([i])) for i in range(3)],
                             recovery_m=2, recovery_lock_daa=470_000_000,
                             control_id_in_witness=False)))
        d.update(recovery_spk_hex=DEST.hex(), recovery_max_fee=pv.DEFAULT_RECOVERY_MAX_FEE)
        self.assertTrue(vault_params(d).recover_bound)


class TestProposal(unittest.TestCase):
    def prop(self, **vault_extra):
        keys = sorted(hashlib.sha256(bytes([i])).digest().hex() for i in range(3))
        v = {"image_id": "22" * 32, "control_id": "33" * 32,
             "recovery_hash": "44" * 32, "recovery_lock_daa": 470_000_000}
        v.update(vault_extra)
        return {"version": 1, "scheme": 1, "policy": {"k": 2, "n": 3, "pk_hashes": keys},
                "vault": v,
                "spend": {"outpoint": {"txid": "00" * 32, "index": 0}, "input_amount": 10_000,
                          "outputs": [{"spk_version": 0, "spk_hex": "51", "amount": 4_000},
                                      {"spk_version": 0, "spk_hex": "52", "amount": 4_000}]}}

    def test_binding_reaches_the_redeem(self):
        from wallet.pipeline import proposal as P
        unbound = P.to_params(P.validate(self.prop()))
        bound = P.to_params(P.validate(self.prop(recovery_spk=DEST.hex(),
                                                 recovery_max_fee=10_000_000)))
        self.assertFalse(unbound.path_b_bound)
        self.assertEqual(bound.recovery_spk, DEST)
        self.assertNotEqual(P.vault_address(self.prop()),
                            P.vault_address(self.prop(recovery_spk=DEST.hex(),
                                                      recovery_max_fee=10_000_000)))

    def test_malformed_binding_refused(self):
        from wallet.pipeline import proposal as P
        for extra in ({"recovery_max_fee": 10_000_000},
                      {"recovery_spk": DEST.hex()},
                      {"recovery_spk": DEST.hex(), "recovery_max_fee": 0},
                      {"recovery_spk": "51", "recovery_max_fee": 10_000_000}):
            with self.assertRaises(ValueError):
                P.validate(self.prop(**extra))


class TestRecoverBuilder(unittest.TestCase):
    """wallet/tn10/recover.build refuses before the preimage is used."""

    def desc(self, bound=True):
        from wallet import kaspa_address
        from wallet.tn10.vault_params import params_from
        secret = b"\x5a" * 32                  # throwaway test preimage
        d = {"network": "testnet", "policy_hash_hex": "11" * 32,
             "image_id_hex": "22" * 32, "control_id_hex": "33" * 32,
             "recovery_secret_hex": secret.hex(),
             "recovery_hash_hex": pv.sha256(secret).hex(),
             "recovery_lock_daa": 470_000_000, "script_variant": "control_id_in_witness"}
        if bound:
            d.update(recovery_address=kaspa_address.encode_p2sh_address(b"\xd0" * 32, "testnet"),
                     recovery_spk_hex=DEST.hex(), recovery_max_fee=10_000_000)
        p = params_from(d)
        d["address"] = pv.vault_address(p, "testnet")
        utxo = {"txid": b"\x01" * 32, "index": 0, "amount": 50 * pv.SOMPI_PER_KAS,
                "spk_script": pv.p2sh_script_public_key(pv.redeem_script(p))[0]}
        return d, utxo

    def test_pinned_destination_builds(self):
        from wallet.tn10 import recover
        d, u = self.desc()
        tx, meta = recover.build(d, u, d["recovery_address"], 1_000_000)
        self.assertEqual(len(tx["outputs"]), 1)
        self.assertEqual(meta["amount"], u["amount"] - 1_000_000)

    def test_other_destination_refused(self):
        from wallet import kaspa_address
        from wallet.tn10 import recover
        d, u = self.desc()
        elsewhere = kaspa_address.encode_p2sh_address(b"\xe0" * 32, "testnet")
        with self.assertRaises(SystemExit) as cm:
            recover.build(d, u, elsewhere, 1_000_000)
        self.assertIn("pinned", str(cm.exception))

    def test_fee_over_cap_refused(self):
        from wallet.tn10 import recover
        d, u = self.desc()
        with self.assertRaises(SystemExit) as cm:
            recover.build(d, u, d["recovery_address"], 10_000_001)
        self.assertIn("cap", str(cm.exception))

    def test_a_descriptor_without_the_secret_says_what_to_run(self):
        """X12: a descriptor restored without its secret ended in KeyError."""
        from wallet.tn10 import recover
        d, u = self.desc()
        del d["recovery_secret_hex"]
        with self.assertRaisesRegex(SystemExit, "custody rebuild .*--into"):
            recover.build(d, u, d["recovery_address"], 1_000_000)

    def test_legacy_still_builds_with_a_warning(self):
        from wallet import kaspa_address
        from wallet.tn10 import recover
        d, u = self.desc(bound=False)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            recover.build(d, u, kaspa_address.encode_p2sh_address(b"\xe0" * 32, "testnet"),
                          1_000_000)
        self.assertIn("WC-RT-65", out.getvalue())


class TestRecoverNeedsNoFundingWallet(unittest.TestCase):
    """X8: `pq vault recover`, dry run included, read the funding wallet
    first, so a folder restored from backup could not recover until `pq new`
    had made one, although the destination is bound and no funding key signs
    anything."""

    def setUp(self):
        import os
        import sys
        import tempfile
        from unittest import mock
        from wallet import cli, kaspa_address
        self.cli, self.mock = cli, mock
        self.pinned = kaspa_address.encode_p2sh_address(b"\xd0" * 32, "testnet")
        for p in (mock.patch.object(cli, "FUNDING",
                                    os.path.join(tempfile.mkdtemp(), "no-funding.json")),
                  mock.patch.object(sys, "argv", list(sys.argv))):
            p.start()
            self.addCleanup(p.stop)

    def recover(self, d, to=None):
        """Run the command against descriptor `d`; return the destination
        each recovery module was handed, or the refusal."""
        from wallet.tn10 import recover
        from wallet.v2 import tn10 as v2mod
        got = {}

        def v1_main():
            import sys
            got["v1"] = sys.argv[sys.argv.index("--to") + 1]

        def v2_recover(a):
            got["v2"] = a.dest

        err = io.StringIO()
        with self.mock.patch.object(self.cli, "find_vault", return_value=("t", "unused", d)), \
                self.mock.patch.object(recover, "main", v1_main), \
                self.mock.patch.object(v2mod, "cmd_recover", v2_recover), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                self.cli.cmd_vault_recover(self.cli.ns(name="t", to=to, yes=False))
            except SystemExit:
                got["refused"] = err.getvalue()
        return got

    def test_v1_bound_recovers_without_a_funding_wallet(self):
        d = {"recovery_hash_hex": "44" * 32, "recovery_address": self.pinned}
        self.assertEqual(self.recover(d), {"v1": self.pinned})

    def test_v2_bound_recovers_without_a_funding_wallet(self):
        d = {"recovery_hashes_hex": ["44" * 32] * 3, "recovery_m": 2,
             "recovery_address": self.pinned}
        self.assertEqual(self.recover(d), {"v2": self.pinned})

    def test_an_unbound_vault_asks_for_a_destination(self):
        got = self.recover({"recovery_hash_hex": "44" * 32})
        self.assertIn("--to", got["refused"])
        self.assertNotIn("v1", got)


if __name__ == "__main__":
    unittest.main()
