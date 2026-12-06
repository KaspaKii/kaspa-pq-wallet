#!/usr/bin/env python3
"""The token spend made real: covenant encoding, the token branch of the
redeem, the KCC-20 leader unlock, the builder's transaction, attach, pins,
mass, and the runbook's refusals.

Every vector here that the wallet cannot derive by itself was checked
against the reference code on 6 December 2026 (results/2026-12-06-token-tn10/):
the covenant id against rusty-kaspa's CovenantsContext::from_tx, and the
leader sigscript byte for byte against silverscript-abi v1.0.0's
encode_contract_covenant_decl_sig_script.

Copyright (c) 2026 KiiLabs.
"""
import contextlib
import copy
import hashlib
import io
import json
import os
import struct
import tempfile
import unittest
from unittest import mock

from wallet import kcc20 as K
from wallet import pqvault as pv
from wallet.assets import IdentifierType
from wallet.broadcast import tx_binding_digest
from wallet.pins import PinRefuse, TemplatePins
from wallet.tn10 import sighash as sh
from wallet.token_spend import (
    MODELLED_CONTROL_DIGESTS_BYTES,
    MODELLED_SEAL_BYTES,
    TOKEN_INPUT_COMPUTE_BUDGET,
    TokenNeedsScheme03,
    TokenRefuse,
    attach_token_unlock,
    build_token_spend,
    script_hash_owner_from_params,
)

ARTIFACT = os.path.join(os.path.dirname(__file__), "tokens",
                        "kcc20-legacy-silverscript-v1.0.0.json")
KW = dict(scheme=1, pk_hash=b"\x33" * 32, image_id=b"\x44" * 32, control_id=b"\x55" * 32,
          recovery_hash=b"\x66" * 32, recovery_lock_time=650_000_000,
          single_input_path_a=True)
COV = bytes.fromhex("14e7ba6ba366a751ba37f93673877d9adb60584b33d72d8f4ec3cd570394e64d")
DEST = b"\xaa" * 32
VAULT_UTXO = {"txid": "11" * 32, "index": 0, "amount": 1_000_000_000}
TOKEN_UTXO = {"txid": "22" * 32, "index": 0, "amount": 200_000_000}
FEE = 60_000_000


def template():
    with open(ARTIFACT) as f:
        return K.TokenTemplate.from_artifact(json.load(f))


def token_vault():
    return pv.VaultParams(token_spend=True, **KW)


def build(**kw):
    t, p = template(), token_vault()
    owner = script_hash_owner_from_params(p)
    a = dict(template=t, vault_params=p,
             token_in_spk=t.token_spk(owner, IdentifierType.SCRIPT_HASH, 1000, False),
             token_amount_in=1000, token_cov_id=COV, dest_owner=DEST, dest_amount=1000,
             dest_identifier_type=IdentifierType.PUBKEY, vault_utxo=VAULT_UTXO,
             token_utxo=TOKEN_UTXO, fee_sompi=FEE)
    a.update(kw)
    return build_token_spend(**a)


class TestCovenantEncoding(unittest.TestCase):
    def test_to_rpc_emits_the_signed_covenant(self):
        # It raised NotImplementedError: a covenant output could be signed
        # (the v1 sighash commits it) but never sent.
        tx = sh.Tx(1, [sh.Input(b"\x01" * 32, 0)],
                   [sh.Output(5, b"\x51", covenant=(1, COV)), sh.Output(6, b"\x51")])
        outs = sh.to_rpc(tx)["outputs"]
        self.assertEqual(outs[0]["covenant"], {"authorizingInput": 1, "covenantId": COV.hex()})
        self.assertIsNone(outs[1]["covenant"])

    def test_to_rpc_refuses_a_malformed_binding(self):
        with self.assertRaises(ValueError):
            sh.covenant_to_rpc((70_000, COV))
        with self.assertRaises(ValueError):
            sh.covenant_to_rpc((0, b"\x01" * 31))

    def test_sighash_commits_the_covenant(self):
        def h(cid):
            tx = sh.Tx(1, [sh.Input(b"\x01" * 32, 0)], [sh.Output(5, b"\x51", covenant=(0, cid))])
            return sh.calc_schnorr_signature_hash(tx, 0, [sh.Utxo(9, b"\x51")])
        self.assertNotEqual(h(COV), h(b"\x02" * 32))

    def test_genesis_covenant_id_is_the_consensus_value(self):
        # rusty-kaspa a41a333 CovenantsContext::from_tx accepted this id for
        # this genesis output and refused it with one bit flipped.
        spk = bytes.fromhex("aa206c5bb26bf770a0ecfff5b30f58a9d94f3d00be4cc5e4a7c9024e0f4f07e0276287")
        self.assertEqual(sh.covenant_id(bytes.fromhex("5a" * 32), 3, [(0, 200_000_000, 0, spk)]), COV)


class TestTokenRedeem(unittest.TestCase):
    def test_default_redeem_is_unchanged(self):
        # sha256 of the redeem the code before the token branch derived for
        # these params: every funded v1 vault keeps its address.
        r = pv.redeem_script(pv.VaultParams(**KW))
        self.assertEqual(hashlib.sha256(r).hexdigest(),
                         "d397efecf546124e0b199569aef27247c9dfa09c9952fcc1abb5156e43c86605")

    def test_token_vault_has_the_selector_2_branch(self):
        r = pv.redeem_script(token_vault())
        # DUP <2> EQUAL IF DROP: the 2 is a one-byte data push (Toccata
        # dropped the minimal-push rule) and OpEqual compares it with OP_2's [2].
        self.assertEqual(r[:6], bytes([0x76, 0x01, 0x02, 0x87, 0x63, 0x75]))
        self.assertNotEqual(r, pv.redeem_script(pv.VaultParams(**KW)))
        self.assertIn(pv.ma_journal_reconstruction_fragment(token_vault()), r)

    def test_token_unlock_selects_branch_2_and_refuses_a_plain_vault(self):
        p = token_vault()
        redeem = pv.redeem_script(p)
        u = pv.unlock_script_token_for(p, b"\x00" * 32, 0, b"\x00" * 32, b"\x00" * 300, redeem)
        self.assertTrue(u.endswith(bytes([pv.OP_2]) + pv.push_data(redeem)))
        plain = pv.VaultParams(**KW)
        with self.assertRaises(ValueError):
            pv.unlock_script_token_for(plain, b"\x00" * 32, 0, b"\x00" * 32, b"\x00" * 300,
                                       pv.redeem_script(plain))

    def test_descriptor_carries_the_branch(self):
        from wallet.tn10.vault_params import v1_shape_kwargs
        self.assertTrue(v1_shape_kwargs({"token_spend": True}).get("token_spend"))
        self.assertNotIn("token_spend", v1_shape_kwargs({}))


class TestLeaderSigScript(unittest.TestCase):
    def test_canonical_push_rules(self):
        self.assertEqual(K.push_canonical(b""), b"\x00")
        self.assertEqual(K.push_canonical(b"\x00"), b"\x01\x00")
        self.assertEqual(K.push_canonical(b"\x01"), b"\x51")
        self.assertEqual(K.push_canonical(b"\x10"), b"\x60")
        self.assertEqual(K.push_canonical(b"\x11"), b"\x01\x11")
        self.assertEqual(K.push_canonical(b"\x81"), b"\x4f")

    def test_artifact_abi_is_checked(self):
        t = template()
        self.assertEqual(t.leader_tag, bytes.fromhex("25061d6e"))
        with open(ARTIFACT) as f:
            art = json.load(f)
        art["contracts"]["KCC20"]["entries"]["__leader_transfer"]["params"].pop()
        bad = K.TokenTemplate.from_artifact(art)
        self.assertIsNone(bad.leader_tag)
        with self.assertRaises(K.TokenShapeError):
            bad.leader_transfer_sig_script(b"", [(DEST, 0, 1, False)], 0)

    def test_leader_args_match_silverscript_abi(self):
        t, p = template(), token_vault()
        st = K.encode_legacy_state(script_hash_owner_from_params(p),
                                   IdentifierType.SCRIPT_HASH, 1000, False)
        s = t.leader_transfer_sig_script(st, [(DEST, 0, 1000, False)], 0)
        push = K.push_canonical(t.redeem_script(st))
        self.assertTrue(s.endswith(push))
        self.assertEqual(s[:-len(push)].hex(),
                         "20" + "aa" * 32 + "0100" + "08e803000000000000" + "0100"
                         + "41" + "00" * 65 + "0100" + "0425061d6e")


class TestBuilder(unittest.TestCase):
    def test_the_transaction_is_the_real_token_spend(self):
        tx, meta = build()
        t, p = template(), token_vault()
        i0, i1 = tx["inputs"]
        o0, o1 = tx["outputs"]
        self.assertEqual(o0["covenant"], {"authorizingInput": 1, "covenantId": COV.hex()})
        self.assertIsNone(o1["covenant"])
        self.assertEqual(i1["previousOutpoint"], {"transactionId": "22" * 32, "index": 0})
        self.assertEqual(i1["computeBudget"], TOKEN_INPUT_COMPUTE_BUDGET)
        self.assertEqual(i0["computeBudget"], 2500)
        # the carrier comes in on input 1 and goes out on output 0
        self.assertEqual(o1["value"], 1_000_000_000 + 200_000_000 - 200_000_000 - FEE)
        self.assertEqual(o0["value"], K.MIN_KCC20_OUTPUT_SOMPI)
        self.assertEqual(o0["scriptPublicKey"],
                         sh.spk_to_rpc(0, t.token_spk(DEST, IdentifierType.PUBKEY, 1000, False)))
        owner = script_hash_owner_from_params(p)
        st = K.encode_legacy_state(owner, IdentifierType.SCRIPT_HASH, 1000, False)
        self.assertTrue(bytes.fromhex(i1["signatureScript"]).endswith(
            K.push_canonical(t.redeem_script(st))))
        self.assertEqual(i0["signatureScript"], "")       # until attach
        self.assertEqual(meta["tx_binding"], tx_binding_digest(tx))
        self.assertLessEqual(meta["masses"]["compute"], pv.BLOCK_COMPUTE_LIMIT)
        self.assertGreaterEqual(FEE, meta["min_relay_fee_sompi"])
        self.assertEqual(meta["kas_leaving_sompi"], K.MIN_KCC20_OUTPUT_SOMPI + FEE)
        leg = meta["token_leg"]
        self.assertEqual(leg["token_out_spk_hex"], meta["token_out_spk"])
        self.assertEqual(leg["dest_amount_le_hex"], struct.pack("<q", 1000).hex())
        self.assertEqual((leg["state_shape"], leg["dest_is_minter"], leg["dest_id_type"]), (2, 0, 0))

    def test_no_invented_token_outpoint(self):
        with self.assertRaises(TokenRefuse):
            build(token_utxo=None)
        with self.assertRaises(TokenRefuse):
            build(token_utxo={"txid": "00" * 32, "index": 0, "amount": 200_000_000})

    def test_a_vault_without_the_branch_is_refused(self):
        t = template()
        plain = pv.VaultParams(**KW)
        owner = script_hash_owner_from_params(plain)
        with self.assertRaises(TokenNeedsScheme03):
            build(vault_params=plain,
                  token_in_spk=t.token_spk(owner, IdentifierType.SCRIPT_HASH, 1000, False))

    def test_a_fee_under_the_relay_floor_is_refused_before_the_proof(self):
        with self.assertRaises(TokenRefuse) as cm:
            build(fee_sompi=1_000_000)
        self.assertIn("TX_MASS", str(cm.exception))

    def test_an_unminable_token_budget_is_refused(self):
        # The first builder declared 14,000 units (1.4M grams) on input 1.
        with self.assertRaises(TokenRefuse):
            build(token_compute_budget=14_000)

    def test_binding_covers_the_covenant(self):
        tx, _ = build()
        moved = copy.deepcopy(tx)
        moved["outputs"][0]["covenant"]["covenantId"] = "00" * 31 + "01"
        self.assertNotEqual(tx_binding_digest(tx), tx_binding_digest(moved))
        moved = copy.deepcopy(tx)
        moved["outputs"][0]["covenant"]["authorizingInput"] = 0
        self.assertNotEqual(tx_binding_digest(tx), tx_binding_digest(moved))


class TestAttach(unittest.TestCase):
    def export(self, meta, layout=3, journal=None):
        d = tempfile.mkdtemp()
        p = token_vault()
        files = {"journal": journal or meta["journal_digest"], "image": p.image_id.hex(),
                 "control_id": p.control_id.hex(), "claim": "00" * 32,
                 "control_index": "00000000",
                 "control_digests": "00" * MODELLED_CONTROL_DIGESTS_BYTES,
                 "seal": "00" * MODELLED_SEAL_BYTES}
        for k, v in files.items():
            with open(os.path.join(d, k + ".hex"), "w") as f:
                f.write(v)
        with open(os.path.join(d, "e2e_context.json"), "w") as f:
            json.dump({"journal_layout": layout}, f)
        return d

    def test_attach_puts_the_token_unlock_on_input_0(self):
        tx, meta = build()
        out, masses, fee_floor = attach_token_unlock(tx, meta, self.export(meta), token_vault())
        u = bytes.fromhex(out["inputs"][0]["signatureScript"])
        redeem = pv.redeem_script(token_vault())
        self.assertTrue(u.endswith(bytes([pv.OP_2]) + pv.push_data(redeem)))
        self.assertEqual(tx_binding_digest(out), meta["tx_binding"])
        self.assertEqual(out["inputs"][1], tx["inputs"][1])
        self.assertEqual(masses, meta["masses"])           # the model was the real size
        self.assertLessEqual(fee_floor, FEE)

    def test_attach_refuses_a_proof_of_another_spend(self):
        tx, meta = build()
        with self.assertRaises(TokenRefuse):
            attach_token_unlock(tx, meta, self.export(meta, journal="ab" * 32), token_vault())
        with self.assertRaises(TokenRefuse):
            attach_token_unlock(tx, meta, self.export(meta, layout=1), token_vault())
        moved = copy.deepcopy(tx)
        moved["outputs"][1]["value"] -= 1
        with self.assertRaises(TokenRefuse):
            attach_token_unlock(moved, meta, self.export(meta), token_vault())

    def test_attach_refuses_an_empty_export_cleanly(self):
        # A dev-mode run writes no export; attach raised FileNotFoundError.
        tx, meta = build()
        with self.assertRaises(TokenRefuse) as cm:
            attach_token_unlock(tx, meta, tempfile.mkdtemp(), token_vault())
        self.assertIn("PROOF_EXPORT", str(cm.exception))


class TestPins(unittest.TestCase):
    def test_a_pin_holds_the_bytes(self):
        t = template()
        pins = TemplatePins()
        pins.pin("legacy", "kcc20", t.template_hash.hex(), len(t.prefix), len(t.suffix),
                 template_sha256_hex=t.local_digest().hex())
        pins.require_pinned("legacy", t.template_hash.hex(), template=t)
        moved = K.TokenTemplate(t.prefix, t.suffix[:-1] + b"\x51", shape="legacy",
                                template_hash=t.template_hash, leader_tag=t.leader_tag)
        with self.assertRaises(PinRefuse):
            pins.require_pinned("legacy", t.template_hash.hex(), template=moved)
        with self.assertRaises(PinRefuse):
            TemplatePins().require_pinned("legacy", t.template_hash.hex(), template=t)


class TestMass(unittest.TestCase):
    def test_per_input_budgets_and_covenant_outputs(self):
        a = pv.transaction_masses(1, [(10, 35, 10**9), (10, 35, 10**9)], [(35, 10**9)],
                                  budget_units=[2500, 2])
        b = pv.transaction_masses(1, [(10, 35, 10**9), (10, 35, 10**9)], [(35, 10**9, True)],
                                  budget_units=[2500, 2])
        self.assertEqual(a["compute"] - a["size"] - 37 * 10, 100 * 2502)
        self.assertEqual(b["size"] - a["size"], 34)
        with self.assertRaises(ValueError):
            pv.transaction_masses(1, [(10, 35, 10**9)], [(35, 10**9)], budget_units=[1, 2])


class TestFundCovenant(unittest.TestCase):
    def test_fetch_utxos_keeps_the_covenant_id(self):
        from wallet.tn10 import fund
        res = {"entries": [
            {"outpoint": {"transactionId": "aa" * 32, "index": 0},
             "utxoEntry": {"amount": 5, "scriptPublicKey": "0000aa20" + "bb" * 32 + "87",
                           "blockDaaScore": 1, "isCoinbase": False, "covenantId": COV.hex()}},
            {"outpoint": {"transactionId": "cc" * 32, "index": 1},
             "utxoEntry": {"amount": 9, "scriptPublicKey": "000051",
                           "blockDaaScore": 1, "isCoinbase": False, "covenantId": None}}]}
        with mock.patch.object(fund, "_rpc", return_value=res):
            us = fund.fetch_utxos(None, "kaspatest:x")
        self.assertEqual({u["amount"]: u["covenant_id"] for u in us}, {5: COV, 9: None})

    def test_build_signed_sends_the_covenant_it_signs(self):
        from wallet.tn10 import fund
        spk = b"\x20" + b"\xee" * 32 + b"\xac"
        chosen = [{"txid": b"\x5a" * 32, "index": 3, "amount": 1_000_000_000,
                   "spk_version": 0, "spk_script": spk}]
        seen = []

        def fake_sign(tx, i, utxos, secret):
            seen.append(sh.calc_schnorr_signature_hash(tx, i, utxos))
            return b"\x41" + b"\x00" * 65
        gen = bytes.fromhex("aa20" + "6c" * 32 + "87")
        with mock.patch.object(sh, "sign_input_p2pk", fake_sign), \
                contextlib.redirect_stdout(io.StringIO()):
            tx = fund.build_signed(None, spk, chosen, [(gen, 0, 200_000_000, (0, COV)),
                                                       (spk, 0, 799_000_000)], 1_000_000)
            fund.build_signed(None, spk, chosen, [(gen, 0, 200_000_000, (0, b"\x01" * 32)),
                                                  (spk, 0, 799_000_000)], 1_000_000)
            with self.assertRaises(SystemExit):
                fund.build_signed(None, spk, [dict(chosen[0], covenant_id=COV)],
                                  [(spk, 0, 999_000_000)], 1_000_000)
        self.assertEqual(sh.to_rpc(tx)["outputs"][0]["covenant"],
                         {"authorizingInput": 0, "covenantId": COV.hex()})
        self.assertNotEqual(seen[0], seen[1])


class TestRunbook(unittest.TestCase):
    def run_rb(self, argv):
        from wallet.tn10 import token_runbook as rb
        err = io.StringIO()
        with mock.patch.object(rb, "require_device_auth", return_value={"level": "pin"}), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
                self.assertRaises(SystemExit):
            rb.main(argv)
        return err.getvalue()

    def test_an_unpinned_template_is_refused(self):
        from wallet.tn10 import token_runbook as rb
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            rb.load_template(ARTIFACT, os.path.join(tempfile.mkdtemp(), "pins.json"))
        self.assertIn("TOKEN_TEMPLATE_UNPINNED", err.getvalue())

    def test_submit_will_not_send_without_the_pin_and_ownership_inputs(self):
        d = tempfile.mkdtemp()
        tx, meta = build()
        spend = os.path.join(d, "spend.json")
        with open(spend, "w") as f:
            json.dump({"tx": tx, "meta": meta}, f)
        pol = os.path.join(d, "policy.json")
        with open(pol, "w") as f:
            json.dump({"network": "testnet-10"}, f)
        err = self.run_rb(["submit", "--spend", spend, "--policy", pol])
        self.assertIn("nothing was sent", err)

    def test_prover_env_states_the_leg_and_the_carrier(self):
        from wallet.tn10 import token_runbook as rb
        tx, meta = build()
        env = rb.prover_env({"tx": tx, "meta": meta}, "proof-export/x", "/l.json")
        self.assertEqual(env["PQ_TOKEN_CARRIER"], "200000000")
        self.assertEqual(env["PQ_AMOUNT"], "1000000000")
        self.assertEqual(env["PQ_TOKEN_LEG"], "/l.json")
        self.assertEqual(env["PQ_OUT0"], "0:%s:%d" % (meta["token_out_spk"][4:], meta["out0"]))

    def test_submit_refuses_a_missing_policy_rather_than_the_builtin_defaults(self):
        # Policy.load falls back to defaults with no device, hours or velocity
        # rule; submit used to accept that for a mistyped --policy.
        d = tempfile.mkdtemp()
        tx, meta = build()
        spend = os.path.join(d, "spend.json")
        with open(spend, "w") as f:
            json.dump({"tx": tx, "meta": meta}, f)
        err = self.run_rb(["submit", "--spend", spend, "--policy", os.path.join(d, "nope.json")])
        self.assertIn("no spend policy", err)
        self.assertIn("nothing was sent", err)

    def test_a_token_proof_needs_a_longer_session_than_a_kas_proof(self):
        # The TN10 token proof took 44.2 min; a session with 40 min left
        # passes the KAS allowance (30) and must not start a token proof.
        import time
        from wallet import cli
        from wallet.network import Policy
        from wallet.tn10 import token_runbook as rb
        pol = Policy({"require_device_auth": True, "min_auth_level": "pin"})
        sess = {"level": "biometric", "expires": time.time() + 40 * 60}
        d = tempfile.mkdtemp()
        tx, meta = build()
        spend = os.path.join(d, "spend.json")
        with open(spend, "w") as f:
            json.dump({"tx": tx, "meta": meta}, f)
        err = io.StringIO()
        with mock.patch("wallet.biometric.require_device_auth", return_value=sess), \
                mock.patch.object(cli, "vault_spend_policy", return_value=pol), \
                mock.patch.object(cli, "run", side_effect=AssertionError("proved")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            cli.require_session_for_proof(pol)          # the KAS allowance passes
            with self.assertRaises(SystemExit):
                rb.main(["prove", "--spend", spend])
        self.assertIn("AUTH_DEVICE", err.getvalue())
        self.assertIn("nothing was proved", err.getvalue())

    def test_bundle_paths_name_no_account_and_still_load(self):
        from wallet.tn10 import token_runbook as rb
        home = os.path.expanduser("~")
        short = rb._home_short(os.path.join(home, "x", "pins.json"))
        self.assertEqual(short, os.path.join("~", "x", "pins.json"))
        self.assertNotIn(home, short)
        self.assertEqual(rb._home_short("/opt/p.json"), "/opt/p.json")
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            rb.load_template(rb._home_short(os.path.abspath(ARTIFACT)),
                             os.path.join(tempfile.mkdtemp(), "pins.json"))
        self.assertIn("TOKEN_TEMPLATE_UNPINNED", err.getvalue())


if __name__ == "__main__":
    unittest.main()
