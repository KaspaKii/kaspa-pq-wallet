#!/usr/bin/env python3
"""pq: the post-quantum Kaspa wallet.

One command. Everything underneath it already worked; this is the part that
makes it a wallet rather than a collection of modules.

    pq status                      what exists and what state it is in
    pq new                         create the funding wallet
    pq receive                     the address to fund
    pq send <address> <amount>     an ordinary spend
    pq vault new [--name NAME]     pin a post-quantum vault
    pq vault new --v2 --cold <address>
                                   pin a two-phase vault with a veto window
    pq vault new --slh-dsa --pubkeys <pk.json>... -k 2
                                   pin an SLH-DSA vault (in-script SLH-DSA-SHA2-128s,
                                   NIST category 1; docs/SLH-DSA-VAULT.md)
    pq vault fund <name> <amount>  move funds into it
    pq vault spend <name> --to <address> <amount>
                                   v1: the whole zk flow, one command
    pq vault recover <name> --to <address>
                                   the escape hatch, v1 and v2
    pq drill                       verify descriptors and share sets

A v2 vault spends in two phases, because the point of it is that there is a
window in which a spend can be stopped:

    pq vault propose <name> --to <address>:<amount> [--to ...]
    pq vault unvault <name>        prove, and move to staging in public view
    pq vault sign-request <name>   the file offline signers sign (then unvault --sigs)
    pq vault veto <name>           stop it, send everything to cold
    pq vault complete <name>       once the delay has elapsed

Amounts are in KAS unless suffixed with `s` for sompi.

TESTNET-10. Every key here is a throwaway. See SECURITY.md.

Copyright (c) 2026 KiiLabs. Apache-2.0.
"""
import argparse
import decimal
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from wallet import pqvault as pv                                    # noqa: E402
from wallet.kaspa_address import address_to_script_pubkey           # noqa: E402
from wallet.tn10 import keytool, sighash as sh, vault_params as vpm  # noqa: E402
from wallet.tn10.broker import connect, _rpc                        # noqa: E402
from wallet.tn10.fund import fetch_utxos, kas, spendable, build_signed, select, CHANGE_FLOOR  # noqa: E402
from wallet.kaspa_address import encode_p2sh_address                # noqa: E402
from wallet.v2 import binding as VB, scripts as VS, tn10 as v2      # noqa: E402

KEYS = os.environ.get("PQ_HOME", os.path.join(HERE, "tn10", "keys"))
PROVER = os.path.join(ROOT, "prover")
NODE = os.environ.get("PQ_NODE", "ws://127.0.0.1:18210")
FUNDING = os.path.join(KEYS, "tn10-funding.testnet-only.json")
SOMPI = 100_000_000
UNVAULT_FEE = 100_000_000


# ------------------------------------------------------------------ helpers
def amount(text):
    """`5` is 5 KAS; `5s` is 5 sompi. Being explicit beats being clever, but a
    wallet that makes you count zeros is a wallet that loses money.
    Parsed exactly, never through a float: a sign, nan, inf or a ninth
    decimal place is refused rather than rounded."""
    raw = str(text).strip()
    if raw.endswith("s"):
        digits = raw[:-1]
        if not (digits.isascii() and digits.isdigit()):
            die("%r is not a sompi amount: write whole sompi like 150000000s" % raw)
        return int(digits)
    try:
        kas_value = decimal.Decimal(raw)
    except decimal.InvalidOperation:
        die("%r is not an amount: write KAS like 1.5 or sompi like 150000000s" % raw)
    if not kas_value.is_finite() or kas_value < 0:
        die("%r is not an amount: it must be a finite KAS value of zero or more" % raw)
    exact = decimal.Context(prec=100, traps=[decimal.Inexact, decimal.InvalidOperation])
    try:
        sompi = exact.multiply(kas_value, SOMPI)
        return int(exact.to_integral_exact(sompi))
    except (decimal.Inexact, decimal.InvalidOperation):
        die("%r has more than 8 decimal places; 1 sompi is 0.00000001 KAS" % raw)


def _read_text(path):
    with open(path) as fh:
        return fh.read()


def _load_json(path):
    with open(path) as fh:
        return json.load(fh)


def die(msg):
    print("error: %s" % msg, file=sys.stderr)
    raise SystemExit(1)


def node():
    try:
        return connect(NODE)
    except SystemExit:
        raise
    except Exception as e:
        die("cannot reach the node at %s (%s).\n"
            "       start it with:  kaspad --testnet --netsuffix=10 --utxoindex \\\n"
            "                              --rpclisten-json=127.0.0.1:18210" % (NODE, e))


def vault_paths():
    if not os.path.isdir(KEYS):
        return []
    out = []
    for f in sorted(os.listdir(KEYS)):
        if not f.endswith(".json") or "funding" in f:
            continue
        p = os.path.join(KEYS, f)
        try:
            d = _load_json(p)
        except Exception:
            continue
        if "address" in d and ("recovery_hash_hex" in d or "recovery_hashes_hex" in d):
            out.append((f[:-len(".testnet-only.json")] if f.endswith(".testnet-only.json")
                        else f[:-5], p, d))
    return out


def shares_dir(d):
    """Find the share set for a vault by its recovery hash, not by a filename
    convention: the descriptor may be renamed and the shares must still be
    found, because the moment they cannot be found they are not a backup."""
    want = d.get("recovery_hash_hex")
    # A v2 descriptor has no single recovery hash. Without this, `want` is
    # None and the comparison below matches every record that also lacks the
    # key, which is the wrong kind of match to make about a backup.
    if not want or not os.path.isdir(KEYS):
        return ""
    for entry in sorted(os.listdir(KEYS)):
        full = os.path.join(KEYS, entry)
        if not os.path.isdir(full):
            continue
        for f in os.listdir(full):
            if not f.endswith(".json"):
                continue
            try:
                rec = _load_json(os.path.join(full, f))
            except Exception:
                continue
            # A restored descriptor carries the same recovery hash and is not
            # a share (export run, 6 December 2026: keys/restored/ sorted
            # before shares-e-v1/ and was taken for the share set).
            if rec.get("recovery_hash_hex") == want and "share_index" in rec:
                return full
    return ""


def share_count(d):
    p = shares_dir(d)
    return len([f for f in os.listdir(p) if f.endswith(".json")]) if p else 0


def funding_wallet():
    if not os.path.exists(FUNDING):
        die("no funding wallet yet. Run:  pq new")
    return keytool.load(FUNDING)


def run(cmd, cwd=None, env=None, label=None):
    """Run a subprocess, streaming its output with a prefix so a twenty-minute
    step does not look like a hang."""
    if label:
        print("  [%s] %s" % (label, " ".join(cmd[:3]) + (" ..." if len(cmd) > 3 else "")))
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.Popen(cmd, cwd=cwd, env=e, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, bufsize=1)
    tail = []
    for line in p.stdout:
        line = line.rstrip()
        tail.append(line)
        if any(k in line for k in ("composite:", "succinct:", "Proving", "Compressing",
                                   "policy_hash", "guest image id", "journal_digest",
                                   "control_id",
                                   "committed journal", "error", "panicked", "warning: unused")):
            print("  | %s" % line, flush=True)
    p.wait()
    p.stdout.close()
    if p.returncode != 0:
        print("\n".join("  | " + t for t in tail[-15:]), file=sys.stderr)
        die("%s failed (exit %d)" % (label or cmd[0], p.returncode))
    return tail


# ------------------------------------------------------------------- status
def cmd_status_security(a):
    """Security posture summary (policy, pins, velocity, backup)."""
    from wallet.network import Policy
    from wallet.pins import TemplatePins
    pol = Policy.load("policy.json")
    pins = TemplatePins.load("pins.json")
    import platform as _platform
    print("pq security posture")
    print("  platform             %s %s" % (_platform.system(), _platform.release()))
    print("  network              %s" % pol.network)
    print("  mainnet_enabled      %s" % pol.mainnet_enabled)
    print("  require_review_hash  %s" % pol.data.get("require_review_hash"))
    print("  require_pins         %s" % pol.data.get("require_pins"))
    print("  allow_krc20_spend    %s" % pol.data.get("allow_krc20_spend"))
    print("  max_vault_spend      %s sompi" % pol.data.get("max_vault_spend_sompi"))
    print("  velocity window      %d events" % len(spend_window().recent()))
    try:
        pinned = sum(len(x) for x in pins.data.values())
        print("  template pins        %d rows" % pinned)
    except Exception:
        print("  template pins        (none)")
    print("  self-review          docs/SECURITY-AUDIT-2026-10-24.md")
    return 0


def cmd_status(a):
    print("pq  post-quantum Kaspa wallet   testnet-10")
    print()
    ws = node()
    try:
        info = _rpc(ws, "getBlockDagInfo", {})
        daa = int(info["virtualDaaScore"])
        print("node        %s   DAA %d" % (NODE, daa))

        if os.path.exists(FUNDING):
            _, _, addr = keytool.load(FUNDING)
            utxos, immature = spendable(fetch_utxos(ws, addr), daa)
            total = sum(u["amount"] for u in utxos)
            print("wallet      %s" % addr)
            print("            %s across %d UTXO(s)%s"
                  % (kas(total), len(utxos),
                     ", %d immature coinbase held" % len(immature) if immature else ""))
        else:
            print("wallet      none yet          run:  pq new")

        vaults = vault_paths()
        print()
        if not vaults:
            print("vaults      none yet          run:  pq vault new")
        for name, path, d in vaults:
            us = fetch_utxos(ws, d["address"])
            bal = sum(u["amount"] for u in us)
            horizon = int(d["recovery_lock_daa"])
            left = horizon - daa
            kind = "v2" if "recovery_hashes_hex" in d else "v1"
            print("%s vault  %s" % (kind, name))
            print("    %s" % d["address"])
            print("    %-10s %s" % ("funded" if us else "empty", kas(bal)))
            print("    recovery  DAA %d, %s"
                  % (horizon, "REACHED. Roll this vault." if left <= 0 else human_blocks(left)))
            if kind == "v2":
                for line in v2_flight(ws, path, d, daa, us):
                    print("    %s" % line)
                print("    secrets   %d-of-%d recovery, %d-of-%d veto, all in one file"
                      % (d["recovery_m"], len(d["recovery_hashes_hex"]), d["veto_m"],
                         d.get("veto_n") or len(d.get("veto_hashes_hex", []))))
            else:
                n = share_count(d)
                print("    shares    %s" % (
                    "%d present in %s" % (n, os.path.basename(shares_dir(d))) if n
                    else "NOT SPLIT. One file holds the only copy of the recovery preimage."))
            print()
    finally:
        ws.close()
    print()
    try:
        from wallet.assets import coverage_matrix, loads_inventory
        inv_path = os.path.join(os.path.dirname(FUNDING) if False else ".", "tokens.json")
        # per-vault inventory lives beside the descriptor as <name>.tokens.json
        for name, path, d in vaults:
            tp = path[:-len(".json")] + ".tokens.json" if path.endswith(".json") else path + ".tokens.json"
            if not os.path.exists(tp):
                continue
            inv = loads_inventory(_read_text(tp))
            print("tokens    %s" % name)
            for row in inv.total_by_asset().values():
                flag = "" if row["consensus_secured"] else "  [indexer-only, not PQ]"
                print("            %-16s %s%s" % (row["asset"].label(), row["amount"], flag))
            for w in inv.warnings():
                print("            warn: %s" % w)
            print()
    except Exception as e:
        print("tokens    inventory unreadable: %s" % e)
    print()
    print("testnet only. no warranty, no insurance.")


def cmd_portfolio(a):
    from wallet.assets import loads_inventory, Inventory
    from wallet.network import Policy
    from wallet.portfolio import portfolio_report, format_report
    inv = Inventory()
    for name, path, d in vault_paths():
        tp = _tokens_path(path)
        if os.path.exists(tp):
            for p in loads_inventory(_read_text(tp)).positions:
                inv.add(p)
    kas = 0
    try:
        ws = node()
        if os.path.exists(FUNDING):
            _, _, addr = keytool.load(FUNDING)
            us, _ = spendable(fetch_utxos(ws, addr), int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"]))
            kas = sum(u["amount"] for u in us)
        ws.close()
    except Exception:
        pass
    rep = portfolio_report(kas_sompi=kas, inventory=inv, policy=Policy.load("policy.json"))
    sys.stdout.write(format_report(rep))
    try:
        from wallet.kns import KnSInventory, format_names
        sys.stdout.write(format_names(KnSInventory("kns.json").list()))
    except Exception:
        pass
    return 0


def cmd_fee(a):
    from wallet.fees import estimate_fee, tiers_for
    amt = amount(a.amount) if a.amount else 100_000_000
    ins = [(200, 100, amt + 50_000_000)]
    outs = [(34, amt)]
    if a.tier:
        e = estimate_fee(ins, outs, a.tier)
        print("%s fee_sompi=%s min_relay=%s" % (a.tier, e["fee_sompi"], e["min_relay_sompi"]))
    else:
        for k, v in tiers_for(ins, outs).items():
            print("%s fee_sompi=%s" % (k, v["fee_sompi"]))
    return 0


def cmd_book(a):
    from wallet.addressbook import AddressBook
    book = AddressBook("addressbook.json")
    if getattr(a, "bcmd", None) == "add":
        book.add(a.name, a.address, network=a.network, note=a.note)
        book.save()
        print("saved %s" % a.name)
        return 0
    if getattr(a, "bcmd", None) == "remove":
        book.remove(a.name)
        book.save()
        print("removed %s" % a.name)
        return 0
    for name, row in sorted(book.list().items()):
        print("%-16s %s  %s" % (name, row["address"], row.get("note", "")))
    return 0


def cmd_tui(a):
    from wallet.tui import main as tui_main
    args = ["--once"] if getattr(a, "once", False) else []
    return tui_main(args)


def cmd_kns(a):
    from wallet.kns import KnSInventory, format_names, KnSRefuse
    inv = KnSInventory("kns.json")
    if getattr(a, "kcmd", None) == "add":
        inv.add(a.name, owner_address=a.owner, deed_address=a.deed,
                verified=a.verified, note=a.note)
        inv.save()
        print("recorded %s" % a.name)
        return 0
    if getattr(a, "kcmd", None) == "show":
        try:
            rec = inv.show(a.name)
        except KnSRefuse as e:
            die(str(e))
        for k, v in rec.items():
            print("%s: %s" % (k, v))
        return 0
    rows = inv.list(verified_only=getattr(a, "verified_only", False))
    sys.stdout.write(format_names(rows))
    return 0


def cmd_tokens(a):
    """Show the multi-asset coverage matrix (docs/MULTI-ASSET.md)."""
    from wallet.assets import coverage_matrix
    m = coverage_matrix()
    caps = m["capabilities"]
    print("kaspa-pq-wallet multi-asset coverage")
    print()
    hdr = "%-16s" % "family" + "".join("%-18s" % c for c in caps)
    print(hdr)
    print("-" * len(hdr))
    for fam, row in m["rows"].items():
        cells = []
        for c in caps:
            v = row[c]
            cells.append("%-18s" % ("yes" if v is True else ("no" if v is False else str(v))))
        print("%-16s" % fam + "".join(cells))
    print()
    print("KRC-20 is indexer-only and cannot be PQ-authorized.")
    print("KCC20Minter is tracked, not a spendable vault balance.")
    print("See docs/MULTI-ASSET.md.")


def human_blocks(n):
    secs = n / 10.0                      # testnet-10 runs about 10 blocks/second
    if secs < 90:
        return "%d blocks, about %ds" % (n, secs)
    if secs < 5400:
        return "%d blocks, about %d min" % (n, secs / 60)
    if secs < 172800:
        return "%d blocks, about %.1f h" % (n, secs / 3600)
    return "%d blocks, about %.1f days" % (n, secs / 86400)


# -------------------------------------------------------------- basic wallet
def cmd_new(a):
    if os.path.exists(FUNDING):
        die("a funding wallet already exists at %s" % FUNDING)
    d, px = keytool.generate()
    addr = keytool.save(FUNDING, d, px)
    print("created  %s" % addr)
    print("saved to %s (mode 0600)" % FUNDING)
    print("backend  %s" % keytool.BACKEND)
    print()
    print("fund it:  https://faucet.kaspanet.io/")


def cmd_receive(a):
    _, _, addr = funding_wallet()
    print(addr)
    if getattr(a, "uri", False) or getattr(a, "amount", None):
        from wallet.uri import build_uri
        amt = amount(a.amount) if a.amount else None
        print()
        print(build_uri(addr, amount_sompi=amt, label=getattr(a, "label", None)))
    print()
    print("faucet: https://faucet.kaspanet.io/")


# Change under CHANGE_FLOOR is paid as fee rather than made into a dust
# output. Up to this much it is folded with a note: it equals the 0.01 KAS
# fee `pq send` and `pq vault fund` pay by default, so a fold at most doubles
# the default fee. More is refused before signing unless --fold-change (export
# run on testnet-10, 6 December 2026: 0.28 KAS on one send and 0.13 KAS on
# one vault funding went to the fee under -y).
FOLD_BOUND = 1_000_000


def cmd_send(a):
    secret, _, addr = funding_wallet()
    our_ver, our_spk = address_to_script_pubkey(addr)
    dest_ver, dest_spk = address_to_script_pubkey(a.to)
    amt, fee = amount(a.amount), amount(a.fee)
    ws = node()
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
        utxos, _ = spendable(fetch_utxos(ws, addr), daa)
        chosen, got = select(utxos, amt + fee)
        outputs = [(dest_spk, dest_ver, amt)]
        change = got - amt - fee
        if change >= CHANGE_FLOOR:
            outputs.append((our_spk, our_ver, change))
        elif change > 0:
            if change > FOLD_BOUND and not getattr(a, "fold_change", False):
                die("the change of %s is below the %s dust floor, so it would be paid as "
                    "fee (a fee of %s); nothing was signed. Use an amount of %s (the "
                    "selected inputs less the fee), or one that leaves at least %s of "
                    "change, or pass --fold-change to pay it as fee"
                    % (kas(change), kas(CHANGE_FLOOR), kas(fee + change), kas(amt + change),
                       kas(CHANGE_FLOOR)))
            print("folding %s of change into the fee (below the dust floor)" % kas(change))
            fee += change
        tx = build_signed(secret, our_spk, chosen, outputs, fee)
        print("sending %s to %s, fee %s" % (kas(amt), a.to, kas(fee)))
        if not a.yes:
            confirm("send %s" % kas(amt))
        res = _rpc(ws, "submitTransaction",
                   {"transaction": sh.to_rpc(tx), "allowOrphan": False})
        print("sent    %s" % res.get("transactionId", res))
    finally:
        ws.close()


def confirm(what):
    r = input("confirm %s? [y/N] " % what).strip().lower()
    if r not in ("y", "yes"):
        die("cancelled")


# -------------------------------------------------------------------- vaults
def find_vault(name):
    """Exact name wins; a partial name is accepted only when it is
    unambiguous. The old rule took the first suffix match, which is a fine
    way to veto the wrong vault."""
    vaults = vault_paths()
    for v in vaults:
        if v[0] == name:
            return v
    part = [v for v in vaults if name in v[0]]
    if len(part) == 1:
        return part[0]
    if len(part) > 1:
        die("%r matches %d vaults (%s). Name one exactly."
            % (name, len(part), ", ".join(v[0] for v in part)))
    die("no vault called %r. Run:  pq status" % name)


def is_v2(d):
    return "recovery_hashes_hex" in d


def is_slh(d):
    return d.get("vault_type") == "slh1"


def proposal_path(path):
    """A proposal lives beside its vault. One vault, one live proposal: a
    second proposal against the same UTXO is not a feature, it is two ways to
    spend one coin and only one of them can win."""
    stem, base = os.path.split(path)
    base = base[:-len(".testnet-only.json")] if base.endswith(".testnet-only.json") else base
    here = os.path.join(stem, base + "-proposal.testnet-only.json")
    if os.path.exists(here):
        return here
    # Vaults pinned before the CLI existed used a parallel naming scheme:
    # tn10-v2-vault-g beside tn10-v2-proposal-g. The "vault" in the name has
    # to actually be there. Without that guard a vault called tn10-v2-cli
    # substitutes nothing, and the descriptor becomes its own proposal.
    if "vault" in base:
        legacy = os.path.join(stem, base.replace("vault", "proposal") + ".testnet-only.json")
        if legacy != path and os.path.exists(legacy):
            return legacy
    return here


def ns(**kw):
    """wallet.v2.tn10 already implements every v2 flow and is the thing the
    engine conformance tests exercise. Calling it with the namespace it
    expects beats reimplementing it here: three independent implementations of
    one spec is exactly how WC-RT-42 got written three times over."""
    base = dict(vault=None, proposal=None, node=NODE, network="testnet",
                tiers=v2.DEFAULT_TIERS, policy_hash=None, pk_hashes=None,
                image_id=None, control_id=None, cold=None, policy_n=5,
                recovery_n=3, recovery_m=2, recovery_lock=0, veto_n=3, veto_m=2,
                to=[], dest=None, proposal_id="", memo="", valid_from_offset=0,
                valid_window=200_000, export_dir=None, submit=False)
    base.update(kw)
    return argparse.Namespace(**base)


def read_policy(tail):
    """Policy hash and guest image id from a policy-mode run, and the control
    id from the proof exports on disk.

    The first two come from the binary that was just compiled. The third
    cannot: the value the tag-0x21 script pushes is the succinct receipt's own
    control id, not the recursion crate's ALLOWED_CONTROL_ROOT, and only a
    receipt carries it. (Tried the constant; it is a different 32 bytes. The
    only reason that mistake cost nothing is that v2 keeps control_id in the
    witness, so the vault address does not depend on it.) So it is read from
    the exports, which must all agree.
    """
    got = {}
    for line in tail:
        for key, prefix in (("policy", "policy_hash"), ("image", "guest image id")):
            if line.startswith(prefix) and "=" in line:
                got[key] = line.split("=", 1)[1].strip()
    missing = [k for k in ("policy", "image") if not got.get(k)]
    if missing:
        die("the prover did not report %s" % ", ".join(missing))
    return got["policy"], got["image"], control_id_from_exports()


# F2: a fresh clone has no proof export, so it could not pin a vault before
# its first proof, and the command it was told to run needs a spend's outpoint
# and outputs. The succinct receipt's control id is fixed by the RISC Zero
# recursion circuit, not by the vault. MEASURED: every proof export on the
# development machine, July to 5 December 2026, carries the value below, and
# the prover's lock file names risc0-circuit-recursion 4.0.4. Both vault forms
# keep control_id in the witness, so the address does not depend on it, and
# each spend compares it with the receipt before anything is broadcast.
KNOWN_CONTROL_IDS = {
    "4.0.4": "7a8f24092c34ed3eb81b3d0a0b796c588c615d3488ef9e61c21dbd1e4b83ea6e",
}

# F2: one proof over a made-up outpoint, with throwaway keys of its own, writes
# the control id to proof-export/. Nothing goes on chain.
CONTROL_ID_PROBE = (
    "cd %s && PQ_KEYDIR=keys/control-id-probe PQ_EXPORT=proof-export/control-id-probe \\\n"
    "         PQ_TXID=%s PQ_INDEX=0 PQ_AMOUNT=300000000 \\\n"
    "         PQ_OUT0=0:aa20%s87:100000000 PQ_OUT1=0:aa20%s87:100000000 \\\n"
    "         cargo run --release --bin prove_vault_tn10" % ("%s", "00" * 32, "00" * 32, "00" * 32))


def recursion_circuit_version():
    """The risc0-circuit-recursion version the prover's lock file pins."""
    import re
    try:
        with open(os.path.join(PROVER, "Cargo.lock")) as f:
            text = f.read()
    except OSError:
        return None
    m = re.search(r'name = "risc0-circuit-recursion"\s*\nversion = "([^"]+)"', text)
    return m.group(1) if m else None


def control_id_from_exports():
    seen = {}
    root = os.path.join(PROVER, "proof-export")
    for entry in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        f = os.path.join(root, entry, "control_id.hex")
        if os.path.exists(f):
            seen.setdefault(_read_text(f).strip(), []).append(entry)
    if not seen:
        circuit = recursion_circuit_version()
        if circuit in KNOWN_CONTROL_IDS:                # F2
            print("control id     = %s (no proof export yet: the value receipts from "
                  "risc0-circuit-recursion %s carry)" % (KNOWN_CONTROL_IDS[circuit], circuit))
            return KNOWN_CONTROL_IDS[circuit]
        die("no proof export to read the control id from, and no recorded control id\n"
            "       for this prover's risc0-circuit-recursion (%s). One proof gives it,\n"
            "       about 25 minutes, nothing on chain:\n"
            "       %s\n"
            "       Then run this command again."
            % (circuit or "not found in prover/Cargo.lock", CONTROL_ID_PROBE % PROVER))
    if len(seen) > 1:
        die("proof exports disagree about the control id, which means the\n"
            "       prover toolchain changed under them:\n"
            + "\n".join("       %s  %s" % (k[:16] + "...", ", ".join(v))
                        for k, v in seen.items())
            + "\n       Re-prove and delete the stale exports before pinning a vault.")
    return next(iter(seen))


V2_KEYDIR = "keys/tn10-vault-v2"
V2_EXPORT = "tn10-vault-v2"


def cmd_vault_new(a):
    if getattr(a, "token", False) and (getattr(a, "v2", False) or getattr(a, "slh_dsa", False)):
        die("--token is a v1 vault shape; v2 and SLH-DSA vaults have no token branch")
    if getattr(a, "v2", False):
        return cmd_vault_new_v2(a)
    if getattr(a, "slh_dsa", False):
        from wallet.slh import cli_slh
        return cli_slh.cmd_new(a)
    name = a.name or "vault-%d" % int(time.time())
    out = os.path.join(KEYS, "%s.testnet-only.json" % name)
    if os.path.exists(out):
        die("a vault called %r already exists" % name)

    print("deriving the policy (this builds the prover once, about a minute)")
    tail = run(["cargo", "run", "--release", "--quiet", "--bin", "prove_vault_tn10"],
               cwd=PROVER, env={"PQ_MODE": "policy", "PQ_KEYDIR": "keys/tn10-vault"},
               label="policy")
    policy, image, control = read_policy(tail)

    ws = node()
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
    finally:
        ws.close()
    horizon = daa + a.recovery_blocks
    # WC-RT-65: Path B pays only this, so it is fixed now. The default is the
    # funding wallet, the same place `pq vault recover` has always sent it.
    # That is a bare key, accepted for a testnet rehearsal only; one named
    # explicitly needs --allow-bare-key-recovery.
    recovery_to = getattr(a, "recovery_to", None)
    allow_bare = bool(getattr(a, "allow_bare_key_recovery", False)) or not recovery_to
    recovery_to = recovery_to or funding_wallet()[2]

    vpm.create(argparse.Namespace(
        out=out, policy_hash=policy, image_id=image, control_id=control,
        export_dir=None, recovery_lock=horizon, network="testnet",
        legacy_control_id=False, k=2, recovery_address=recovery_to,
        recovery_max_fee=pv.DEFAULT_RECOVERY_MAX_FEE, legacy_unbound_path_b=False,
        allow_bare_key_recovery=allow_bare,
        token_spend=bool(getattr(a, "token", False)),
        pk_hashes=os.path.join(PROVER, "keys", "tn10-vault", "pk_hashes.json")))
    print()
    print("recovery horizon DAA %d (%s from now)" % (horizon, human_blocks(a.recovery_blocks)))
    print()
    print("BACK UP %s BEFORE FUNDING." % out)
    print("It holds the only copy of the recovery preimage. Split it with:")
    print("  python3 -m wallet.tn10.custody split --descriptor %s --m 2 --n 3 \\" % out)
    print("      --out %s" % os.path.join(KEYS, "shares-%s" % name))


def cmd_vault_fund(a):
    name, path, d = find_vault(a.name)
    a.to, a.amount, a.yes, a.fee = d["address"], a.amount, a.yes, "0.01"
    print("funding vault %s" % name)
    cmd_send(a)


# The shipped spend policy, found beside this code. Where the operator happens
# to be standing must not decide which rules a spend is held to.
VAULT_POLICY = os.path.join(ROOT, "policies", "energy-desk-default.json")


def spend_policy_path():
    return os.environ.get("PQ_POLICY") or VAULT_POLICY


def spend_window():
    """The velocity log `pq vault spend` writes, for the screens that count it."""
    from wallet.network import Policy
    from wallet.velocity import VelocityLog
    return VelocityLog.for_policy(Policy.load(spend_policy_path()))


def vault_spend_policy():
    """The policy `pq vault spend` is gated by: the one PQ_POLICY names, else
    the shipped one. If it is not there the spend is refused. There is no
    weaker policy to fall back to."""
    from wallet.network import Policy
    path = spend_policy_path()
    if not os.path.isfile(path):
        die("no spend policy at %s, so nothing was proved or sent" % path)
    return Policy.load(path)


# X4: the slowest v1 proof measured as typed took 26.9 min (testnet-10,
# 5 December 2026, on a loaded machine). A device session with less than this
# left when the proof starts would be refused at the gate after it.
PROOF_ALLOWANCE = 1800


def require_session_for_proof(policy, allowance=PROOF_ALLOWANCE):
    """X4: the gate checks the device session after the proof. Check it before
    the proof too, so a missing or short session costs nothing. `allowance`
    is the longest the proof is expected to take, in seconds."""
    if not policy.data.get("require_device_auth"):
        return
    from wallet.biometric import require_device_auth, AuthDeviceError
    try:
        rec = require_device_auth(min_level=policy.data.get("min_auth_level", "pin"))
    except AuthDeviceError as e:
        die("AUTH_DEVICE: %s, so nothing was proved or sent" % e)
    left = int(rec.get("expires", 0) - time.time())
    if left < allowance:
        die("AUTH_DEVICE: the device session ends in %d min and a proof can take %d,\n"
            "       so nothing was proved or sent. Run:  pq auth unlock"
            % (max(left, 0) // 60, allowance // 60))


def cmd_vault_spend(a):
    name, path, d = find_vault(a.name)
    if is_slh(d):
        from wallet.slh import cli_slh
        return cli_slh.cmd_spend(a, name, path, d)
    if not a.to or a.amount is None:
        die("pq vault spend <name> <amount> --to <address>")
    if is_v2(d):
        die("%s is a v2 vault: it does not spend in one step, and that is the\n"
            "       point of it. Run:\n"
            "         pq vault propose %s --to <address>:<amount>\n"
            "         pq vault unvault %s\n"
            "         pq vault complete %s      (after the veto window)"
            % (name, name, name, name))
    policy = vault_spend_policy()      # before the proof is paid for
    from wallet.network import PolicyRefuse
    try:
        policy.require_utc_hour()      # and again at the gate, after the proof
    except PolicyRefuse as e:
        die("%s: %s, so nothing was proved or sent" % (e.code, e))
    require_session_for_proof(policy)  # X4: and again at the gate, after the proof
    secret, _, my_addr = funding_wallet()
    out0_ver, out0_spk = address_to_script_pubkey(a.to)
    out1_ver, out1_spk = address_to_script_pubkey(a.change or my_addr)
    amt, fee = amount(a.amount), amount(a.fee)

    ws = node()
    try:
        us = fetch_utxos(ws, d["address"])
    finally:
        ws.close()
    if not us:
        die("vault %s is empty" % name)
    u = us[0]
    change = u["amount"] - amt - fee
    if change <= 0:
        die("vault holds %s; %s plus a %s fee does not fit"
            % (kas(u["amount"]), kas(amt), kas(fee)))

    print("vault    %s   %s" % (name, kas(u["amount"])))
    print("pay      %s to %s" % (kas(amt), a.to))
    print("change   %s to %s" % (kas(change), a.change or my_addr))
    print("fee      %s" % kas(fee))
    print()
    print("This needs a zero-knowledge proof: about 20 minutes, and it cannot")
    print("be interrupted usefully once started.")
    print()
    if not a.yes:
        confirm("spend %s from %s" % (kas(amt), name))
    require_session_for_proof(policy)  # X4: the prompt may have waited

    export = os.path.join(PROVER, "proof-export", "pq-%s" % name)
    t0 = time.time()
    run(["cargo", "run", "--release", "--quiet", "--bin", "prove_vault_tn10"], cwd=PROVER,
        env={"PQ_KEYDIR": "keys/tn10-vault", "PQ_EXPORT": os.path.relpath(export, PROVER),
             "PQ_TXID": u["txid"].hex(), "PQ_INDEX": str(u["index"]),
             "PQ_AMOUNT": str(u["amount"]),
             "PQ_OUT0": "%d:%s:%d" % (out0_ver, out0_spk.hex(), amt),
             "PQ_OUT1": "%d:%s:%d" % (out1_ver, out1_spk.hex(), change)},
        label="prove")
    print("  proof done in %.1f min" % ((time.time() - t0) / 60))

    args = argparse.Namespace(out=path, export_dir=export)
    vpm.verify(args)

    from wallet.tn10 import build_spend as bs
    params, ctx = bs.build_vault_params_from_descriptor(export, d)
    tx, meta = bs.build_spend_tx(export, params, ctx, utxo_amount=u["amount"],
                                 vault_address=d["address"], network="testnet")
    m = meta["masses"]
    print("mass     compute %d/%d, transient %d/%d, storage %d/%d"
          % (m["compute"], pv.BLOCK_COMPUTE_LIMIT, m["transient"],
             pv.BLOCK_TRANSIENT_LIMIT, m["storage"], pv.BLOCK_STORAGE_LIMIT))

    # AUD-39: the v1 spend used to broadcast here with no gate, no review
    # hash, no device session and no velocity cap, while the token path got
    # all four. It now goes through the same gate. The review text is printed
    # first, because the gate's whole premise is that a human saw the thing
    # being signed before the quorum signed it.
    print()
    print(meta["review_text"])
    print()
    from wallet.gate import run_gate
    from wallet.broadcast import tx_binding_digest
    try:
        res = run_gate(tx=tx, meta=meta, policy=policy, network="testnet-10",
                       expected_binding=tx_binding_digest(tx),
                       amount_sompi=u["amount"], kind="vault")
    except Exception as e:
        die("GATE REFUSED: %s" % e)
    for c in res["checks"]:
        print("  ok  %-16s %s" % (c["check"], c.get("detail", "")))

    ws = node()
    try:
        res = _rpc(ws, "submitTransaction", {"transaction": tx, "allowOrphan": False})
        print("sent     %s" % res.get("transactionId", res))
        # Counted only now that the node has taken it: a refused broadcast does
        # not use up the window.
        if policy.data.get("require_velocity"):
            from wallet.velocity import VelocityLog
            VelocityLog.for_policy(policy).record(
                "vault", u["amount"], str(res.get("transactionId", "")))
    finally:
        ws.close()


def recovery_to(a, d):
    """X8: recovery pays the vault's bound destination and no funding key
    signs anything, so the funding wallet is read only when nothing else
    names where the money goes (an unbound vault with no --to)."""
    dest = a.to or d.get("recovery_address")
    if dest:
        return dest
    if not os.path.exists(FUNDING):
        die("this vault's recovery is not bound to an address and there is no "
            "funding wallet to default to: pass --to <address>")
    return funding_wallet()[2]


def cmd_vault_recover(a):
    name, path, d = find_vault(a.name)
    if is_slh(d):
        from wallet.slh import cli_slh
        return cli_slh.cmd_recover(a, name, path, d)
    to = recovery_to(a, d)     # X8: a restored folder needs no funding wallet
    if is_v2(d):
        # Same contract as the v1 path below: a dry run unless -y, because the
        # thing this command spends is a set of single-use preimages.
        print("recover %s: %d-of-%d recovery secrets, no proof, no prover."
              % (name, d["recovery_m"], len(d["recovery_hashes_hex"])))
        print("This bypasses the veto set. That is what an escape hatch is.")
        print()
        rc = v2.cmd_recover(ns(vault=path, dest=to, submit=a.yes))
        if not a.yes:
            print("Nothing was broadcast. Re-run with -y to send it.")
        return rc
    # A bound vault (WC-RT-65) pays only its pinned destination.
    argv = ["--descriptor", path, "--to", to]
    if a.yes:
        argv.append("--submit")
    sys.argv = ["recover"] + argv
    from wallet.tn10 import recover
    recover.main()


# ------------------------------------------------------------- v2, two-phase
def cmd_vault_new_v2(a):
    """A v2 vault is the same post-quantum lock with a delay bolted to the
    front of it. Spending is UNVAULT (proof, money moves to a public staging
    address) then COMPLETE (after the tier's delay) or VETO (immediately, to
    cold). The delay is the product."""
    name = a.name or "v2-vault-%d" % int(time.time())
    out = os.path.join(KEYS, "%s.testnet-only.json" % name)
    if os.path.exists(out):
        die("a vault called %r already exists" % name)
    if not a.cold:
        die("a v2 vault needs --cold <address>.\n"
            "       Cold is where a veto sends the money. It has to be somewhere a\n"
            "       compromised signer cannot reach: otherwise the veto stops the\n"
            "       payment and hands the attacker the coins instead.")
    tiers = a.tiers or v2.DEFAULT_TIERS
    # WC-RT-66/67: the policy commits the veto table, veto N and M, cold and
    # the veto fee cap, so they exist before the prover derives the policy.
    from wallet.v2 import binding as VB
    from wallet.v2 import veto as V
    veto_seeds = [os.urandom(32) for _ in range(a.veto_n)]
    table_id = os.urandom(32)
    cold_ver, cold_script = address_to_script_pubkey(a.cold)

    # HS-1: --pk-hashes names the key hashes from an offline ceremony
    # (sign_proposal keygen writes pk_hashes.json); no seed is read or made here.
    pkh = getattr(a, "pk_hashes", None)
    keys = ({"PQ_PK_HASHES": ",".join(_load_json(pkh))} if pkh
            else {"PQ_KEYDIR": V2_KEYDIR})
    print("deriving the policy (this builds the prover once, about a minute)")
    tail = run(["cargo", "run", "--release", "--quiet", "--bin", "prove_vault_v2_tn10"],
               cwd=PROVER, env=dict(keys, **{"PQ_MODE": "policy", "PQ_TIERS": tiers,
                                "PQ_VETO_N": str(a.veto_n), "PQ_VETO_M": str(a.veto_m),
                                "PQ_VETO_TABLE_ID": table_id.hex(),
                                "PQ_VETO_ROOT": V.root(V.rows_from_seeds(veto_seeds,
                                                                         table_id)).hex(),
                                "PQ_COLD_SPK": pv.spk_to_bytes(cold_ver, cold_script).hex(),
                                "PQ_UNVAULT_FEE_CAP": str(VB.DEFAULT_UNVAULT_FEE_CAP),
                                "PQ_STAGING_FEE_CAP": str(VB.DEFAULT_STAGING_FEE_CAP)}),
               label="policy")
    policy, image, control = read_policy(tail)

    ws = node()
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
    finally:
        ws.close()
    horizon = daa + a.recovery_blocks

    v2.cmd_pin(ns(vault=out, tiers=tiers, policy_hash=policy,
                  pk_hashes=(os.path.abspath(pkh) if pkh
                             else os.path.join(PROVER, V2_KEYDIR, "pk_hashes.json")),
                  image_id=image, control_id=control,
                  cold=a.cold, policy_n=5, recovery_to=getattr(a, "recovery_to", None),
                  veto_seeds=[s.hex() for s in veto_seeds], veto_table_id=table_id.hex(),
                  allow_bare_key_recovery=(bool(getattr(a, "allow_bare_key_recovery", False))
                                           or not getattr(a, "recovery_to", None)),
                  recovery_n=a.recovery_n, recovery_m=a.recovery_m,
                  recovery_lock=horizon, veto_n=a.veto_n, veto_m=a.veto_m))
    print()
    print("recovery horizon DAA %d (%s from now)" % (horizon, human_blocks(a.recovery_blocks)))
    print()
    print("BACK UP %s BEFORE FUNDING." % out)
    print("One file currently holds every recovery secret AND every veto secret,")
    print("so the %d-of-%d and %d-of-%d thresholds it claims are worth nothing yet."
          % (a.recovery_m, a.recovery_n, a.veto_m, a.veto_n))
    print("Distribute them before this vault holds anything you would miss,")
    print("one file per holder (X10):")
    print("  python3 -m wallet.tn10.custody split --descriptor %s \\" % out)
    print("      --out %s" % os.path.join(KEYS, "holders-%s" % name))


def _v2_proposal(name_arg, need=True):
    name, path, d = find_vault(name_arg)
    if is_slh(d):
        die("%s is an SLH-DSA vault: it has no staging phase. It spends with\n"
            "       pq vault propose %s --to <address>:<amount>   (writes the signers' request)\n"
            "       pq vault spend %s --sigs sig<a>.json sig<b>.json" % (name, name, name))
    if not is_v2(d):
        die("%s is a v1 vault: it has no staging phase.\n"
            "       v1 spends in one step:  pq vault spend %s <amount> --to <address>"
            % (name, name))
    prop = proposal_path(path)
    if need and not os.path.exists(prop):
        die("%s has no proposal yet. Run:\n"
            "       pq vault propose %s --to <address>:<amount>" % (name, name))
    return name, path, d, prop, (_load_json(prop) if os.path.exists(prop) else None)


def cmd_vault_propose(a):
    name, path, d = find_vault(a.name)
    if is_slh(d):
        from wallet.slh import cli_slh
        return cli_slh.cmd_propose(a, name, path, d)
    name, path, d, prop, existing = _v2_proposal(a.name, need=False)
    if existing:
        die("%s already has a live proposal (%s).\n"
            "       Finish it (pq vault complete %s), stop it (pq vault veto %s),\n"
            "       or delete that file deliberately."
            % (name, os.path.basename(prop), name, name))
    dests = []
    for spec in a.to:
        if ":" not in spec:
            die("--to wants <address>:<amount>, got %r" % spec)
        addr, amt = spec.rsplit(":", 1)
        dests.append("%s:%d" % (addr, amount(amt)))
    v2.cmd_propose(ns(vault=path, proposal=prop, to=dests,
                      proposal_id=a.id or "PROP-%d" % int(time.time()),
                      memo=a.memo or "", valid_window=a.valid_window))
    print()
    print("Nothing has moved. The staging address above is now fixed: it commits")
    print("to those exact destinations, the delay and the veto set, so a proposal")
    print("cannot be edited, only replaced.")
    print("Next:  pq vault unvault %s" % name)


def cmd_vault_sign_request(a):
    """HS-1: write the file each offline v2 signer signs from. It holds no
    secret, so it can travel by USB stick or QR. The signer rebuilds every
    hash from it and refuses a staging output its destinations do not
    define."""
    name, path, d, prop, p = _v2_proposal(a.name)
    try:
        req = v2.sign_request(d, p)
    except ValueError as e:
        die(str(e))
    base = prop[:-len(".testnet-only.json")] if prop.endswith(".testnet-only.json") else prop
    out = a.out or base + "-sign-request.json"
    with open(out, "w") as f:
        json.dump(req, f, indent=2, sort_keys=True)
    print("wrote %s (no secrets)" % out)
    print("On each signer's offline machine:")
    print("  sign_proposal sign-v2 %s <index> <keydir> <sig.json> %s"
          % (os.path.basename(out), d["policy_hash_hex"]))
    print("This amount needs K=%d signatures. Then here:" % p["required_k"])
    print("  pq vault unvault %s --sigs <sig.json> [<sig.json> ...]" % name)


def unvault_gate(policy, tx, p):
    """S3: the gate `pq vault spend` goes through, run on the UNVAULT just
    before it is sent. Its review-hash check (AUD-02) reads the v1 zk
    journal's message_to_sign; a v2 quorum signs the journal preimage built
    from the proposal, which has none, so that one check is skipped here, as
    for the SLH-DSA spend (S1). The value is the whole input: all of it goes to
    staging and on to the proposal's destinations."""
    from wallet.gate import run_gate
    from wallet.network import Policy
    gated = Policy(dict(policy.data, require_review_hash=False), folder=policy.folder)
    try:
        res = run_gate(tx=tx, meta={}, policy=gated, network="testnet-10",
                       amount_sompi=p["input_amount"], kind="vault")
    except Exception as e:
        die("GATE REFUSED: %s" % e)
    for c in res["checks"]:
        print("  ok  %-16s %s" % (c["check"], c.get("detail", "")))


def cmd_vault_unvault(a):
    name, path, d, prop, p = _v2_proposal(a.name)
    # S3: the unvault is where a v2 vault's money leaves it, and it answered to
    # no spend policy: no device session, hours, value cap or velocity count,
    # all of which `pq vault spend` (AUD-39) and the SLH-DSA spend (S1) have.
    # Checked here, before the proof is paid for, and again at the gate.
    policy = vault_spend_policy()
    from wallet.network import PolicyRefuse
    try:
        policy.require_utc_hour()
        policy.require_value(p["input_amount"], kind="vault")
    except PolicyRefuse as e:
        die("%s: %s, so nothing was proved or sent" % (e.code, e))
    require_session_for_proof(policy)
    v2.require_open_window(NODE, p)     # a closed window is not worth a proof
    fee = p["input_amount"] - p["staging_amount"]
    if v2.is_v3(d) and fee > d["unvault_fee_cap"]:
        # X12: the guest refuses this fee, and the prover ends in a panic
        die("the proposal's unvault fee %d exceeds this vault's cap %d, so nothing "
            "was proved. Propose again." % (fee, d["unvault_fee_cap"]))
    total = sum(amt for _, amt in p["destinations"])
    print("vault    %s   %s" % (name, kas(p["input_amount"])))
    print("pay      %s across %d destination(s)" % (kas(total), len(p["destinations"])))
    print("tier     K=%d signatures, veto window %s"
          % (p["required_k"], human_blocks(p["delay_blocks"])))
    print("staging  %s to %s" % (kas(p["staging_amount"]), p["staging_address"]))
    print()
    print("This needs a zero-knowledge proof: about 20 minutes, and it cannot")
    print("be interrupted usefully once started. It pays nobody. It moves the")
    print("money to a public staging address where it sits for the veto window,")
    print("in plain view of anyone holding a veto secret.")
    print()
    if not a.yes:
        confirm("unvault %s from %s" % (kas(total), name))
    require_session_for_proof(policy)  # X4: the prompt may have waited

    export = os.path.join(PROVER, "proof-export", "pq-%s" % name)
    env = dict(v2.prover_env(d, p))
    sigs = getattr(a, "sigs", None)
    if sigs:
        # HS-1: the keys are on offline signers; the prover reads no seed and
        # checks each signature against its own preimage before proving.
        env["PQ_PK_HASHES"] = ",".join(d["pk_hashes_hex"])
        env["PQ_SIGS"] = ",".join(os.path.abspath(s) for s in sigs)
    else:
        env["PQ_KEYDIR"] = V2_KEYDIR
    env["PQ_EXPORT"] = os.path.relpath(export, PROVER)
    t0 = time.time()
    run(["cargo", "run", "--release", "--quiet", "--bin", "prove_vault_v2_tn10"],
        cwd=PROVER, env=env, label="prove")
    print("  proof done in %.1f min" % ((time.time() - t0) / 60))

    res = v2.cmd_unvault(ns(vault=path, proposal=prop, export_dir=export, submit=True,
                            gate=lambda tx: unvault_gate(policy, tx, p)))
    # S3, as X5: counted only once the node has taken it
    if res is not None and policy.data.get("require_velocity"):
        from wallet.velocity import VelocityLog
        VelocityLog.for_policy(policy).record(
            "vault", p["input_amount"], str(res.get("transactionId", "")))
    print()
    print("The veto window is open. To stop this:  pq vault veto %s" % name)
    print("When it has elapsed:                    pq vault complete %s" % name)


def cmd_vault_complete(a):
    name, path, d, prop, p = _v2_proposal(a.name)
    total = sum(amt for _, amt in p["destinations"])
    print("complete %s: pay %s across %d destination(s)"
          % (name, kas(total), len(p["destinations"])))
    if not a.yes:
        confirm("complete %s" % name)
    v2.cmd_complete(ns(vault=path, proposal=prop, submit=True))


def cmd_vault_veto(a):
    name, path, d, prop, p = _v2_proposal(a.name)
    print("veto %s" % name)
    print("Everything staged goes to cold, %s." % d["cold_address"])
    print("The destinations are not paid and this cannot be undone.")
    if not a.yes:
        confirm("veto %s" % name)
    v2.cmd_veto(ns(vault=path, proposal=prop, submit=True))


def v2_flight(ws, path, d, daa, vault_utxos):
    """Where a v2 vault sits in its two-phase spend. The watchtower alarms on
    this; a human looking at their own money deserves the same view."""
    prop = proposal_path(path)
    if not os.path.exists(prop):
        return ["proposal  none"]
    p = _load_json(prop)
    total = sum(amt for _, amt in p["destinations"])
    out = ["proposal  %s, %s across %d destination(s), K=%d"
           % (p["proposal_id"], kas(total), len(p["destinations"]), p["required_k"])]
    try:
        us = fetch_utxos(ws, p["staging_address"])
    except Exception as e:
        return out + ["staging   could not be read (%s)" % e]
    if not us:
        # An empty staging address means one of two opposite things, and
        # "nothing there yet" is wrong for one of them. The proposal names the
        # outpoint it spends: if that outpoint is still in the vault, the
        # unvault has not happened; if it is gone, this proposal is finished.
        o = p["vault_outpoint"]
        live = any(u["txid"].hex() == o["txid"] and u["index"] == o["index"]
                   for u in vault_utxos)
        return out + ["staging   nothing there: %s"
                      % ("not unvaulted yet" if live
                         else "this proposal has already settled")]
    u = us[0]
    left = u["daa"] + p["delay_blocks"] - daa + 1
    out.append("staging   %s held" % kas(u["amount"]))
    out.append("VETO WINDOW OPEN, %s before it can complete" % human_blocks(left)
               if left > 0 else
               "delay elapsed: complete it, or veto it while it still sits there")
    return out


def drill_v2(name, path, d, daa):
    """The v2 escape hatches are the veto secrets, the recovery secrets, and
    the ladder that sets the length of the veto window. All three check
    offline, so there is no excuse for discovering a problem during an
    incident."""
    print("vault %s (v2)" % name)
    ok = True

    if "pk_hashes_hex" not in d:
        ok = False
        print("  policy hash recomputes        CANNOT CHECK: pinned before the key")
        print("                                set was written down (WC-RT-38), so")
        print("                                the ladder beside the hash cannot be")
        print("                                shown to be the one that made it.")
    else:
        try:
            v2.verify_policy(d)
            print("  policy hash recomputes        ok")
        except (Exception, SystemExit) as e:
            ok = False
            print("  policy hash recomputes        MISMATCH: %s" % e)

    try:
        _, h = VS.vault_spk(v2.vault_params(d))
        good = encode_p2sh_address(h, d.get("network", "testnet")) == d["address"]
        note = None
    except (Exception, SystemExit) as e:
        good, note = False, "%s: %s" % (type(e).__name__, e)
    ok &= good
    print("  address re-derives            %s" % ("ok" if good else "MISMATCH"))
    if not good:
        print("                                today's code cannot rebuild this")
        print("                                descriptor, so the address it names")
        print("                                is not spendable from here.%s"
              % ("" if not note else " (%s)" % note))
    print("  recovery destination          %s"
          % d.get("recovery_address", "UNBOUND, front-runnable (WC-RT-65), roll this vault"))

    if v2.is_v3(d):
        # WC-RT-67: a fresh veto row per staging, from seeds that must still
        # give the root the policy commits.
        try:
            v2.veto_rows(d)
            good = True
        except (Exception, SystemExit):
            good = False
        ok &= good
        print("  veto     seeds give the root  %s (%d-of-%d per staging)"
              % ("ok" if good else "MISMATCH", d["veto_m"], d["veto_n"]))
    else:
        print("  veto set                      LEGACY: shared by every staging and the")
        print("                                veto amount is unbound (WC-RT-66/67);")
        print("                                pin a new vault")
    for label, sk, hk, mk in (("recovery", "recovery_secrets_hex", "recovery_hashes_hex",
                               "recovery_m"),
                              ("veto", "veto_secrets_hex", "veto_hashes_hex", "veto_m")):
        if label == "veto" and v2.is_v3(d):
            continue
        hashes = d.get(hk, [])
        good = bool(hashes) and [pv.sha256(bytes.fromhex(x)).hex()
                                 for x in d.get(sk, [])] == hashes
        ok &= good
        print("  %-8s preimages match      %s (%d-of-%d)"
              % (label, "ok" if good else "MISMATCH", d.get(mk, 0), len(hashes)))

    left = int(d["recovery_lock_daa"]) - daa
    print("  recovery horizon              %s"
          % ("REACHED, roll this vault" if left <= 0 else human_blocks(left)))
    print("  secret custody                every recovery and veto secret sits in")
    print("                                this one descriptor, so the %d-of-%d and"
          % (d.get("recovery_m", 0), len(d.get("recovery_hashes_hex", []))))
    print("                                %d-of-%d thresholds are not yet real."
          % (d.get("veto_m", 0), d.get("veto_n") or len(d.get("veto_hashes_hex", []))))
    return ok


def _drill_extras(name, path, d, ok):
    """Token inventory, policy, and backup presence (production hardening)."""
    from wallet.network import Policy
    from wallet.assets import loads_inventory
    tp = _tokens_path(path)
    if os.path.exists(tp):
        try:
            inv = loads_inventory(_read_text(tp))
            warns = inv.warnings()
            for w in warns:
                print("  token warn             %s" % w)
                if "not PQ" in w or "indexer" in w:
                    ok = True  # informational; KRC-20 is expected to warn
            for row in inv.total_by_asset().values():
                print("  token                  %s %s" % (row["asset"].label(), row["amount"]))
        except Exception as e:
            ok = False
            print("  token inventory        UNREADABLE: %s" % e)
    else:
        print("  token inventory        none")
    pol = Policy.load("policy.json")
    print("  policy network         %s%s" % (
        pol.network, "" if pol.network != "mainnet" or pol.mainnet_enabled
        else " (mainnet_enabled=false)"))
    if pol.network == "mainnet" and not pol.mainnet_enabled:
        ok = False
        print("  policy mainnet         REFUSED (mainnet_enabled false)")
    return ok


def drill_v1(name, path, d, daa):
    ok = True
    print("vault %s" % name)
    p = vpm.params_from(d)
    from wallet import kaspa_address
    _, h = pv.p2sh_script_public_key(pv.redeem_script(p))
    derived = kaspa_address.encode_p2sh_address(h, d.get("network", "testnet"))
    good = derived == d["address"]
    ok &= good
    print("  address re-derives            %s" % ("ok" if good else "MISMATCH"))
    secret = bytes.fromhex(d["recovery_secret_hex"])
    good = pv.sha256(secret).hex() == d["recovery_hash_hex"]
    ok &= good
    print("  recovery preimage matches     %s" % ("ok" if good else "MISMATCH"))
    left = int(d["recovery_lock_daa"]) - daa
    print("  recovery horizon              %s"
          % ("REACHED, roll this vault" if left <= 0 else human_blocks(left)))
    print("  recovery destination          %s"
          % (d.get("recovery_address", "pinned") if p.path_b_bound
             else "UNBOUND, front-runnable (WC-RT-65), roll this vault"))
    ok = _drill_extras(name, path, d, ok)
    shares = shares_dir(d)
    if shares:
        r = subprocess.run([sys.executable, "-m", "wallet.tn10.custody", "verify",
                            "--descriptor", path, "--shares", shares],
                           cwd=ROOT, capture_output=True, text=True)
        good = r.returncode == 0
        ok &= good
        print("  share set rebuilds the secret %s" % ("ok" if good else "FAILED"))
        if not good:
            # The reason is the last line custody wrote to stderr (its
            # refusal, or a traceback's exception line); stdout may hold only
            # a warning printed before it.
            said = (r.stderr.strip() or r.stdout.strip() or "custody verify exit %d"
                    % r.returncode).splitlines()[-1]
            print("    %s" % said)
    else:
        print("  share set                     NOT SPLIT. One file holds the")
        print("                                only copy of the recovery preimage.")
    return ok


def cmd_drill(a):
    """The five-minute check that the escape hatches still exist."""
    ok = True
    ws = node()
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
    finally:
        ws.close()
    for name, path, d in vault_paths():
        # WC-RT-61: a drill that dies on the first malformed descriptor
        # reports nothing about the vaults after it, which is the opposite of
        # what a drill is for. Every vault gets checked; a broken one is a
        # failure, not an exit.
        try:
            from wallet.slh import cli_slh
            ok &= (cli_slh.drill if is_slh(d) else drill_v2 if is_v2(d)
                   else drill_v1)(name, path, d, daa)
        except (Exception, SystemExit) as e:
            ok = False
            print("  CHECK ABORTED: %s: %s" % (type(e).__name__, e))
        print()
    print("drill: %s" % ("all checks passed" if ok else "SOMETHING FAILED, see above"))
    return 0 if ok else 1


# -------------------------------------------------------------------- tokens
def _tokens_path(path):
    return path[:-len(".json")] + ".tokens.json" if path.endswith(".json") else path + ".tokens.json"


def cmd_vault_token_show(a):
    name, path, d = find_vault(a.name)
    tp = _tokens_path(path)
    if not os.path.exists(tp):
        print("%s has no token inventory file (%s)" % (name, tp))
        print("create one with positions after a receive; see docs/MULTI-ASSET.md")
        return 0
    from wallet.assets import loads_inventory
    inv = loads_inventory(_read_text(tp))
    print("vault %s tokens" % name)
    for row in inv.total_by_asset().values():
        flag = "" if row["consensus_secured"] else "  [indexer-only, not PQ]"
        print("  %-16s %s%s" % (row["asset"].label(), row["amount"], flag))
    for w in inv.warnings():
        print("  warn: %s" % w)
    return 0


def cmd_vault_token_spend(a):
    """Build a scheme-0x03 token spend from a token vault: the same bundle
    `python3 -m wallet.tn10.token_runbook build` writes (tx, meta, the
    prover's token leg), from the node's UTXOs and a pinned artifact."""
    from wallet.biometric import require_device_auth, AuthDeviceError
    pol = vault_spend_policy()
    if pol.data.get("require_device_auth"):
        try:
            require_device_auth(min_level=pol.data.get("min_auth_level", "pin"))
        except AuthDeviceError as e:
            die("AUTH_DEVICE: %s" % e)
    import json as _json
    from wallet.tn10 import token_runbook as rb
    name, path, d = find_vault(a.name)
    if is_v2(d) or is_slh(d):
        die("token spend is a v1 token vault shape (pq vault new --token)")
    bundle = rb.build_bundle(path, a.artifact, a.pins, a.to, a.amount, amount(a.fee),
                             cov_id_hex=a.cov_id, node=NODE)
    with open(a.out, "w") as f:
        _json.dump(bundle, f, indent=2, sort_keys=True)
    meta = bundle["meta"]
    print("token spend built for %s" % name)
    print("  journal digest   %s" % meta["journal_digest"])
    print("  scheme           %d (token)" % meta["scheme"])
    print("  wrote            %s" % a.out)
    print("  next             pq review %s; token_runbook prove, attach, submit" % a.out)
    return 0


# ---------------------------------------------------------------------- main
def cmd_compound(a):
    """Consolidate standard KAS UTXOs (bounded inputs)."""
    import json as _json
    from wallet.compound import build_compound
    from wallet.kaspa_address import decode_address
    ws = node()
    try:
        _, _, addr = funding_wallet()
        us, _imm = spendable(fetch_utxos(ws, addr), int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"]))
    finally:
        ws.close()
    from wallet.kaspa_address import address_to_script_pubkey
    try:
        dest_spk = address_to_script_pubkey(a.dest)
    except Exception as e:
        die("bad --dest address: %s" % e)
    fee = amount(a.fee)
    tx, meta = build_compound(us, dest_spk, fee_sompi=fee)
    print("compound %d UTXOs -> %s sompi" % (meta["inputs"], meta["out"]))
    print("  fee %s  min relay %s" % (meta["fee_sompi"], meta["min_relay_fee_sompi"]))
    print("  review digest %s" % meta["review_digest"])
    if not a.yes:
        confirm("broadcast this compound")
    die("sign each input with SIGHASH_ALL and broadcast; this CLI does not hold keys")
    return 0


def cmd_review(a):
    """Offline signer review (never prints keys)."""
    import json as _json
    from wallet.review_cli import render
    from wallet.token_spend import require_ready_to_prove
    from wallet.harden import read_json_limited
    meta = read_json_limited(a.meta)
    if isinstance(meta.get("meta"), dict) and "tx" in meta:
        meta = meta["meta"]           # a spend bundle {tx, meta} from a builder
    try:
        require_ready_to_prove(meta)
    except Exception as e:
        die("REFUSE: %s" % e)
    sys.stdout.write(render(meta))
    return 0


def cmd_auth(a):
    """Device fresh-auth session (Touch ID / PIN). No PQ keys."""
    from wallet.biometric import DeviceSession, AuthDeviceError, DEFAULT_TTL
    s = DeviceSession()
    if getattr(a, "acmd", None) == "lock" or (hasattr(a, "acmd") and a.acmd == "lock"):
        s.lock()
        print("device session locked")
        return 0
    if getattr(a, "acmd", None) == "status":
        try:
            rec = s.current()
            print("session level=%s expires_in=%ds" % (
                rec["level"], int(rec["expires"] - time.time())))
        except Exception as e:
            print("no session: %s" % e)
        return 0
    if getattr(a, "acmd", None) == "unlock" or getattr(a, "ttl", None):
        pin = None
        if getattr(a, "pin_file", None):
            pin = _read_text(a.pin_file).strip()
        try:
            rec = s.unlock(level=getattr(a, "level", "pin"),
                           ttl_seconds=getattr(a, "ttl", None) or DEFAULT_TTL, pin=pin)
        except AuthDeviceError as e:
            die(str(e))
        print("unlocked level=%s ttl=%ds" % (rec["level"], rec["ttl"]))
        return 0
    die("try: pq auth unlock | status | lock")
    return 2


def cmd_canary(a):
    """Print the production canary checklist; refuse if policy is not ready."""
    from wallet.network import Policy
    pol = Policy.load("policy.json")
    print("pq canary checklist (%s)" % a.network)
    print()
    steps = [
        "1. python3 -m unittest discover -s wallet -p 'test_*.py' -t .   # all green",
        "2. Engine conformance: pqvault + token_spend_conformance on pinned rusty-kaspa",
        "3. Rebuild guest (layout 3 + blake2b); record image id in VERSIONS.md",
        "4. tn10: fund vault, Path A KAS spend, Path B drill",
        "5. tn10: one Final KCC-20 token spend with pq gate green",
        "6. Key ceremony (docs/KEY-CEREMONY.md); Shamir-split recovery secrets",
        "7. policy.json: network=mainnet, mainnet_enabled=true, small caps",
        "8. Mainnet canary: smallest vault spend; then Path B rehearsal",
        "9. Enable velocity log and monitoring",
    ]
    for s in steps:
        print("  [ ] %s" % s)
    print()
    print("policy: network=%s mainnet_enabled=%s" % (pol.network, pol.mainnet_enabled))
    if pol.network == "mainnet" and not pol.mainnet_enabled:
        print("canary: mainnet is correctly refused until the boxes above are done")
        return 1
    if a.network == "mainnet" and not pol.mainnet_enabled:
        die("mainnet canary refused: mainnet_enabled is false")
    return 0


def cmd_gate(a):
    """Pre-broadcast gate: refuse anything unready."""
    import json as _json
    from wallet.gate import run_gate
    from wallet.network import Policy
    from wallet.broadcast import tx_binding_digest
    from wallet.harden import read_json_limited
    meta = read_json_limited(a.meta)
    tx = read_json_limited(a.tx) if a.tx else None
    # A spend bundle {tx, meta} (token_runbook build, pq vault token spend)
    # carries both; either flag may name it.
    if isinstance(meta.get("meta"), dict) and "tx" in meta:
        tx = meta["tx"] if tx is None else tx
        meta = meta["meta"]
    if isinstance(tx, dict) and isinstance(tx.get("meta"), dict) and "tx" in tx:
        tx = tx["tx"]
    policy = Policy.load(a.policy)
    expected = meta.get("tx_binding")
    if tx is not None and expected is None:
        expected = tx_binding_digest(tx)
    try:
        res = run_gate(tx=tx, meta=meta, policy=policy, network=a.network,
                       expected_binding=expected,
                       amount_sompi=a.amount_sompi, kind=a.kind)
    except Exception as e:
        die("GATE REFUSED: %s" % e)
    for c in res["checks"]:
        print("  ok  %-16s %s" % (c["check"], c.get("detail", "")))
    print("gate: ready to broadcast on %s" % a.network)
    return 0


def cmd_pending(a):
    from wallet.pending import PendingJournal
    j = PendingJournal(a.path)
    items = j.open_items()
    print("pending journal %s  head %s" % (a.path, j.head.hex()[:16]))
    print("open items: %d" % len(items))
    for it in items:
        print("  %s  %s" % (it.get("kind"), it.get("data", {}).get("op_id")))
    return 0


def _read_password_file(path):
    with open(path) as f:
        pw = f.read().strip()
    if not pw:
        die("password file is empty")
    return pw


def cmd_backup(a):
    """pq-backup-v2: Argon2id (or scrypt) encrypted portable backup."""
    import json as _json
    from wallet.backup import pack_backup
    with open(a.path) as f:
        payload = _json.load(f)
    pw = _read_password_file(a.password_file)
    from wallet.harden import write_secret_file
    blob = pack_backup(payload, pw)
    # X7: an existing file is replaced only when the operator says so.
    exists = os.path.lexists(a.out)
    if exists and not getattr(a, "overwrite", False):
        die("%s already exists, so nothing was written. Pass --overwrite to replace it."
            % a.out)
    write_secret_file(a.out, blob, exclusive=not exists)
    print("wrote %s (%d bytes, pq-backup-v2)" % (a.out, len(blob)))
    return 0


def cmd_unbackup(a):
    import json as _json
    from wallet.backup import BackupError, unpack_backup
    with open(a.path, "rb") as f:
        blob = f.read()
    pw = _read_password_file(a.password_file)
    try:
        payload = unpack_backup(blob, pw)
    except BackupError as e:            # X12: an expected refusal, not a traceback
        die("cannot open %s: %s, so nothing was written" % (a.path, e))
    # The payload can hold every Path B and veto secret: write it 0600, as
    # cmd_backup writes the sealed copy.
    from wallet.harden import write_secret_file
    # X7: a restore over a live descriptor would put the backup's older
    # secrets in place of the current ones, so a different file is replaced
    # only when the operator says so. The same content is not refused.
    exists = os.path.lexists(a.out)
    if exists:
        try:
            with open(a.out) as f:
                same = _json.load(f) == payload
        except (OSError, ValueError):
            same = False
        if same:
            print("%s already holds this backup, unchanged" % a.out)
            return 0
        if not getattr(a, "overwrite", False):
            die("%s holds something other than this backup, so nothing was written. "
                "Restore elsewhere, or pass --overwrite to replace it." % a.out)
    else:
        # X11: a fresh clone has no keys folder yet.
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), mode=0o700, exist_ok=True)
    write_secret_file(a.out, _json.dumps(payload, indent=2, sort_keys=True).encode("utf-8"),
                      exclusive=not exists)
    print("restored %s" % a.out)
    return 0


def main():
    from wallet.brand import PRODUCT_SHORT, PRODUCT_NAME
    ap = argparse.ArgumentParser(prog=PRODUCT_SHORT, description=__doc__.split("\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__)
    sub = ap.add_subparsers(dest="cmd")

    st = sub.add_parser("status")
    st.add_argument("--security", action="store_true")
    sub.add_parser("new")
    rcv = sub.add_parser("receive")
    rcv.add_argument("--uri", action="store_true", help="print kaspa: payment URI")
    rcv.add_argument("--amount", default=None)
    rcv.add_argument("--label", default=None)

    s = sub.add_parser("send")
    s.add_argument("to")
    s.add_argument("amount")
    s.add_argument("--fee", default="0.01")
    s.add_argument("-y", "--yes", action="store_true")
    s.add_argument("--fold-change", action="store_true",
                   help="pay change below the 0.5 KAS dust floor as fee, even above 0.01 KAS")

    v = sub.add_parser("vault").add_subparsers(dest="vcmd")
    n = v.add_parser("new")
    n.add_argument("--name")
    n.add_argument("--recovery-blocks", type=int, default=500_000,
                   help="how far ahead the recovery horizon sits (default ~14 hours)")
    n.add_argument("--v2", action="store_true",
                   help="two-phase vault: unvault, veto window, complete")
    n.add_argument("--cold", help="v2: the address a veto sends the money to")
    n.add_argument("--recovery-to", help="the only address recovery can pay "
                                         "(default: v1 the funding wallet, v2 --cold)")
    n.add_argument("--allow-bare-key-recovery", action="store_true",
                   help="accept a bare public key named by --recovery-to "
                        "(rehearsal only; the defaults are accepted on testnet)")
    n.add_argument("--tiers", help="v2: <max-sompi>:<K>:<delay-blocks>,... "
                                   "last max may be 'unbounded'")
    n.add_argument("--pk-hashes", metavar="FILE",
                   help="v2: policy key hashes from an offline ceremony "
                        "(sign_proposal keygen's pk_hashes.json); no seeds here")
    n.add_argument("--slh-dsa", action="store_true",
                   help="in-script SLH-DSA-SHA2-128s vault (NIST category 1), "
                        "an alternative to the zk vault; see docs/SLH-DSA-VAULT.md")
    n.add_argument("--pubkeys", nargs="+", metavar="PK.json",
                   help="SLH-DSA: one slh-pubkey.json per signer (wallet.slh.signer keygen)")
    n.add_argument("--token", action="store_true",
                   help="v1 token vault: the redeem gains the scheme 0x03 branch that "
                        "authorizes a KCC-20 spend (docs/RUNBOOK-TN10-TOKEN.md)")
    n.add_argument("-k", type=int, default=2, help="SLH-DSA: signatures required (default 2)")
    n.add_argument("--max-spend-fee", default="5",
                   help="SLH-DSA: the spend fee cap fixed in the script (KAS, default 5)")
    n.add_argument("--allow-k3", action="store_true",
                   help="SLH-DSA: accept K = 3, which sits at the size limit")
    n.add_argument("--recovery-n", type=int, default=3)
    n.add_argument("--recovery-m", type=int, default=2)
    n.add_argument("--veto-n", type=int, default=3)
    n.add_argument("--veto-m", type=int, default=2)
    f = v.add_parser("fund")
    f.add_argument("name")
    f.add_argument("amount")
    f.add_argument("-y", "--yes", action="store_true")
    f.add_argument("--fold-change", action="store_true",
                   help="pay change below the 0.5 KAS dust floor as fee, even above 0.01 KAS")
    sp = v.add_parser("spend")
    sp.add_argument("name")
    sp.add_argument("amount", nargs="?")
    sp.add_argument("--to")
    sp.add_argument("--sigs", nargs="+", metavar="SIG.json",
                    help="SLH-DSA vault: signature files from wallet.slh.signer")
    sp.add_argument("--request", help="SLH-DSA vault: the signed request (default: beside the vault)")
    sp.add_argument("--change")
    sp.add_argument("--fee", default="1")
    sp.add_argument("-y", "--yes", action="store_true")
    rc = v.add_parser("recover")
    rc.add_argument("name")
    rc.add_argument("--to")
    rc.add_argument("-y", "--yes", action="store_true")

    pr = v.add_parser("propose")
    pr.add_argument("name")
    pr.add_argument("--to", action="append", default=[], required=True,
                    metavar="ADDRESS:AMOUNT",
                    help="repeatable; amount is KAS unless suffixed s for sompi")
    pr.add_argument("--id", help="proposal id recorded in the proof")
    pr.add_argument("--memo", default="")
    pr.add_argument("--valid-window", type=int, default=200_000)
    pr.add_argument("--change", help="SLH-DSA vault: change address (default: the vault)")
    pr.add_argument("--fee", help="SLH-DSA vault: fee (default: relay floor plus 10%%)")
    pr.add_argument("--out", help="SLH-DSA vault: where to write the request")
    for name_ in ("unvault", "complete", "veto"):
        q = v.add_parser(name_)
        q.add_argument("name")
        q.add_argument("-y", "--yes", action="store_true")
        if name_ == "unvault":
            q.add_argument("--sigs", nargs="+", metavar="SIG.json",
                           help="signature files from offline signers (sign_proposal sign-v2)")
    srq = v.add_parser("sign-request")
    srq.add_argument("name")
    srq.add_argument("--out", help="where to write it (default: beside the proposal)")

    tok = v.add_parser("token")
    tok_sub = tok.add_subparsers(dest="tcmd")
    tshow = tok_sub.add_parser("show")
    tshow.add_argument("name")
    tsend = tok_sub.add_parser("spend")
    tsend.add_argument("name")
    tsend.add_argument("--to", required=True, help="destination address (P2PK or P2SH)")
    tsend.add_argument("--amount", type=int, required=True, help="token units")
    tsend.add_argument("--artifact", required=True, help="compiled KCC-20 artifact (pinned)")
    tsend.add_argument("--pins", default="pins.json")
    tsend.add_argument("--cov-id", default=None, help="token covenant id hex (picks the UTXO)")
    tsend.add_argument("--fee", default="0.6",
                       help="KAS; a token spend's relay floor is about 0.48")
    tsend.add_argument("--out", default="token_spend.json")
    tsend.add_argument("-y", "--yes", action="store_true")

    pf = sub.add_parser("portfolio")
    fe = sub.add_parser("fee")
    fe.add_argument("--tier", default="normal", choices=("economy", "normal", "priority"))
    fe.add_argument("--amount", default=None)
    bu = sub.add_parser("book")
    bu_sub = bu.add_subparsers(dest="bcmd")
    badd = bu_sub.add_parser("add")
    badd.add_argument("name")
    badd.add_argument("address")
    badd.add_argument("--network", default="testnet-10")
    badd.add_argument("--note", default="")
    bu_sub.add_parser("list")
    brm = bu_sub.add_parser("remove")
    brm.add_argument("name")
    kn = sub.add_parser("kns")
    kn_sub = kn.add_subparsers(dest="kcmd")
    ka = kn_sub.add_parser("add")
    ka.add_argument("name")
    ka.add_argument("--owner", default="")
    ka.add_argument("--deed", default="")
    ka.add_argument("--verified", action="store_true")
    ka.add_argument("--note", default="")
    kl = kn_sub.add_parser("list")
    kl.add_argument("--verified-only", action="store_true")
    ks = kn_sub.add_parser("show")
    ks.add_argument("name")
    tu = sub.add_parser("tui")
    tu.add_argument("--once", action="store_true")
    sub.add_parser("tokens")
    rv = sub.add_parser("review")
    rv.add_argument("meta", help="spend meta JSON for the offline signer")
    cy = sub.add_parser("canary")
    cy.add_argument("--network", default="testnet-10")
    au = sub.add_parser("auth")
    au_sub = au.add_subparsers(dest="acmd")
    unl = au_sub.add_parser("unlock")
    from wallet.biometric import DEFAULT_TTL           # X4: long enough for a proof
    unl.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    unl.add_argument("--level", default="pin", choices=("pin", "biometric"))
    unl.add_argument("--pin-file", default=None)
    au_sub.add_parser("lock")
    au_sub.add_parser("status")
    gt = sub.add_parser("gate")
    gt.add_argument("--meta", required=True, help="spend meta JSON from a builder")
    gt.add_argument("--tx", help="tx JSON to check binding")
    gt.add_argument("--network", default="testnet-10")
    gt.add_argument("--policy", default="policy.json")
    gt.add_argument("--amount-sompi", type=int, default=None)
    gt.add_argument("--kind", default="vault", choices=("vault", "token"))
    cp = sub.add_parser("compound")
    cp.add_argument("--dest", required=True, help="destination address")
    cp.add_argument("--fee", default="0.01")
    cp.add_argument("-y", "--yes", action="store_true")
    pd = sub.add_parser("pending")
    pd.add_argument("--path", default="pending.jsonl")
    bk = sub.add_parser("backup")
    bk.add_argument("path", help="vault descriptor or inventory JSON to wrap")
    bk.add_argument("--out", required=True)
    bk.add_argument("--password-file", required=True,
                    help="file containing the backup password (never passed on argv)")
    bk.add_argument("--overwrite", action="store_true",
                    help="replace an existing --out file")      # X7
    up = sub.add_parser("unbackup")
    up.add_argument("path")
    up.add_argument("--out", required=True)
    up.add_argument("--password-file", required=True)
    up.add_argument("--overwrite", action="store_true",
                    help="replace an existing, different --out file")      # X7
    sub.add_parser("drill")

    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        return 0
    if a.cmd == "vault":
        if not getattr(a, "vcmd", None):
            die("try: pq vault new | fund | spend | recover\n"
                "       v2 vaults:  propose | unvault | complete | veto\n"
                "       tokens:     token show | token spend")
        if a.vcmd == "token":
            if not getattr(a, "tcmd", None):
                die("try: pq vault token show <name> | pq vault token spend <name> ...")
            return {"show": cmd_vault_token_show, "spend": cmd_vault_token_spend}[a.tcmd](a)
        return {"new": cmd_vault_new, "fund": cmd_vault_fund,
                "spend": cmd_vault_spend, "recover": cmd_vault_recover,
                "propose": cmd_vault_propose, "unvault": cmd_vault_unvault,
                "sign-request": cmd_vault_sign_request,
                "complete": cmd_vault_complete, "veto": cmd_vault_veto}[a.vcmd](a)
    return {"status": (cmd_status_security if getattr(a, "security", False) else cmd_status), "new": cmd_new, "receive": cmd_receive,
            "send": cmd_send, "drill": cmd_drill, "tokens": cmd_tokens,
            "backup": cmd_backup, "unbackup": cmd_unbackup,
            "compound": cmd_compound, "pending": cmd_pending,
            "gate": cmd_gate, "review": cmd_review,
            "canary": cmd_canary, "auth": cmd_auth,
            "portfolio": cmd_portfolio, "fee": cmd_fee, "book": cmd_book,
            "kns": cmd_kns, "tui": cmd_tui}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main() or 0)
