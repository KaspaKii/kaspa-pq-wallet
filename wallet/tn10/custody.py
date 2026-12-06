#!/usr/bin/env python3
"""Split a vault descriptor's recovery secret into Shamir shares, and rebuild it.

TESTNET-10 ONLY here, but the procedure is the production one.

A vault descriptor is the single point of failure nobody notices until it
matters. It holds the only copy of the Path B preimage, and Path B is what the
whole verifier-drift argument rests on: if consensus ever stops accepting the
receipts a funded vault was built around, this preimage is the only way the
money moves. One file on one disk is not custody.

Splitting M-of-N over GF(2^8) means no single share reveals anything (Shamir
is information-theoretically secure below the threshold) and losing N-M shares
costs nothing. The shares are deliberately written as separate files so they
can be physically separated, which is the entire point.

  split   python3 -m wallet.tn10.custody split --descriptor <file> --m 2 --n 3
  verify  python3 -m wallet.tn10.custody verify --descriptor <file> --shares <dir | files>
  rebuild python3 -m wallet.tn10.custody rebuild --shares <s1> <s2> [...] [--into <file>]

`verify` is the one to run on a schedule. A share set that has never been
recombined is a hope, not a backup. `rebuild --into` writes the rebuilt
secret back into a descriptor (mode 0600) and refuses to replace a different
value.

A v2 descriptor holds N recovery secrets and N veto seeds, and its script
already takes any M of each set, so `split` hands each secret to its own file
(one per holder) instead of using Shamir; `--m` and `--n` come from the vault.
`verify` checks each recovery secret against its recorded hash and the veto
seeds, all of them together, against the veto root. `rebuild --into` writes
the files back: any number of recovery secrets, and the veto seeds only as a
whole set, because the veto table is built from every vetoer's seed.

Copyright (c) 2026 KiiLabs.
"""
import argparse
import itertools
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet import pqvault as pv                       # noqa: E402
from wallet.recovery import shamir                     # noqa: E402
from wallet.v2 import veto as V                        # noqa: E402


def _write_share(path, share, meta):
    if os.path.exists(path):
        raise SystemExit("refusing to overwrite an existing share: %s" % path)
    rec = dict(meta)
    rec["share_index"] = share[0]
    rec["share_hex"] = share[1].hex()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f, indent=2)
        f.write("\n")


def cmd_split(a):
    desc = json.load(open(a.descriptor))
    if is_v2(desc):
        return cmd_split_v2(a, desc)        # X10
    a.m = 2 if a.m is None else a.m
    a.n = 3 if a.n is None else a.n
    if not 1 <= a.m <= a.n <= 255:
        raise SystemExit("need 1 <= m <= n <= 255")
    if not desc.get("recovery_secret_hex"):
        raise SystemExit("this descriptor holds no recovery secret, so there is "
                         "nothing to split")
    secret = bytes.fromhex(desc["recovery_secret_hex"])
    if pv.sha256(secret).hex() != desc["recovery_hash_hex"]:
        raise SystemExit("descriptor is inconsistent: its secret does not hash "
                         "to its own recovery hash")
    shares = shamir.split(secret, a.m, a.n)

    # Prove the split before writing it anywhere, and prove it the hard way:
    # EVERY M-subset must rebuild the secret, and no smaller subset may.
    for combo in itertools.combinations(shares, a.m):
        if shamir.combine(list(combo)) != secret:
            raise SystemExit("split failed to verify; nothing written")
    if a.m > 1:
        for combo in itertools.combinations(shares, a.m - 1):
            try:
                if shamir.combine(list(combo)) == secret:
                    raise SystemExit("a sub-threshold subset rebuilt the secret; "
                                     "nothing written")
            except Exception:
                pass

    meta = {
        "WARNING": "TESTNET-10 ONLY. This share is secret material. "
                   "Store shares in physically separate places.",
        "scheme": "Shamir over GF(2^8), AES polynomial 0x11b",
        "threshold_m": a.m,
        "total_n": a.n,
        "vault_address": desc["address"],
        "recovery_hash_hex": desc["recovery_hash_hex"],
        "recovery_lock_daa": desc["recovery_lock_daa"],
    }
    # WC-RT-44: write all or none. A collision partway through used to leave
    # live share material on disk after an apparent failure, alongside a
    # surviving share from a DIFFERENT polynomial.
    os.makedirs(a.out, exist_ok=True)
    planned = [(os.path.join(a.out, "share-%d-of-%d.json" % (sh[0], a.n)), sh)
               for sh in shares]
    existing = [pth for pth, _ in planned if os.path.exists(pth)]
    if existing:
        raise SystemExit("refusing to write into a directory that already holds "
                         "shares: %s" % ", ".join(existing))
    paths = []
    try:
        for path, sh in planned:
            _write_share(path, sh, meta)
            paths.append(path)
    except BaseException:
        for path in paths:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise
    print("split the recovery secret for %s" % desc["address"])
    print("  %d-of-%d, verified: all %d M-subsets rebuild it"
          % (a.m, a.n, len(list(itertools.combinations(range(a.n), a.m)))))
    for p in paths:
        print("  %s" % p)
    print("\nMove these to separate places NOW. While they sit in one directory")
    print("you have made the problem worse, not better.")


# ------------------------------------------------------------- v2 (X10)
def is_v2(desc):
    return "recovery_hashes_hex" in desc


def _policy3(desc):
    return desc.get("policy_version") == 3


def _write_new_json(path, rec):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f, indent=2)
        f.write("\n")


def _replace_json(path, obj):
    """Write obj over path through a 0600 file in the same folder, so an
    interrupted write leaves the old file or the new one, not half of each."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)),
                               prefix=".custody-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _check_veto_seeds(desc, seeds_hex):
    try:
        root = V.root(V.rows_from_seeds([bytes.fromhex(x) for x in seeds_hex],
                                        bytes.fromhex(desc["veto_table_id_hex"])))
    except ValueError as e:
        raise SystemExit("the veto seeds do not form a table: %s" % e)
    if root.hex() != desc["veto_root_hex"]:
        raise SystemExit("the veto seeds do not give this vault's veto root")


def _v2_sets(desc):
    """The two sets a v2 vault spreads across holders, as (role, kind, m, n,
    descriptor field, recorded hashes or None for veto seeds)."""
    rec = ("recovery", "recovery_secret", desc["recovery_m"],
           len(desc["recovery_hashes_hex"]), "recovery_secrets_hex",
           desc["recovery_hashes_hex"])
    if _policy3(desc):
        veto = ("veto", "veto_seed", desc["veto_m"], desc["veto_n"], "veto_seeds_hex", None)
    else:
        veto = ("veto", "veto_secret", desc["veto_m"], len(desc["veto_hashes_hex"]),
                "veto_secrets_hex", desc["veto_hashes_hex"])
    return rec, veto


def cmd_split_v2(a, desc):
    """X10: one file per holder. The vault script takes any M of each set, so
    a set is split by giving its members to different people, not by Shamir."""
    rec_set, veto_set = _v2_sets(desc)
    if a.m is not None or a.n is not None:
        raise SystemExit("a v2 vault's thresholds are fixed by its script (recovery "
                         "%d-of-%d, veto %d-of-%d): drop --m and --n"
                         % (rec_set[2], rec_set[3], veto_set[2], veto_set[3]))
    planned = []
    for role, kind, m, n, field, hashes in (rec_set, veto_set):
        held = desc.get(field) or []
        if len(held) != n or not all(held):
            raise SystemExit("this descriptor does not hold all %d %s secrets, so "
                             "nothing was written" % (n, role))
        if hashes is None:
            _check_veto_seeds(desc, held)
        for i, x in enumerate(held):
            check = {}
            if hashes is not None:
                if pv.sha256(bytes.fromhex(x)).hex() != hashes[i]:
                    raise SystemExit("%s secret %d does not hash to the descriptor's "
                                     "hash %d; nothing was written" % (role, i + 1, i + 1))
                check["hash_hex"] = hashes[i]
            else:
                check = {"veto_table_id_hex": desc["veto_table_id_hex"],
                         "veto_root_hex": desc["veto_root_hex"]}
            if role == "recovery":
                check["recovery_lock_daa"] = desc["recovery_lock_daa"]
            planned.append((os.path.join(a.out, "%s-%d-of-%d.json" % (role, i + 1, n)), dict(
                {"WARNING": "TESTNET-10 ONLY. This file is secret material. Give "
                            "each file to a different holder.",
                 "scheme": "v2 vault: one secret per holder; the vault script "
                           "takes any M of the N in a set",
                 "role": role, "kind": kind, "index": i, "threshold_m": m,
                 "total_n": n, "vault_address": desc["address"]},
                secret_hex=x, **check)))
    os.makedirs(a.out, exist_ok=True)
    existing = [p for p, _ in planned if os.path.exists(p)]
    if existing:
        raise SystemExit("refusing to write into a directory that already holds "
                         "these files: %s" % ", ".join(existing))
    written = []
    try:
        for path, rec in planned:
            _write_new_json(path, rec)
            written.append(path)
    except BaseException:
        for path in written:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise
    print("distributed the secrets of %s, one per file:" % desc["address"])
    print("  recovery %d-of-%d, veto %d-of-%d (the vault script's own thresholds)"
          % (rec_set[2], rec_set[3], veto_set[2], veto_set[3]))
    for p in written:
        print("  %s" % p)
    print("\nGive each file to a different holder NOW. While they sit in one")
    print("directory, and while the descriptor still holds them, the thresholds")
    print("are not real.")


def _load_v2(paths):
    """v2 holder files by role and slot. They must name one vault, and no
    slot twice."""
    got, addr = {"recovery": {}, "veto": {}}, None
    for p in paths:
        rec = json.load(open(p))
        if rec.get("role") not in got or "secret_hex" not in rec:
            raise SystemExit("%s is not a v2 custody file" % p)
        if addr is None:
            addr = rec.get("vault_address")
        elif rec.get("vault_address") != addr:
            raise SystemExit("these files belong to different vaults")
        i = rec.get("index")
        if not isinstance(i, int) or i in got[rec["role"]]:
            raise SystemExit("%s: slot missing or given twice" % p)
        got[rec["role"]][i] = rec
    return addr, got


def _check_v2_against(desc, got):
    """Every file against what the descriptor commits to. Thresholds are the
    descriptor's, never the files' (WC-RT-43)."""
    for role, kind, m, n, field, hashes in _v2_sets(desc):
        files = got[role]
        for i, rec in files.items():
            if rec.get("kind") != kind or not 0 <= i < n:
                raise SystemExit("%s file %d is not a %s of this vault" % (role, i + 1, kind))
            if (rec.get("threshold_m"), rec.get("total_n")) != (m, n):
                raise SystemExit("%s file %d claims %s-of-%s, the descriptor says %d-of-%d"
                                 % (role, i + 1, rec.get("threshold_m"),
                                    rec.get("total_n"), m, n))
            if hashes is not None and \
                    pv.sha256(bytes.fromhex(rec["secret_hex"])).hex() != hashes[i]:
                raise SystemExit("%s file %d does not match this vault's hash %d"
                                 % (role, i + 1, i + 1))
        if files and hashes is None:
            if sorted(files) != list(range(n)):
                raise SystemExit(
                    "%d of %d veto seeds present: the veto root is built from every "
                    "vetoer's seed, so they can be checked only all together"
                    % (len(files), n))
            _check_veto_seeds(desc, [files[i]["secret_hex"] for i in range(n)])


def cmd_verify_v2(a, desc, paths):
    addr, got = _load_v2(paths)
    if not (got["recovery"] or got["veto"]):
        raise SystemExit("no custody files in %s" % a.shares)
    if addr != desc["address"]:
        raise SystemExit("these files do not belong to this descriptor")
    _check_v2_against(desc, got)
    lines = []
    for role, kind, m, n, field, hashes in _v2_sets(desc):
        k = len(got[role])
        if not k:
            lines.append("%-15s none here, not checked" % (role + ":"))
            continue
        if k < m:
            raise SystemExit(
                "only %d %s secret(s) present and the vault takes %d: this proves "
                "NOTHING. Bring at least %d together to rehearse a restore, or run "
                "this where they are." % (k, role, m, m))
        if k < n:
            print("WARNING: %d of %d %s secrets present; the missing ones are untested"
                  % (k, n, role))
        lines.append("%-15s %d of %d present, %s; any %d of them %s"
                     % (role + ":", k, n,
                        "each matches its recorded hash" if hashes is not None
                        else "together they give the veto root",
                        m, "recover" if role == "recovery" else "veto a staging"))
    print("vault:          %s" % desc["address"])
    for line in lines:
        print(line)
    print("horizon:        DAA %d" % desc["recovery_lock_daa"])


def cmd_restore_v2(a):
    """Write distributed v2 secrets back into their descriptor: any number of
    recovery secrets, and the veto set only whole, because this tooling vetoes
    with every seed. A slot holding a different value is refused."""
    if not getattr(a, "into", None):
        raise SystemExit("a v2 vault's secrets are restored, not combined: "
                         "pass --into <descriptor>")
    addr, got = _load_v2(a.shares)
    desc = json.load(open(a.into))
    if not is_v2(desc) or desc.get("address") != addr:
        raise SystemExit("%s is not the descriptor these files belong to; nothing "
                         "was written" % a.into)
    _check_v2_against(desc, got)
    changed = False
    for role, kind, m, n, field, hashes in _v2_sets(desc):
        files = got[role]
        if not files:
            continue
        if role == "veto" and sorted(files) != list(range(n)):
            raise SystemExit("%d of %d veto secrets given: they are written back only "
                             "as a whole set; nothing was written" % (len(files), n))
        held = list(desc.get(field) or [None] * n)
        if len(held) != n:
            raise SystemExit("%s in %s has %d slots, not %d; nothing was written"
                             % (field, a.into, len(held), n))
        for i, rec in sorted(files.items()):
            if held[i] and held[i].lower() != rec["secret_hex"].lower():
                raise SystemExit("%s already holds a different %s secret %d; nothing "
                                 "was written" % (a.into, role, i + 1))
            if not held[i]:
                held[i], changed = rec["secret_hex"], True
        desc[field] = held
    if not changed:
        print("descriptor:     %s already holds these secrets, unchanged" % a.into)
        return
    _replace_json(a.into, desc)
    print("descriptor:     wrote %d recovery and %d veto secret(s) into %s (mode 0600)"
          % (len(got["recovery"]), len(got["veto"]), a.into))


def _write_secret_into(path, meta, secret):
    """X9: put a rebuilt Path B secret back into its descriptor: only the same
    vault's, and only where the secret is missing or already equal."""
    desc = json.load(open(path))
    if desc.get("recovery_hash_hex") != meta["recovery_hash_hex"]:
        raise SystemExit("%s is not the descriptor these shares belong to; nothing "
                         "was written" % path)
    have = desc.get("recovery_secret_hex")
    if have:
        if have.lower() == secret.hex():
            print("descriptor:     %s already holds this secret, unchanged" % path)
            return
        raise SystemExit("%s already holds a different recovery secret; nothing was "
                         "written" % path)
    desc["recovery_secret_hex"] = secret.hex()
    _replace_json(path, desc)
    print("descriptor:     wrote the secret into %s (mode 0600)" % path)


def _load_shares(paths):
    shares, meta = [], None
    for p in paths:
        rec = json.load(open(p))
        if not isinstance(rec, dict) or "share_index" not in rec or "share_hex" not in rec:
            raise SystemExit("%s is not a share file (a restored descriptor, perhaps): "
                             "--shares takes the files custody split wrote" % p)
        if meta is None:
            meta = rec
        elif rec["recovery_hash_hex"] != meta["recovery_hash_hex"]:
            raise SystemExit("these shares belong to different vaults")
        shares.append((rec["share_index"], bytes.fromhex(rec["share_hex"])))
    return shares, meta


def cmd_rebuild(a):
    if any("role" in json.load(open(p)) for p in a.shares):
        return cmd_restore_v2(a)            # X10
    if len(a.shares) < 2:
        raise SystemExit("rebuild needs at least two --shares files")
    shares, meta = _load_shares(a.shares)
    secret = shamir.combine(shares)
    ok = pv.sha256(secret).hex() == meta["recovery_hash_hex"]
    print("vault:          %s" % meta["vault_address"])
    print("shares used:    %d of %d (threshold %d)"
          % (len(shares), meta["total_n"], meta["threshold_m"]))
    print("rebuilt secret hashes to the recorded recovery hash: %s" % ok)
    if not ok:
        raise SystemExit("REBUILD FAILED: wrong or corrupted shares")
    # Deliberately not printed. X9: --into writes it back into a descriptor.
    if getattr(a, "into", None):
        _write_secret_into(a.into, meta, secret)
    return secret


def _share_paths(shares):
    """X12b: verify read --shares as one folder, so share files ended in
    NotADirectoryError. It takes the files, as rebuild does, or one folder of
    them; anything else is refused in one line."""
    if isinstance(shares, str):
        shares = [shares]
    if len(shares) == 1 and os.path.isdir(shares[0]):
        paths = sorted(os.path.join(shares[0], f) for f in os.listdir(shares[0])
                       if f.endswith(".json"))
        if not paths:
            raise SystemExit("no share files in %s" % shares[0])
        return paths
    for p in shares:
        if not os.path.isfile(p):
            raise SystemExit("%s is not a share file: --shares takes one folder, or "
                             "share files" % p)
    return list(shares)


def cmd_verify(a):
    """Rehearse the restore without ever assembling a live descriptor."""
    desc = json.load(open(a.descriptor))
    paths = _share_paths(a.shares)                  # X12b
    if is_v2(desc):
        return cmd_verify_v2(a, desc, paths)        # X10
    shares, meta = _load_shares(paths)
    if meta["recovery_hash_hex"] != desc["recovery_hash_hex"]:
        raise SystemExit("these shares do not belong to this descriptor")
    # WC-RT-43: this used to iterate combinations and report success with
    # tested == 0 when fewer than m shares were present, which is the EXPECTED
    # state right after `split` tells the operator to disperse them. The
    # scheduled check would then confirm a healthy backup forever, against a
    # directory holding one leftover share. A backup verifier that cannot fail
    # is worse than no verifier, because it is believed.
    #
    # The threshold is taken from the DESCRIPTOR, not from the share files:
    # threshold_m sits in plain JSON in files the tool hands to third parties,
    # and editing it upward makes verify test larger subsets that all succeed.
    m = int(desc.get("recovery_m", meta["threshold_m"]))
    if meta["threshold_m"] != m:
        raise SystemExit("share files claim threshold %d, the descriptor says %d"
                         % (meta["threshold_m"], m))
    if len(shares) < m:
        raise SystemExit(
            "only %d share(s) present and the threshold is %d: this proves "
            "NOTHING. Bring at least %d shares together to rehearse a restore, "
            "or run this where they are." % (len(shares), m, m))
    if len(shares) < meta["total_n"]:
        print("WARNING: %d of %d shares present; the missing ones are untested"
              % (len(shares), meta["total_n"]))
    tested = 0
    for combo in itertools.combinations(shares, m):
        if pv.sha256(shamir.combine(list(combo))).hex() != desc["recovery_hash_hex"]:
            raise SystemExit("subset %s failed to rebuild the secret"
                             % [c[0] for c in combo])
        tested += 1
    if tested == 0:
        raise SystemExit("no subsets were tested; refusing to report success")
    print("vault:          %s" % desc["address"])
    print("shares present: %d of %d, threshold %d" % (len(shares), meta["total_n"], m))
    print("every one of the %d threshold subsets rebuilds the recovery secret" % tested)
    print("horizon:        DAA %d" % desc["recovery_lock_daa"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["split", "verify", "rebuild"])
    ap.add_argument("--descriptor")
    ap.add_argument("--out", default="shares")
    ap.add_argument("--shares", nargs="*", default=[])
    # v1 defaults 2 of 3; a v2 vault's thresholds come from its script (X10)
    ap.add_argument("--m", type=int, default=None)
    ap.add_argument("--n", type=int, default=None)
    ap.add_argument("--into", metavar="DESCRIPTOR",
                    help="rebuild: write the secret into this descriptor, mode 0600; "
                         "a different value already there is refused (X9)")
    a = ap.parse_args()
    if a.cmd == "split":
        if not a.descriptor:
            raise SystemExit("split needs --descriptor")
        cmd_split(a)
    elif a.cmd == "verify":
        if not (a.descriptor and a.shares):
            raise SystemExit("verify needs --descriptor and --shares <dir | files>")
        cmd_verify(a)                               # X12b: a folder or files
    else:
        if not a.shares:
            raise SystemExit("rebuild needs --shares files")
        cmd_rebuild(a)


if __name__ == "__main__":
    main()
