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
  verify  python3 -m wallet.tn10.custody verify --descriptor <file> --shares <dir>
  rebuild python3 -m wallet.tn10.custody rebuild --shares <s1> <s2> [...]

`verify` is the one to run on a schedule. A share set that has never been
recombined is a hope, not a backup.

Copyright (c) 2026 KiiLabs.
"""
import argparse
import itertools
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet import pqvault as pv                       # noqa: E402
from wallet.recovery import shamir                     # noqa: E402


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


def _load_shares(paths):
    shares, meta = [], None
    for p in paths:
        rec = json.load(open(p))
        if meta is None:
            meta = rec
        elif rec["recovery_hash_hex"] != meta["recovery_hash_hex"]:
            raise SystemExit("these shares belong to different vaults")
        shares.append((rec["share_index"], bytes.fromhex(rec["share_hex"])))
    return shares, meta


def cmd_rebuild(a):
    shares, meta = _load_shares(a.shares)
    secret = shamir.combine(shares)
    ok = pv.sha256(secret).hex() == meta["recovery_hash_hex"]
    print("vault:          %s" % meta["vault_address"])
    print("shares used:    %d of %d (threshold %d)"
          % (len(shares), meta["total_n"], meta["threshold_m"]))
    print("rebuilt secret hashes to the recorded recovery hash: %s" % ok)
    if not ok:
        raise SystemExit("REBUILD FAILED: wrong or corrupted shares")
    # Deliberately not printed. The caller writes it back into a descriptor.
    return secret


def cmd_verify(a):
    """Rehearse the restore without ever assembling a live descriptor."""
    desc = json.load(open(a.descriptor))
    paths = sorted(os.path.join(a.shares, f) for f in os.listdir(a.shares)
                   if f.endswith(".json"))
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
    ap.add_argument("--m", type=int, default=2)
    ap.add_argument("--n", type=int, default=3)
    a = ap.parse_args()
    if a.cmd == "split":
        if not a.descriptor:
            raise SystemExit("split needs --descriptor")
        if not 1 <= a.m <= a.n <= 255:
            raise SystemExit("need 1 <= m <= n <= 255")
        cmd_split(a)
    elif a.cmd == "verify":
        if not (a.descriptor and a.shares):
            raise SystemExit("verify needs --descriptor and --shares <dir>")
        a.shares = a.shares[0] if isinstance(a.shares, list) else a.shares
        cmd_verify(a)
    else:
        if len(a.shares) < 2:
            raise SystemExit("rebuild needs at least two --shares files")
        cmd_rebuild(a)


if __name__ == "__main__":
    main()
