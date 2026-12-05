#!/usr/bin/env python3
"""Derive the fundable vault P2SH address from a real proof export.

Reads image.hex, control_id.hex and e2e_context.json (policy_hash) from a
proof-export/wallet directory produced by prove_wallet.rs, builds the vault
params, and prints the kaspatest:/kaspa: address to fund. Recovery params are
placeholders here (they change the address); pass a real recovery hash and
absolute-DAA locktime for a production vault.

    python3 wallet/derive_vault_address.py <export_dir> [testnet|mainnet] \
        [recovery_hash_hex] [recovery_lock_daa]
"""
import binascii
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from wallet import pqvault as pv


def rd(d, name):
    with open(os.path.join(d, name + ".hex")) as f:
        return binascii.unhexlify(f.read().strip().replace("\n", ""))


def main():
    d = sys.argv[1]
    net = sys.argv[2] if len(sys.argv) > 2 else "testnet"
    ctx = json.load(open(os.path.join(d, "e2e_context.json")))
    rec_hash = (binascii.unhexlify(sys.argv[3]) if len(sys.argv) > 3
                else pv.sha256(b"REPLACE-with-real-per-roll-recovery-secret"))
    rec_lock = int(sys.argv[4]) if len(sys.argv) > 4 else 470_000_000

    p = pv.VaultParams(
        scheme=pv.SCHEME_MLDSA44,
        pk_hash=binascii.unhexlify(ctx["policy_hash_hex"]),
        image_id=rd(d, "image"),
        control_id=rd(d, "control_id"),
        recovery_hash=rec_hash,
        recovery_lock_time=rec_lock,
    )
    redeem = pv.redeem_script(p)
    _, h = pv.p2sh_script_public_key(redeem)
    addr = pv.vault_address(p, net)
    print("network:        %s" % net)
    print("policy:         %d-of-%d, policy_hash %s" % (ctx["k"], ctx["n"], ctx["policy_hash_hex"]))
    print("redeem script:  %d bytes" % len(redeem))
    print("redeem blake2b: %s" % h.hex())
    print("VAULT ADDRESS:  %s" % addr)
    print()
    print("Fund this address from your TN10 wallet to create a vault UTXO.")
    print("NOTE: recovery params are placeholders unless supplied; a real")
    print("vault must set a real per-roll recovery hash + absolute DAA locktime,")
    print("which changes the address. Re-run with those to get the real address.")


if __name__ == "__main__":
    main()
