#!/usr/bin/env python3
"""TN10 funding wallet: key generation, address derivation, BIP340 signing.

TESTNET-10 ONLY.  The key this produces must never hold value and must never
be reused as a vault policy key.  Policy keys are generated offline under the
ceremony in docs/KEY-CEREMONY.md and never touch a machine
that has seen a network.

Standard library only, on purpose.  Nothing is installed and nothing is
fetched: the secret comes from os.urandom on this machine and is written
straight to a 0600 file in a gitignored directory.  It never crosses a
network boundary and it is never printed.

Kaspa P2PK addresses (version 0x00) commit to a 32-byte BIP340 x-only
secp256k1 public key, so that is what we derive.

Note on the curve arithmetic: this is textbook double-and-add, not constant
time.  That is fine for a throwaway testnet funding key generated once on a
local machine, and it is NOT fine for anything that holds value.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet.kaspa_address import encode_p2pk_address  # noqa: E402

# ---------------------------------------------------------------- secp256k1
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def point_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        lam = (3 * p[0] * p[0] % P) * pow(2 * p[1] % P, -1, P) % P
    else:
        lam = (q[1] - p[1]) % P * pow((q[0] - p[0]) % P, -1, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    return (x, (lam * (p[0] - x) - p[1]) % P)


def point_mul(k, p=G):
    r = None
    while k:
        if k & 1:
            r = point_add(r, p)
        p = point_add(p, p)
        k >>= 1
    return r


def lift_x(x):
    """BIP340: the point with x-coordinate x and EVEN y, or None."""
    if not 0 < x < P:
        return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if pow(y, 2, P) != y2:
        return None
    return (x, y if y % 2 == 0 else P - y)


# ------------------------------------------------------------- backend
# The arithmetic above is textbook double-and-add: correct (byte-identical to
# libsecp256k1 on the BIP340 vectors and on a signature cross-check) but NOT
# constant time. For a throwaway testnet key generated once on a local machine
# that is a defensible trade; for anything holding value it is not.
#
# So: use libsecp256k1 through coincurve when it is installed, and fall back
# otherwise. The fallback keeps the tool dependency-free, which is what lets a
# key be generated on a machine that has never had a package manager pointed
# at it. Which backend ran is always reported, because a silent fallback to
# the slower path is exactly the kind of thing that goes unnoticed.
try:
    from coincurve import PrivateKey as _CCPrivateKey, PublicKeyXOnly as _CCPublicKeyXOnly
    BACKEND = "libsecp256k1 (coincurve)"
except Exception:                                    # pragma: no cover
    _CCPrivateKey = _CCPublicKeyXOnly = None
    BACKEND = "pure-python (NOT constant time)"


# -------------------------------------------------------------------- BIP340
def _tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def xonly_pubkey(d):
    """Return (32-byte x-only pubkey, the even-y normalised secret).

    WC-RT-56: the backend abstraction used to cover signing only. Scalar
    multiplication of a fresh secret is the single most side-channel-sensitive
    operation in this file, and the one the header flags as not constant time,
    and it went through the pure-Python ladder even when libsecp256k1 was
    installed. It does not any more."""
    if _CCPrivateKey is not None:
        if not 1 <= d < N:
            raise ValueError("secret out of range")
        sk = _CCPrivateKey.from_int(d)
        compressed = sk.public_key.format(compressed=True)
        even_y = compressed[0] == 2
        return compressed[1:], (d if even_y else N - d)
    return _xonly_pubkey_py(d)


def _xonly_pubkey_py(d):
    pt = point_mul(d)
    return pt[0].to_bytes(32, "big"), (d if pt[1] % 2 == 0 else N - d)


def _xonly_pubkey_lib(d):
    return _CCPrivateKey.from_int(d).public_key_xonly.format()


def schnorr_sign(msg32, d, aux=None):
    """BIP340 signature. Uses libsecp256k1 when available."""
    if _CCPrivateKey is not None:
        if not 1 <= d < N:
            raise ValueError("secret out of range")
        return _CCPrivateKey.from_int(d).sign_schnorr(
            msg32, aux_randomness=os.urandom(32) if aux is None else aux)
    return _schnorr_sign_py(msg32, d, aux)


def _schnorr_sign_py(msg32, d, aux=None):
    # Not assert: python -O strips those, and these three checks are the
    # difference between a signature and a catastrophe (WC-RT-37).
    if not 1 <= d < N:
        raise ValueError("secret out of range")
    px, d = _xonly_pubkey_py(d)
    aux = os.urandom(32) if aux is None else aux
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), _tagged("BIP0340/aux", aux)))
    k0 = int.from_bytes(_tagged("BIP0340/nonce", t + px + msg32), "big") % N
    if k0 == 0:
        raise ValueError("nonce is zero (probability ~2^-256)")
    R = point_mul(k0)
    k = k0 if R[1] % 2 == 0 else N - k0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged("BIP0340/challenge", rx + px + msg32), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def schnorr_verify(msg32, px, sig):
    if _CCPublicKeyXOnly is not None:
        try:
            return _CCPublicKeyXOnly(px).verify(sig, msg32)
        except Exception:
            return False
    return _schnorr_verify_py(msg32, px, sig)


def _schnorr_verify_py(msg32, px, sig):
    # WC-RT-57: without this, a padded or truncated encoding of the same
    # (r, s) verified here and was rejected by libsecp256k1, so the two
    # backends returned different answers for the same input.
    if len(sig) != 64 or len(px) != 32:
        return False
    pt = lift_x(int.from_bytes(px, "big"))
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if pt is None or r >= P or s >= N:
        return False
    e = int.from_bytes(_tagged("BIP0340/challenge", sig[:32] + px + msg32), "big") % N
    R = point_add(point_mul(s), point_mul(N - e, pt))
    return R is not None and R[1] % 2 == 0 and R[0] == r


# --------------------------------------------------------------------- keys
def generate():
    while True:
        d = int.from_bytes(os.urandom(32), "big")
        if 1 <= d < N:
            break
    px, d = xonly_pubkey(d)          # store the even-y normalised form
    return d, px


def save(path, d, px, network="testnet"):
    if os.path.exists(path):
        raise SystemExit("refusing to overwrite an existing key file: %s" % path)
    if os.path.dirname(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
    rec = {
        "WARNING": "TESTNET-10 ONLY. Never fund this with anything of value. "
                   "Never reuse this key as a vault policy key.",
        "network": "testnet-10",
        "scheme": "secp256k1 BIP340 x-only (Kaspa P2PK, address version 0x00)",
        "address": encode_p2pk_address(px, network),
        "xonly_pubkey_hex": px.hex(),
        "private_key_hex": d.to_bytes(32, "big").hex(),
    }
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f, indent=2)
        f.write("\n")
    return rec["address"]


def load(path):
    with open(path) as f:
        rec = json.load(f)
    d = int(rec["private_key_hex"], 16)
    px = bytes.fromhex(rec["xonly_pubkey_hex"])
    if xonly_pubkey(d)[0] != px:
        raise ValueError("key file is inconsistent: the stored public key is "
                         "not the one this secret produces")
    if encode_p2pk_address(px, "testnet") != rec["address"]:
        raise ValueError("key file is inconsistent: the stored address is not "
                         "the one this public key produces")
    return d, px, rec["address"]


# ----------------------------------------------------------------- selftest
def selftest():
    ok = True

    def chk(name, got, want):
        nonlocal ok
        good = got == want
        ok &= good
        print("%-34s %s" % (name, "ok" if good else "FAIL\n  got  %s\n  want %s" % (got, want)))

    # Known secp256k1 multiples of G. These pin the field and group arithmetic.
    chk("1G.x", point_mul(1)[0].to_bytes(32, "big").hex().upper(),
        "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
    chk("2G.x", point_mul(2)[0].to_bytes(32, "big").hex().upper(),
        "C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5")
    chk("3G.x", point_mul(3)[0].to_bytes(32, "big").hex().upper(),
        "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
    chk("7G.x", point_mul(7)[0].to_bytes(32, "big").hex().upper(),
        "5CBDF0646E5DB4EAA398F365F2EA7A0E3D419B7E0330E39CE92BDDEDCAC4F9BC")
    # BIP340 test vector 1 public key.
    chk("BIP340 vec1 pubkey",
        xonly_pubkey(0xB7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF)[0].hex().upper(),
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659")
    # nG == identity, and d / (N-d) share an x-only key.
    chk("N*G is identity", point_mul(N), None)
    chk("d and N-d same xonly", xonly_pubkey(3)[0], xonly_pubkey(N - 3)[0])
    sig64 = schnorr_sign(hashlib.sha256(b"len").digest(), 3, aux=bytes(32))
    chk("padded sig rejected", schnorr_verify(hashlib.sha256(b"len").digest(),
        xonly_pubkey(3)[0], sig64[:32] + b"\x00" + sig64[32:]), False)
    # lift_x round trip.
    chk("lift_x round trip", lift_x(point_mul(7)[0])[0], point_mul(7)[0])
    # sign / verify round trip, deterministic aux.
    d, px = 0x0000000000000000000000000000000000000000000000000000000000000003, None
    px, _ = xonly_pubkey(d)
    msg = hashlib.sha256(b"kaspa-pq-wallet tn10").digest()
    sig = schnorr_sign(msg, d, aux=bytes(32))
    chk("schnorr verify (valid)", schnorr_verify(msg, px, sig), True)
    chk("schnorr verify (bad msg)", schnorr_verify(bytes(32), px, sig), False)
    bad = bytearray(sig); bad[63] ^= 1
    chk("schnorr verify (mauled sig)", schnorr_verify(msg, px, bytes(bad)), False)
    if _CCPrivateKey is not None:
        # Both backends present: they must agree byte for byte, on the key,
        # the signature and the verdict.
        for secret in (3, 0xB7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF):
            chk("backend xonly agree (d=%d)" % (secret % 1000),
                _xonly_pubkey_py(secret)[0], _xonly_pubkey_lib(secret))
            chk("backend normalised d agree (d=%d)" % (secret % 1000),
                _xonly_pubkey_py(secret)[1], xonly_pubkey(secret)[1])
            m = hashlib.sha256(b"backend cross-check").digest()
            chk("backend sig agree (d=%d)" % (secret % 1000),
                _schnorr_sign_py(m, secret, aux=bytes(32)),
                schnorr_sign(m, secret, aux=bytes(32)))
            chk("backend verify agree (d=%d)" % (secret % 1000),
                _schnorr_verify_py(m, xonly_pubkey(secret)[0],
                                   schnorr_sign(m, secret, aux=bytes(32))),
                True)
    else:
        print("%-34s %s" % ("backend cross-check", "SKIPPED (coincurve absent)"))

    print("\nbackend: %s" % BACKEND)
    print("\nvector for external cross-check (d=3, aux=0, msg=sha256('kaspa-pq-wallet tn10')):")
    print("  msg    %s" % msg.hex())
    print("  pubkey %s" % px.hex())
    print("  sig    %s" % sig.hex())
    print("\nselftest: %s" % ("ALL OK" if ok else "FAILURES ABOVE"))
    return 0 if ok else 1


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "selftest"
    if cmd == "selftest":
        sys.exit(selftest())
    elif cmd == "new":
        path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "keys", "tn10-funding.testnet-only.json")
        d, px = generate()
        print(save(path, d, px))
        print("saved to %s (mode 0600), backend: %s" % (path, BACKEND), file=sys.stderr)
        if _CCPrivateKey is None:
            print("WARNING: generated using the pure-Python backend, which is not "
                  "constant time. Fine for a throwaway testnet key; install "
                  "coincurve before generating anything that holds value.",
                  file=sys.stderr)
    elif cmd == "show":
        print(load(sys.argv[2])[2])
    else:
        raise SystemExit("usage: keytool.py [selftest|new [path]|show <path>]")
