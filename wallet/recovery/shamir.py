#!/usr/bin/env python3
"""Shamir secret sharing over GF(2^8), stdlib only.

Splits the Path B recovery preimage (a 32-byte bearer secret) into N shares
so that any K reconstruct it and any K-1 learn nothing. For institutions: the
per-roll recovery preimage is split among directors / a qualified custodian,
stored offline, and rotated every vault roll (recovery.py derives per-roll).

GF(2^8) with the AES reduction polynomial 0x11b; per-byte independent
polynomials; shares evaluate the polynomial at distinct non-zero x, the secret
is the value at x = 0 (Lagrange interpolation).

Copyright (c) 2026 KiiLabs.
"""

_EXP = [0] * 512
_LOG = [0] * 256


def _init_tables():
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x ^= _xtime(x)  # multiply by generator 3: x*2 ^ x
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11b
    return a & 0xff


def _mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _div(a, b):
    if b == 0:
        raise ZeroDivisionError
    if a == 0:
        return 0
    return _EXP[_LOG[a] + 255 - _LOG[b]]


_init_tables()


def _eval(coeffs, x):
    """Horner evaluation of a GF(256) polynomial at x."""
    y = 0
    for c in reversed(coeffs):
        y = _mul(y, x) ^ c
    return y


def split(secret, k, n, rng=None):
    """Split `secret` (bytes) into n shares, threshold k. Returns a list of
    (x, share_bytes) with x in 1..n. rng(size)->bytes must be cryptographically
    secure for real use (defaults to os.urandom)."""
    if not (1 <= k <= n <= 255):
        raise ValueError("need 1 <= k <= n <= 255")
    if not secret:
        raise ValueError("empty secret")
    if rng is None:
        import os
        rng = os.urandom
    shares = [bytearray() for _ in range(n)]
    for byte in secret:
        coeffs = [byte] + list(rng(k - 1))  # constant term is the secret byte
        for i in range(n):
            x = i + 1
            shares[i].append(_eval(coeffs, x))
    return [(i + 1, bytes(shares[i])) for i in range(n)]


def combine(shares, k=None):
    """Reconstruct the secret from >= k shares [(x, share_bytes), ...]."""
    # WC-RT-47: x = 0 IS the secret. A share file carrying index 0 is the
    # plaintext, and combine used to return it verbatim. And with fewer than k
    # shares this returns a plausible WRONG secret rather than failing, so the
    # caller must say what k is if it wants that caught here.
    if any(x == 0 for x, _ in shares):
        raise ValueError("share index 0 is the secret itself, not a share")
    if k is not None and len(shares) < k:
        raise ValueError("need at least %d shares, got %d" % (k, len(shares)))
    if len(shares) < 1:
        raise ValueError("need at least one share")
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share x-coordinates")
    length = len(shares[0][1])
    if any(len(s) != length for _, s in shares):
        raise ValueError("shares differ in length")
    out = bytearray(length)
    for pos in range(length):
        secret_byte = 0
        for j, (xj, sj) in enumerate(shares):
            # Lagrange basis at x = 0
            num, den = 1, 1
            for m, (xm, _) in enumerate(shares):
                if m == j:
                    continue
                num = _mul(num, xm)      # (0 - xm) == xm in GF(2^8)
                den = _mul(den, xj ^ xm)
            secret_byte ^= _mul(sj[pos], _div(num, den))
        out[pos] = secret_byte
    return bytes(out)
