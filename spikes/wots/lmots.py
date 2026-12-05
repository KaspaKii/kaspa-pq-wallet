#!/usr/bin/env python3
"""lmots: reference LM-OTS one-time signatures for the in-script WOTS spike.

MEASUREMENT SPIKE, not product code. Stdlib only.

LM-OTS is the Winternitz one-time signature (WOTS) of RFC 8554, profiled by
NIST SP 800-208. This module implements the parameter set the spike measures,
LMOTS_*_N32_W4:

    n = 32 bytes, w = 4 bits per digit (16-ary chains, steps 0..15),
    p = 67 chains (64 message digits + 3 checksum digits), ls = 4

with the RFC 8554 tweakable chain hash, so every hash is domain-separated by
key identifier, chain index and step:

    Q      = H(I || u32(q) || u16(D_MESG) || C || message)
    step j : tmp = H(I || u32(q) || u16(i) || u8(j) || tmp)
    K      = H(I || u32(q) || u16(D_PBLC) || z_0 || ... || z_66)

H is SHA-256: RFC 8554 / SP 800-208 LMOTS_SHA256_N32_W4 and
LMS_SHA256_M32_H* byte for byte. A Blake2b-256 variant (the opcode the brief
named) was measured up to commit 2e546c0 and dropped: SP 800-208 does not list
it, no LMS implementation uses it, and it cost more script units
(FINDINGS.md).

A bare one-time key uses q = 0. An LMS tree (RFC 8554 section 5, below) puts
2^h one-time keys under one identifier I, leaf q at node 2^h + q, and
publishes only the root:

    leaf r   : T[r] = H(I || u32(r) || 8282 || K_q)
    node r   : T[r] = H(I || u32(r) || 8383 || T[2r] || T[2r+1])

checked against RFC 8554 Appendix F, Test Case 2 (kat/).

Keys exist only in memory. Nothing here writes key material anywhere, and the
private chain values come from os.urandom, so there is no seed to leak.

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import os
import struct

N = 32
W = 4
P = 67
LS = 4
MAX_DIGIT = (1 << W) - 1           # 15: a chain has steps 0..14, values 0..15
MSG_DIGITS = N * 8 // W            # 64
D_PBLC = b"\x80\x80"
D_MESG = b"\x81\x81"
D_LEAF = b"\x82\x82"
D_INTR = b"\x83\x83"
Q_ONE_TIME = 0                     # no LMS tree: one key, leaf 0

HASHES = ("sha256",)


def H(hash_name, data):
    if hash_name == "sha256":
        return hashlib.sha256(data).digest()
    raise ValueError("unknown hash %r" % hash_name)


def u32(x):
    return struct.pack(">I", x)


def u16(x):
    return struct.pack(">H", x)


def u8(x):
    return struct.pack(">B", x)


def coef(s, i):
    """RFC 8554 coef(S, i, w) for w = 4: the high nibble of byte i/2 for even
    i, the low nibble for odd i."""
    return (s[i * W // 8] >> (8 - (W * (i % (8 // W)) + W))) & MAX_DIGIT


def checksum(q_hash):
    """RFC 8554 Cksm(Q): sum of (15 - digit) over the 64 message digits,
    shifted left by ls and encoded as u16. At most 64*15 = 960."""
    total = sum(MAX_DIGIT - coef(q_hash, i) for i in range(MSG_DIGITS))
    return u16(total << LS)


def digits(q_hash):
    """The 67 chain positions a signature reveals: coef(Q || Cksm(Q), i)."""
    qc = q_hash + checksum(q_hash)
    return [coef(qc, i) for i in range(P)]


def chain(hash_name, ident, q, i, x, start, end):
    """Advance chain i from step `start` to step `end` (exclusive)."""
    prefix = ident + u32(q) + u16(i)
    for j in range(start, end):
        x = H(hash_name, prefix + u8(j) + x)
    return x


def message_hash(hash_name, ident, q, c, message):
    return H(hash_name, ident + u32(q) + D_MESG + c + message)


def public_key_hash(hash_name, ident, q, ends):
    assert len(ends) == P
    return H(hash_name, ident + u32(q) + D_PBLC + b"".join(ends))


def candidate_key(hash_name, ident, q, message, c, ys):
    """RFC 8554 Algorithm 4b: the public key a signature implies. The caller
    compares it to the real one."""
    if len(ys) != P:
        raise ValueError("an LM-OTS W4 signature has %d chain values" % P)
    a = digits(message_hash(hash_name, ident, q, c, message))
    ends = [chain(hash_name, ident, q, i, ys[i], a[i], MAX_DIGIT) for i in range(P)]
    return public_key_hash(hash_name, ident, q, ends)


def verify(hash_name, ident, key, message, c, ys, q=Q_ONE_TIME):
    return candidate_key(hash_name, ident, q, message, c, ys) == key


class KeyAlreadyUsed(Exception):
    pass


class OneTimeKey(object):
    """A throwaway in-memory one-time key.

    It refuses a second signature. That refusal is the whole safety model of a
    one-time key: a second signature over a different Q lets anyone forge
    (see reuse_success_probability). Note it refuses a second signature over
    the SAME message too, because a fresh randomizer C makes a fresh Q; a real
    signer must persist the first signature and return it again instead.
    The test-only escape hatch is unsafe_sign_again.
    """

    def __init__(self, hash_name, ident=None, q=Q_ONE_TIME):
        if hash_name not in HASHES:
            raise ValueError("unknown hash %r" % hash_name)
        self.hash_name = hash_name
        self.ident = ident if ident is not None else os.urandom(16)
        self.q = q
        self._x = [os.urandom(N) for _ in range(P)]
        ends = [chain(hash_name, self.ident, q, i, self._x[i], 0, MAX_DIGIT)
                for i in range(P)]
        self.key = public_key_hash(hash_name, self.ident, q, ends)
        self.used = False

    def sign(self, message):
        if self.used:
            raise KeyAlreadyUsed("one-time key already signed once")
        self.used = True
        return self._sign(message)

    def unsafe_sign_again(self, message):
        """TEST ONLY: produce the second signature an unsafe signer would."""
        return self._sign(message)

    def _sign(self, message):
        c = os.urandom(N)
        a = digits(message_hash(self.hash_name, self.ident, self.q, c, message))
        ys = [chain(self.hash_name, self.ident, self.q, i, self._x[i], 0, a[i])
              for i in range(P)]
        return c, ys


# ---------------------------------------------------------------- LMS tree

def lms_leaf(hash_name, ident, r, ots_key):
    return H(hash_name, ident + u32(r) + D_LEAF + ots_key)


def lms_node(hash_name, ident, r, left, right):
    return H(hash_name, ident + u32(r) + D_INTR + left + right)


def lms_root_from_path(hash_name, ident, height, q, ots_key, path):
    """RFC 8554 Algorithm 6a, steps after the OTS candidate key."""
    r = (1 << height) + q
    tmp = lms_leaf(hash_name, ident, r, ots_key)
    for sib in path:
        if r & 1:
            tmp = lms_node(hash_name, ident, r // 2, sib, tmp)
        else:
            tmp = lms_node(hash_name, ident, r // 2, tmp, sib)
        r //= 2
    return tmp


def lms_verify(hash_name, ident, root, height, message, q, c, ys, path):
    if not 0 <= q < (1 << height) or len(path) != height:
        return False
    kc = candidate_key(hash_name, ident, q, message, c, ys)
    return lms_root_from_path(hash_name, ident, height, q, kc, path) == root


class LmsTree(object):
    """2^height throwaway one-time keys under one identifier, in memory only.

    The leaf counter is the signer's one-time state: sign() always takes the
    next unused leaf, so a second message never reuses a key, and it refuses
    once the tree is spent. unsafe_sign_leaf_again is the test-only reuse."""

    def __init__(self, hash_name, height):
        if not 1 <= height <= 15:
            raise ValueError("this spike supports LMS heights 1 to 15")
        self.hash_name = hash_name
        self.height = height
        self.ident = os.urandom(16)
        n = 1 << height
        self.leaves = [OneTimeKey(hash_name, self.ident, q) for q in range(n)]
        self._t = [b""] * (2 * n)
        for q, leaf in enumerate(self.leaves):
            self._t[n + q] = lms_leaf(hash_name, self.ident, n + q, leaf.key)
        for r in range(n - 1, 0, -1):
            self._t[r] = lms_node(hash_name, self.ident, r, self._t[2 * r], self._t[2 * r + 1])
        self.root = self._t[1]
        self.next_q = 0

    def path(self, q):
        r, out = (1 << self.height) + q, []
        while r > 1:
            out.append(self._t[r ^ 1])
            r //= 2
        return out

    def sign(self, message):
        """Returns (q, C, ys, path) on the next unused leaf."""
        if self.next_q >= len(self.leaves):
            raise KeyAlreadyUsed("LMS tree exhausted")
        q = self.next_q
        self.next_q += 1
        c, ys = self.leaves[q].sign(message)
        return q, c, ys, self.path(q)

    def unsafe_sign_leaf_again(self, q, message):
        """TEST ONLY: a second signature on an already used leaf."""
        c, ys = self.leaves[q].unsafe_sign_again(message)
        return q, c, ys, self.path(q)

    def drop_secrets(self):
        for leaf in self.leaves:
            del leaf._x


# ------------------------------------------------- key-reuse forgery model

def signature_digits(hash_name, ident, message, c, q=Q_ONE_TIME):
    return digits(message_hash(hash_name, ident, q, c, message))


def reuse_floor(digit_lists):
    """Per chain, the lowest position any of the leaked signatures reveals.
    From position m anyone can compute every position >= m."""
    return [min(col) for col in zip(*digit_lists)]


def reuse_success_probability(floor):
    """Exact probability that ONE grinding trial forges, given the per-chain
    floor revealed by the leaked signatures, with Q modelled as uniform
    (random oracle). A trial picks a fresh randomizer C for the attacker's own
    message; it succeeds when every message digit and every checksum digit
    lands at or above the floor.

    Dynamic programme over T = sum of (15 - b_i) for the 64 message digits,
    keeping only digit choices b_i >= floor_i, then filtering on the checksum
    digits of T. Each digit adds 0..(15 - floor_i) to T. Counts are exact
    integers (a sliding-window sum, so no float cancellation in the tails that
    decide the answer), divided by 16^64 once at the end."""
    top = MSG_DIGITS * MAX_DIGIT
    ways = [0] * (top + 1)
    ways[0] = 1
    for i in range(MSG_DIGITS):
        span = MAX_DIGIT - floor[i]
        nxt = [0] * (top + 1)
        window = 0
        for t in range(top + 1):
            window += ways[t]
            if t > span:
                window -= ways[t - span - 1]
            nxt[t] = window
        ways = nxt
    hits = 0
    for t, w in enumerate(ways):
        ck = u16(t << LS)
        if all(coef(ck, k) >= floor[MSG_DIGITS + k] for k in range(P - MSG_DIGITS)):
            hits += w
    return hits / (MAX_DIGIT + 1) ** MSG_DIGITS


def best_forgery(hash_name, ident, key, message, leaked, trials, q=Q_ONE_TIME):
    """Bounded grinding attack: try `trials` randomizers for the attacker's
    message, keep the one that reaches the most chains, and assemble the best
    witness the leaked signatures allow. Returns (c, ys, chains_reached,
    forged_ok). leaked is [(c, ys, message)] for the reused key (leaf q)."""
    leaked_digits = [signature_digits(hash_name, ident, m, c, q) for c, _, m in leaked]
    floor = reuse_floor(leaked_digits)
    src = []
    for i in range(P):
        k = min(range(len(leaked)), key=lambda k: leaked_digits[k][i])
        src.append((leaked_digits[k][i], leaked[k][1][i]))
    best = None
    for _ in range(trials):
        c = os.urandom(N)
        b = signature_digits(hash_name, ident, message, c, q)
        reached = sum(1 for i in range(P) if b[i] >= floor[i])
        if best is None or reached > best[0]:
            best = (reached, c, b)
            if reached == P:
                break
    reached, c, b = best
    ys = []
    for i in range(P):
        pos, y = src[i]
        if b[i] >= pos:
            ys.append(chain(hash_name, ident, q, i, y, pos, b[i]))
        else:
            ys.append(y)          # cannot walk a chain backwards
    return c, ys, reached, verify(hash_name, ident, key, message, c, ys, q)
