#!/usr/bin/env python3
"""slh_script: a P2SH vault redeem script that verifies K-of-N SLH-DSA
(FIPS 205, SLH-DSA-SHA2-128s) signatures directly in Kaspa script, with no
zkVM and no signer state.

MEASUREMENT SPIKE, not product code. Never deploy these scripts.

Redeem shape, as in spikes/wots (selector pushed last by the unlock):

    OP_IF
        journal reconstruction (wallet/pqvault.py, unchanged) -> M
        M' = 0x00 0x00 || M        (FIPS 205 pure interface, empty context)
        K x signer block
    OP_ELSE
        Path B (wallet/pqvault.py, unchanged)
    OP_ENDIF
    OP_1

Each signer block runs FIPS 205 algorithm 20 (slh_verify_internal) on M'
against one of N slots chosen by the witness:

    slot     : previous slot < slot < N, so the K signers are distinct
    key      : PK.seed || PK.root, cut from one N x 32-byte constant table
    digest   : H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed ||
               PK.root || M'), 30), split into md (21 B), idx_tree (54 bits,
               kept as a number) and idx_leaf (9 bits)
    FORS     : 14 trees; leaf F(sk), 12 levels of H with the authentication
               path; the 14 roots parked on the alt stack, then T_k
    hypertree: 7 layers; WOTS+ (32 message digits, 3 checksum digits, 35
               chains of 15 unrolled conditional steps), T_len over the 35
               chain ends, then 9 levels of H; the top root == PK.root

Every F, H and T_l is Trunc_16(SHA-256(PK.seed || 0^48 || ADRSc || input)),
built with OpCat and cut with OpSubstr. The script cannot keep a SHA-256
midstate, so each call hashes the full 64-byte PK.seed block again.
ADRSc fields are big-endian; script numbers are little-endian, so addresses
are built with OpNum2Bin and OpSubstr (no byte-reverse opcode exists).

Witness per signer, bottom to top (5 + 1 items per layer, 14 FORS items):

    for layer 6 .. 0:  AUTH_j (144 B), WOTS_j as 5 items of 7 values (112 B)
    for tree 13 .. 0:  sk_i || AUTH_i (208 B)
    R (16 B), slot

so 58 stack items per signer. The generator tracks the stack symbolically
(class Asm), so every OpPick and OpRoll depth is computed, not counted by
hand; the engine model then checks it.

Engine facts relied on, beyond spikes/wots/wots_script.py's list (v2.1.0
source): OpMul, OpAdd, OpDiv and OpMod work on 64-bit numbers with checked
overflow, which holds the 54-bit tree index; OpRot is a free rotation.

Copyright (c) 2026 KiiLabs.
"""
import os
import sys
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
WOTS = os.path.join(ROOT, "spikes", "wots")
for _p in (HERE, ROOT, WOTS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import slhdsa as sd                  # noqa: E402
import wots_script as ws             # noqa: E402
from wallet import pqvault as pv     # noqa: E402

P = sd.SHA2_128S
N = P.n

OP_ROT = 0x7B
OP_TUCK = ws.OP_TUCK

# Spike-local journal scheme byte, next to the WOTS spike's 0x11 and 0x12.
# Not allocated in docs/MULTI-ASSET.md or the guest specs.
SCHEME_SLHDSA_SHA2_128S = 0x13
SLOT_RECORD = 2 * N                 # PK.seed || PK.root
WOTS_PACK = 7                       # chain values per witness item
WOTS_ITEMS = -(-P.len // WOTS_PACK)
SEED_PAD = bytes(64 - N)


def push(data):
    return ws.push(data)


class Policy(object):
    """K-of-N over N SLH-DSA public keys, public data only."""

    def __init__(self, k, pks, recovery_hash, recovery_lock_time):
        n = len(pks)
        if not 1 <= k <= n <= 255:
            raise ValueError("need 1 <= K <= N <= 255")
        if any(len(pk) != SLOT_RECORD for pk in pks):
            raise ValueError("a slot is PK.seed || PK.root, %d bytes" % SLOT_RECORD)
        self.k, self.n = k, n
        self.pks = list(pks)
        self.table = b"".join(pks)
        self.scheme = SCHEME_SLHDSA_SHA2_128S
        self.policy_hash = pv.sha256(bytes([self.scheme, k, n]) + self.table)
        self.jp = ws._JournalParams(self.scheme, self.policy_hash,
                                    recovery_hash, recovery_lock_time)

    def message(self, outpoint_txid, outpoint_index, input_amount, outputs):
        """M, the 32-byte v0.1 journal digest the signers sign (pure
        interface, empty context, so the script verifies M' = 00 00 || M)."""
        pre = pv.journal_preimage(
            self.scheme, self.policy_hash, outpoint_txid, outpoint_index,
            input_amount, [(pv.spk_to_bytes(v, s), a) for v, s, a in outputs])
        return pv.journal_digest(pre)


# ------------------------------------------------------- witness layout

def item_names():
    """Witness item names for one signer, bottom to top (slot excluded)."""
    names = []
    for j in reversed(range(P.d)):
        names.append("auth%d" % j)
        names += ["w%d.%d" % (j, g) for g in reversed(range(WOTS_ITEMS))]
    names += ["f%d" % i for i in reversed(range(P.k))]
    names.append("R")
    return names


def signer_items(sig_bytes):
    """The witness items of one signature, bottom to top, as (name, bytes)."""
    s = sd.Signature.from_bytes(P, sig_bytes)
    data = {"R": s.r}
    for i, (sk, auth) in enumerate(s.fors):
        data["f%d" % i] = sk + b"".join(auth)
    for j, (wsig, auth) in enumerate(s.ht):
        data["auth%d" % j] = b"".join(auth)
        for g in range(WOTS_ITEMS):
            data["w%d.%d" % (j, g)] = b"".join(wsig[g * WOTS_PACK:(g + 1) * WOTS_PACK])
    return [(name, data[name]) for name in item_names()]


# ------------------------------------------------------- assembler

class Asm(object):
    """Emits script bytes and tracks the main and alt stacks by name, so
    picks and rolls are addressed by name. The engine model checks the
    result; this only saves counting depths by hand."""

    def __init__(self, main=(), alt=()):
        self.code = bytearray()
        self.main = list(main)
        self.alt = list(alt)
        self.peak = len(self.main) + len(self.alt)

    def _track(self):
        self.peak = max(self.peak, len(self.main) + len(self.alt))

    def depth(self, name):
        for d, x in enumerate(reversed(self.main)):
            if x == name:
                return d
        raise KeyError(name)

    def emit(self, raw, pops=0, push_name=None):
        self.code += raw
        if pops > len(self.main):
            raise RuntimeError("pops %d from %d" % (pops, len(self.main)))
        if pops:
            del self.main[-pops:]
        if push_name is not None:
            self.main.append(push_name)
        self._track()

    def op(self, code, pops, name=None):
        self.emit(bytes([code]), pops, name)

    def lit(self, data, name="lit"):
        self.emit(push(data), 0, name)

    def num(self, v, name="#"):
        self.emit(ws.num(v), 0, name)

    def byte_lit(self, b, name="lit"):
        """One literal byte: OP_1..OP_16 push exactly that byte; 0 needs a
        data push, since OP_0 pushes the empty string."""
        self.emit(ws.num(b) if 1 <= b <= 16 else push(bytes([b])), 0, name)

    def pick(self, name, as_=None):
        d = self.depth(name)
        as_ = as_ or name + "'"
        if d == 0:
            self.emit(bytes([ws.OP_DUP]), 0, as_)
        elif d == 1:
            self.emit(bytes([ws.OP_OVER]), 0, as_)
        else:
            self.emit(ws.num(d) + bytes([ws.OP_PICK]), 0, as_)

    def roll(self, name):
        d = self.depth(name)
        if d == 0:
            return
        if d == 1:
            self.code.append(ws.OP_SWAP)
        elif d == 2:
            self.code.append(OP_ROT)
        else:
            self.code += ws.num(d) + bytes([ws.OP_ROLL])
        self.main.append(self.main.pop(len(self.main) - 1 - d))

    def drop(self, name):
        d = self.depth(name)
        if d == 0:
            self.op(ws.OP_DROP, 1)
        elif d == 1:
            self.code.append(ws.OP_NIP)
            del self.main[-2]
        else:
            self.roll(name)
            self.op(ws.OP_DROP, 1)

    def cat(self, name="cat"):
        self.op(ws.OP_CAT, 2, name)

    def sha(self, name="h"):
        self.op(ws.OP_SHA256, 1, name)

    def substr(self, a, b, name="sub"):
        self.num(a)
        self.num(b)
        self.op(ws.OP_SUBSTR, 3, name)

    def cut(self, item, a, b, name, consume=False):
        if consume:
            self.roll(item)
        else:
            self.pick(item)
        self.substr(a, b, name)

    def trunc(self, name):
        self.substr(0, N, name)

    def toalt(self, name):
        if self.main[-1] != name:
            raise RuntimeError("toalt %s but top is %s" % (name, self.main[-1]))
        self.code.append(ws.OP_TOALTSTACK)
        self.alt.append(self.main.pop())

    def fromalt(self, name):
        self.code.append(ws.OP_FROMALTSTACK)
        self.alt.pop()
        self.main.append(name)
        self._track()

    def rename(self, name):
        self.main[-1] = name

    @contextmanager
    def if_(self):
        """OP_IF ... OP_ENDIF over a body that leaves the stack shape unchanged."""
        self.op(ws.OP_IF, 1)
        snap_main, snap_alt = list(self.main), list(self.alt)
        yield
        if len(self.main) != len(snap_main) or self.alt != snap_alt:
            raise RuntimeError("conditional body changed the stack shape")
        self.main = snap_main
        self.code.append(ws.OP_ENDIF)


# ------------------------------------------------------- script pieces

def _byte_num(a, item, t, name, consume=False):
    """Byte t of item as a non-negative number: OpSubstr, then a 0x00 high
    byte (numbers need not be minimal in v2.1.0)."""
    a.cut(item, t, t + 1, "b", consume)
    a.lit(b"\x00")
    a.cat(name)


def _reverse2(a, name):
    """main [.. le] -> [.. hi || lo]: the first two bytes of a little-endian
    OpNum2Bin result, swapped into big-endian order."""
    a.pick(a.main[-1], "le'")
    a.substr(1, 2, "hi")
    a.roll(a.main[-2])
    a.substr(0, 1, "lo")
    a.cat(name)


def _index_bytes(a, maxval, name):
    """main [.. v] -> [.. bytes], the low big-endian bytes of v (0 <= v <=
    maxval), cheapest encoding for the range. Returns the byte count."""
    if maxval < 128:
        a.num(1)
        a.op(ws.OP_NUM2BIN, 2, name)
        return 1
    if maxval < 256:
        a.num(2)
        a.op(ws.OP_NUM2BIN, 2, "le")
        a.substr(0, 1, name)
        return 1
    a.num(2 if maxval < 32768 else 3)
    a.op(ws.OP_NUM2BIN, 2, "le")
    _reverse2(a, name)
    return 2


def _hash_level(a, prefix, item, off, consume, height, maxval):
    """One Merkle level (FORS algorithm 17 or XMSS algorithm 11):
    main [.. r node] -> [.. r' node'], r' = r / 2, node' = H(prefix ||
    u32(height) || u32(r') || pair), pair ordered by the low bit of r."""
    a.pick("r")
    a.num(2)
    a.op(ws.OP_MOD, 2, "bit")
    a.cut(item, off, off + N, "au", consume)
    a.roll("bit")
    with a.if_():
        a.roll("node")
    a.cat("pair")
    a.roll("r")
    a.num(2)
    a.op(ws.OP_DIV, 2, "r")
    a.pick("r")
    nb = _index_bytes(a, maxval, "ib")
    a.lit(height.to_bytes(4, "big") + bytes(4 - nb))
    a.roll("ib")
    a.cat("adr")
    a.pick(prefix)
    a.roll("adr")
    a.cat("pre")
    a.roll("pair")
    a.cat()
    a.sha()
    a.trunc("node")


def _step(a, j, conditional):
    """WOTS+ chain step j (algorithm 5), run iff digit <= j:
    main [.. base a y] -> [.. base a F(base || u8(j) || y)]."""
    if conditional:
        a.pick("a")
        a.num(j)
        a.op(ws.OP_LESSTHANOREQUAL, 2, "c")
        ctx = a.if_()
        ctx.__enter__()
    a.pick("base")
    a.byte_lit(j)
    a.cat()
    a.roll("y")
    a.cat()
    a.sha()
    a.trunc("y")
    if conditional:
        ctx.__exit__(None, None, None)


def _chain(a, i, item, off, consume, max_digit=15):
    """WOTS+ chain i: main [.. P81 .. a] -> [..], the chain end parked on the
    alt stack. base = P81 || u8(i) || 000000 is ADRSc up to the hash
    address's last byte, after the 64-byte PK.seed block."""
    a.pick("P81")
    a.lit(bytes([i]) + bytes(3))
    a.cat("base")
    a.roll("a")
    a.cut(item, off, off + N, "y", consume)
    for j in range(P.w - 1):
        _step(a, j, j < max_digit)
    a.toalt("y")
    a.op(ws.OP_2DROP, 2)


def _wots_item(pre, j, i):
    g, r = divmod(i, WOTS_PACK)
    last = r == WOTS_PACK - 1 or i == P.len - 1
    return pre + "w%d.%d" % (j, g), N * r, last


def _wots_layer(a, pre, j, msg):
    """WOTS+ public key from signature (algorithm 8) for layer j, then T_len:
    main [.. msg] -> [.. node]. Needs SEED64, LT and HILO on the stack."""
    a.pick("SEED64")
    a.pick("LT")
    a.cat()
    a.lit(bytes(3))                        # type WOTS_HASH, keypair high bytes
    a.cat()
    a.pick("HILO")
    a.cat()
    a.lit(bytes(3))                        # chain address high bytes
    a.cat("P81")
    a.num(0, "sum")
    for t in range(N):
        _byte_num(a, msg, t, "b", consume=t == N - 1)
        a.pick("b")
        a.num(16)
        a.op(ws.OP_DIV, 2, "a")            # digit 2t: high nibble
        a.roll("sum")
        a.pick("a")
        a.op(ws.OP_ADD, 2, "sum")
        a.roll("a")
        item, off, last = _wots_item(pre, j, 2 * t)
        _chain(a, 2 * t, item, off, last)
        a.roll("b")
        a.num(16)
        a.op(ws.OP_MOD, 2, "a")            # digit 2t+1: low nibble
        a.emit(bytes([OP_TUCK, ws.OP_ADD, ws.OP_SWAP]), 2, "sum")
        a.main.append("a")
        item, off, last = _wots_item(pre, j, 2 * t + 1)
        _chain(a, 2 * t + 1, item, off, last)
    # csum = sum(15 - digit) << 4, as u16; its three high nibbles.
    a.num(P.len1 * (P.w - 1))
    a.roll("sum")
    a.op(ws.OP_SUB, 2, "cs")
    a.pick("cs")
    a.num(256)
    a.op(ws.OP_DIV, 2, "a")                # csum <= 480, so this digit is 0 or 1
    item, off, last = _wots_item(pre, j, 32)
    _chain(a, 32, item, off, last, max_digit=1)
    a.pick("cs")
    a.num(16)
    a.op(ws.OP_DIV, 2, "q")
    a.num(16)
    a.op(ws.OP_MOD, 2, "a")
    item, off, last = _wots_item(pre, j, 33)
    _chain(a, 33, item, off, last)
    a.roll("cs")
    a.num(16)
    a.op(ws.OP_MOD, 2, "a")
    item, off, last = _wots_item(pre, j, 34)
    _chain(a, 34, item, off, last)
    a.drop("P81")
    # T_len: prefix SEED64 || LT || 01 || keypair || 0^8, then the 35 ends.
    a.pick("SEED64")
    a.pick("LT")
    a.cat()
    a.lit(b"\x01" + bytes(2))
    a.cat()
    a.roll("HILO")
    a.cat()
    a.lit(bytes(8))
    a.cat("PP")
    a.code += ws._concat_from_alt(P.len)
    for _ in range(P.len):
        a.alt.pop()
    a.main.append("Z")
    a._track()
    a.cat()
    a.sha()
    a.trunc("node")


def _xmss_climb(a, pre, j):
    """XMSS root from the WOTS+ public key (algorithm 11, after line 3):
    main [.. node] -> [.. node]; consumes LT, L and AUTH_j."""
    a.pick("SEED64")
    a.roll("LT")
    a.cat()
    a.lit(b"\x02" + bytes(4))              # type TREE, keypair 0
    a.cat("PT")
    a.roll("L")
    a.rename("r")
    a.roll("node")
    for k in range(P.hp):
        _hash_level(a, "PT", pre + "auth%d" % j, N * k, k == P.hp - 1, k + 1,
                    ((1 << P.hp) - 1) >> (k + 1))
    a.drop("r")
    a.drop("PT")


def _layer_address(a, j):
    """For layer j >= 1: L = T mod 512 (this layer's leaf), T = T / 512, and
    LT = u8(j) || tree address (8 bytes, big-endian), HILO = low two bytes of
    the keypair address."""
    last = j == P.d - 1
    if last:
        a.roll("T")
    else:
        a.pick("T")
    a.num(1 << P.hp)
    a.op(ws.OP_MOD, 2, "L")
    a.pick("L")
    _index_bytes(a, (1 << P.hp) - 1, "HILO")
    if last:
        a.lit(bytes([j]) + bytes(8), "LT")      # the top layer has one tree, index 0
        return
    a.roll("T")
    a.num(1 << P.hp)
    a.op(ws.OP_DIV, 2, "T")
    nb = -(-(P.h - P.h // P.d - P.hp * j) // 8)
    a.pick("T")
    a.num(8)
    a.op(ws.OP_NUM2BIN, 2, "le")
    a.lit(bytes([j]) + bytes(8 - nb), "LT")
    for t in reversed(range(nb)):
        a.pick("le")
        a.substr(t, t + 1)
        a.cat("LT")
    a.drop("le")


def _fors_index(a, i):
    """main [..] -> [.. r], r = i * 2^a + indices[i], indices = base_2b(md,
    12, 14) (algorithm 4); md is D[0:21], two 12-bit indices per 3 bytes."""
    last = i == P.k - 1
    if i % 2 == 0:
        t = 3 * i // 2
        _byte_num(a, "D", t, "x")
        a.num(16)
        a.op(ws.OP_MUL, 2, "x")
        _byte_num(a, "D", t + 1, "y", consume=last)
        a.num(16)
        a.op(ws.OP_DIV, 2, "y")
    else:
        t = (3 * i - 1) // 2
        _byte_num(a, "D", t, "x")
        a.num(16)
        a.op(ws.OP_MOD, 2, "x")
        a.num(256)
        a.op(ws.OP_MUL, 2, "x")
        _byte_num(a, "D", t + 1, "y", consume=last)
    a.op(ws.OP_ADD, 2, "r")
    if i:
        a.num(i << P.a)
        a.op(ws.OP_ADD, 2, "r")


def _fors(a, pre):
    """FORS public key from signature (algorithm 17): main [..] -> [.. M0].
    Needs SEED64, LT (layer 0), HILO and D."""
    a.pick("SEED64")
    a.pick("LT")
    a.cat()
    a.lit(b"\x03" + bytes(2))              # type FORS_TREE, keypair high bytes
    a.cat()
    a.pick("HILO")
    a.cat("PF")
    for i in range(P.k):
        item = pre + "f%d" % i
        top = (i + 1) << P.a
        _fors_index(a, i)
        a.cut(item, 0, N, "sk")
        a.pick("r")
        nb = _index_bytes(a, top - 1, "ib")
        a.lit(bytes(4) + bytes(4 - nb))    # tree height 0
        a.roll("ib")
        a.cat("adr")
        a.pick("PF")
        a.roll("adr")
        a.cat("pre")
        a.roll("sk")
        a.cat()
        a.sha()
        a.trunc("node")
        for z in range(1, P.a + 1):
            _hash_level(a, "PF", item, N * z, z == P.a, z, (top - 1) >> z)
        a.toalt("node")
        a.drop("r")
    a.drop("PF")
    # T_k: prefix SEED64 || LT || 04 || keypair || 0^8, then the 14 roots.
    a.pick("SEED64")
    a.pick("LT")
    a.cat()
    a.lit(b"\x04" + bytes(2))
    a.cat()
    a.pick("HILO")
    a.cat()
    a.lit(bytes(8))
    a.cat("PR")
    a.code += ws._concat_from_alt(P.k)
    for _ in range(P.k):
        a.alt.pop()
    a.main.append("roots")
    a._track()
    a.cat()
    a.sha()
    a.trunc("M0")


def signer_block(a, pol, v, expect_root=None):
    """Verify signer v (in verification order). main [.. items slot], alt
    [prev M'] in; main [..], alt [slot M'] out. expect_root is for the
    differential probe only: compare the computed root with it instead of
    PK.root."""
    pre = "s%d." % v
    slot, R = pre + "slot", pre + "R"
    a.roll(slot)
    a.fromalt("M'")
    a.roll(slot)
    a.pick(slot)
    a.fromalt("prev")
    a.op(ws.OP_1ADD, 1, "lo")
    a.num(pol.n)
    a.op(ws.OP_WITHIN, 3, "ok")
    a.op(ws.OP_VERIFY, 1)                  # prev < slot < N
    a.pick(slot)
    a.toalt(slot + "'")
    a.num(SLOT_RECORD)
    a.op(ws.OP_MUL, 2, "off")
    a.lit(pol.table, "table")
    a.roll("off")
    a.pick("off")
    a.num(SLOT_RECORD)
    a.op(ws.OP_ADD, 2, "end")
    a.op(ws.OP_SUBSTR, 3, "rec")           # PK.seed || PK.root
    # H_msg (section 11.2.1).
    a.pick(R)
    a.pick("rec")
    a.cat()
    a.pick("M'")
    a.cat()
    a.sha("inner")
    a.roll(R)
    a.cut("rec", 0, N, "seed")
    a.cat()
    a.roll("inner")
    a.cat()
    a.lit(bytes(4))
    a.cat()
    a.sha("D")
    a.roll("M'")
    a.toalt("M'")                          # alt [slot M']
    a.cut("rec", 0, N, "seed")
    a.lit(SEED_PAD)
    a.cat("SEED64")
    a.cut("rec", N, 2 * N, "ROOT", consume=True)
    # idx_tree as a number T (54 bits) and idx_leaf as L (9 bits).
    md, tb = P.md_bytes, P.tree_bytes
    _byte_num(a, "D", md, "T")
    a.num(1 << (8 - (8 * tb - (P.h - P.h // P.d))))
    a.op(ws.OP_MOD, 2, "T")
    for t in range(md + 1, md + tb):
        a.num(256)
        a.op(ws.OP_MUL, 2, "T")
        _byte_num(a, "D", t, "x")
        a.op(ws.OP_ADD, 2, "T")
    _byte_num(a, "D", md + tb, "L")
    a.num(2)
    a.op(ws.OP_MOD, 2, "L")
    a.num(256)
    a.op(ws.OP_MUL, 2, "L")
    _byte_num(a, "D", md + tb + 1, "x")
    a.op(ws.OP_ADD, 2, "L")
    a.pick("L")
    _index_bytes(a, (1 << P.hp) - 1, "HILO")
    # LT for layer 0: 00 || 00 || (D[21] mod 64) || D[22:28].
    a.lit(b"\x00\x00", "LT")
    _byte_num(a, "D", md, "x")
    a.num(1 << (8 - (8 * tb - (P.h - P.h // P.d))))
    a.op(ws.OP_MOD, 2, "x")
    a.num(1)
    a.op(ws.OP_NUM2BIN, 2, "x")
    a.cat("LT")
    a.cut("D", md + 1, md + tb, "x")
    a.cat("LT")
    _fors(a, pre)
    msg = "M0"
    for j in range(P.d):
        if j:
            _layer_address(a, j)
        _wots_layer(a, pre, j, msg)
        _xmss_climb(a, pre, j)
        msg = "N%d" % j
        a.rename(msg)
    a.drop("SEED64")
    if expect_root is not None:
        a.drop("ROOT")
        a.lit(expect_root, "ROOT")
    a.roll("ROOT")
    a.op(ws.OP_EQUALVERIFY, 2)


def _initial_stack(k):
    main = []
    for v in reversed(range(k)):
        main += ["s%d.%s" % (v, x) for x in item_names()] + ["s%d.slot" % v]
    return main


def slh_path(pol):
    """journal -> M; M' = 00 00 || M; alt [-1 M']; K signer blocks.
    Returns the script and the assembler's peak item count."""
    s = bytearray(pv.journal_reconstruction_fragment(pol.jp))
    s += push(b"\x00\x00") + bytes([ws.OP_SWAP, ws.OP_CAT])
    s += bytes([ws.OP_1NEGATE, ws.OP_TOALTSTACK, ws.OP_TOALTSTACK])
    a = Asm(_initial_stack(pol.k), ["prev", "M'"])
    for v in range(pol.k):
        signer_block(a, pol, v)
    if a.main:
        raise RuntimeError("signer blocks left %r" % a.main[-3:])
    return bytes(s + a.code), a.peak


def redeem_script(pol):
    path, _ = slh_path(pol)
    return bytes([ws.OP_IF]) + path + bytes([ws.OP_ELSE]) + pv.path_b_fragment(pol.jp) \
        + bytes([ws.OP_ENDIF, ws.OP_1])


def probe_redeem(pk, m_prime):
    """TEST VEHICLE, never deploy: one signer block over a constant M'
    instead of the journal digest, so a published FIPS 205 test vector (which
    signs its own message) can be verified by the real engine."""
    s = bytearray(push(m_prime))
    s += bytes([ws.OP_1NEGATE, ws.OP_TOALTSTACK, ws.OP_TOALTSTACK])
    a = Asm(_initial_stack(1), ["prev", "M'"])
    signer_block(a, Policy(1, [pk], bytes(32), 0), 0)
    return bytes(s + a.code) + bytes([ws.OP_1])


def differential_probe_redeem(pk, m_prime, expected_root):
    """TEST VEHICLE, never deploy: probe_redeem, but the computed hypertree
    root is compared with a given value (the reference implementation's
    output for the same, typically invalid, signature) instead of PK.root.
    Exercises every index and digit path on random inputs."""
    s = bytearray(push(m_prime))
    s += bytes([ws.OP_1NEGATE, ws.OP_TOALTSTACK, ws.OP_TOALTSTACK])
    a = Asm(_initial_stack(1), ["prev", "M'"])
    signer_block(a, Policy(1, [pk], bytes(32), 0), 0, expected_root)
    return bytes(s + a.code) + bytes([ws.OP_1])


def unlock_script(redeem, signers, selector=ws.OP_1):
    """signers in verification order (increasing slot): [(slot, signature)].
    selector None for a probe."""
    s = bytearray()
    for slot, sig in reversed(signers):
        for _, data in signer_items(sig):
            s += push(data)
        s += ws.num(slot)
    if selector is not None:
        s.append(selector)
    s += push(redeem)
    return bytes(s)


def unlock_path_b(preimage, redeem):
    return pv.unlock_script_path_b(preimage, redeem)


# ------------------------------------------------------- engine model

class Engine(ws.Engine):
    """spikes/wots' metered v2.1.0 model plus OpRot (free, like OpSwap)."""

    def _op(self, op, data):
        if op == OP_ROT:
            if len(self.main) < 3:
                raise ws.ScriptError("invalid stack operation")
            self.main.append(self.main.pop(-3))
            return
        ws.Engine._op(self, op, data)


def run_p2sh(ctx, redeem, unlock, limit=None):
    """wots_script.run_p2sh with this Engine."""
    spk, _ = pv.p2sh_script_public_key(redeem)
    e = Engine(ctx, limit)
    e.execute(unlock, push_only=True)
    saved = list(e.main)
    e.execute(spk)
    if not ws.as_bool(e.pop()):
        raise ws.ScriptError("p2sh hash mismatch")
    e.main = saved
    e.execute(e.pop())
    if len(e.main) != 1:
        raise ws.ScriptError("clean stack: %d items" % len(e.main))
    if not ws.as_bool(e.main[0]):
        raise ws.ScriptError("eval false")
    return e


covering_budget = ws.covering_budget
TxContext = ws.TxContext
ScriptError = ws.ScriptError
