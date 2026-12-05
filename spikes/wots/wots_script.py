#!/usr/bin/env python3
"""wots_script: a P2SH vault redeem script that verifies LM-OTS (WOTS, W4)
signatures directly in Kaspa script, with no zkVM, plus a metered model of the
rusty-kaspa v2.1.0 engine for the opcodes the script uses.

MEASUREMENT SPIKE, not product code. Never deploy these scripts.

Redeem shape (selector pushed last by the unlocking script, as in the vault):

    OP_IF
        journal reconstruction (wallet/pqvault.py, unchanged) -> M
        K x signer block
    OP_ELSE
        Path B (wallet/pqvault.py, unchanged)
    OP_ENDIF
    OP_1

M is the 161-byte v0.1 journal digest rebuilt from KIP-10/17 introspection
(outpoint, input amount, both outputs), exactly as Path A rebuilds it, with a
spike-local scheme byte and the policy hash in the pk_hash field. The signers
sign M; nothing they sign is parsed from the witness.

Each signer block verifies one LM-OTS signature (lmots.py) against one of N
slots, chosen by the witness:

    witness per signer, bottom to top: y_66 .. y_0, C, slot
    slot range: previous slot < slot < N   (strictly increasing, so K
                                            distinct slots, no reuse of one)
    slot table: N x (I(16) || K(32)) as one constant, cut with OpSubstr
    Q = H(I || u32(0) || 8181 || C || M)
    digit i: byte i/2 of Q via OpSubstr, made non-negative with a 0x00
             high byte, then OpDiv 16 (even i) or OpMod 16 (odd i);
             checksum = 960 - sum(digits), digits by OpDiv/OpMod
    chain i: 15 unrolled steps, step j runs iff digit <= j:
             tmp = H(I || u32(0) || u16(i) || u8(j) || tmp)
    K' = H(I || u32(0) || 8080 || z_0 || .. || z_66), z_i parked on the alt
         stack and concatenated as a balanced tree; K' == K

With an LMS height h > 0 each slot is an RFC 8554 LMS tree of 2^h one-time
keys instead of one key. The slot record holds I || root, the witness adds
the leaf index q (4 bytes, big-endian) and the authentication path (one
32h-byte item), and K' goes up the tree instead of being compared:

    witness per signer, bottom to top: path, y_66 .. y_0, C, q, slot
    u32(q) replaces u32(0) above; q < 2^h, and its top two bytes are zero
    leaf   : H(I || u32(2^h + q) || 8282 || K'), then h levels of
    node   : H(I || u32(r / 2) || 8383 || left || right), r odd or even
    result == root

Node numbers are built big-endian from numbers with OpNum2Bin and OpSubstr,
since script has no byte-reverse opcode (heights up to 15, nodes < 2^16).

Engine facts this relies on (read from the v2.1.0 source):
  - numeric opcodes accept non-minimal encodings up to 8 bytes, so byte b
    followed by 0x00 is the number b, and OpBin2Num is not needed;
  - literal pushes cost no script units; computed pushes cost their length;
    OpBlake2b also costs 2 units per input byte, OpSHA256 1 unit per byte;
  - OpToAltStack / OpFromAltStack, OpRoll, OpSwap, drops are free;
  - 244 items across both stacks, 1,000,000 bytes per script and element.

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lmots                         # noqa: E402
from wallet import pqvault as pv     # noqa: E402

# ---------------------------------------------------------------- opcodes
# Byte values read from rusty-kaspa v2.1.0 crypto/txscript/src/opcodes/mod.rs.
OP_0 = pv.OP_0
OP_1NEGATE = 0x4F
OP_1 = pv.OP_1
OP_IF = pv.OP_IF
OP_ELSE = pv.OP_ELSE
OP_ENDIF = pv.OP_ENDIF
OP_VERIFY = pv.OP_VERIFY
OP_TOALTSTACK = pv.OP_TOALTSTACK
OP_FROMALTSTACK = pv.OP_FROMALTSTACK
OP_2DROP = 0x6D
OP_DROP = pv.OP_DROP
OP_DUP = pv.OP_DUP
OP_NIP = 0x77
OP_OVER = 0x78
OP_PICK = 0x79
OP_ROLL = 0x7A
OP_SWAP = pv.OP_SWAP
OP_TUCK = 0x7D
OP_CAT = pv.OP_CAT
OP_SUBSTR = 0x7F
OP_SIZE = pv.OP_SIZE
OP_EQUAL = pv.OP_EQUAL
OP_EQUALVERIFY = pv.OP_EQUALVERIFY
OP_1ADD = 0x8B
OP_ADD = 0x93
OP_SUB = 0x94
OP_MUL = 0x95
OP_DIV = 0x96
OP_MOD = 0x97
OP_LESSTHANOREQUAL = 0xA1
OP_WITHIN = 0xA5
OP_NUM2BIN = 0xCD
OP_SHA256 = pv.OP_SHA256
OP_BLAKE2B = pv.OP_BLAKE2B
OP_CHECKLOCKTIMEVERIFY = pv.OP_CHECKLOCKTIMEVERIFY

HASH_OP = {"sha256": OP_SHA256}

# Spike-local journal scheme bytes. Not allocated in docs/MULTI-ASSET.md or the
# guest specs; a real deployment would allocate them there.
SCHEME_LMOTS_W4 = {"sha256": 0x12}         # 0x11 was the dropped Blake2b variant

SLOT_RECORD = 16 + 32              # I || K
MAX_STACK = 244
MAX_SCRIPT = 1_000_000
MAX_OPS = 1_000_000


def num(v):
    """Shortest literal push of a small integer: OP_1NEGATE, OP_0, OP_1..OP_16,
    else a minimal ScriptNum data push."""
    if v == -1:
        return bytes([OP_1NEGATE])
    if v == 0:
        return bytes([OP_0])
    if 1 <= v <= 16:
        return bytes([OP_1 + v - 1])
    return pv.push_number(v)


def push(data):
    return pv.push_data(data)


class _JournalParams(object):
    """The four fields pqvault's journal and Path B fragments read."""

    def __init__(self, scheme, pk_hash, recovery_hash, recovery_lock_time):
        self.scheme = scheme
        self.pk_hash = pk_hash
        self.recovery_hash = recovery_hash
        self.recovery_lock_time = recovery_lock_time


class Policy(object):
    """K-of-N over N slots, public data only. height 0: each slot is one
    one-time key, slots is [(I, K)]. height h > 0: each slot is an LMS tree of
    2^h one-time keys, slots is [(I, root)]."""

    def __init__(self, hash_name, k, slots, recovery_hash, recovery_lock_time, height=0):
        if hash_name not in HASH_OP:
            raise ValueError("unknown hash %r" % hash_name)
        n = len(slots)
        if not 1 <= k <= n <= 255:
            raise ValueError("need 1 <= K <= N <= 255")
        if not 0 <= height <= 15:
            raise ValueError("LMS height 0 (none) to 15")
        if any(len(i) != 16 or len(key) != 32 for i, key in slots):
            raise ValueError("a slot is I(16) and K or root(32)")
        if len({i for i, _ in slots}) != n:
            # Distinct I per key is what separates one key's hash chains from
            # another's; two slots sharing I would share a multi-target pool.
            raise ValueError("slot key identifiers must be distinct")
        self.hash_name = hash_name
        self.k = k
        self.n = n
        self.height = height
        self.slots = list(slots)
        self.table = b"".join(i + key for i, key in slots)
        self.scheme = SCHEME_LMOTS_W4[hash_name]
        self.policy_hash = pv.sha256(bytes([self.scheme, k, n, height]) + self.table)
        self.jp = _JournalParams(self.scheme, self.policy_hash,
                                 recovery_hash, recovery_lock_time)

    def message(self, outpoint_txid, outpoint_index, input_amount, outputs):
        """The digest M the signers sign: the v0.1 journal digest for this
        spend. outputs is [(spk_version, spk_script, amount)], exactly two."""
        pre = pv.journal_preimage(
            self.scheme, self.policy_hash, outpoint_txid, outpoint_index,
            input_amount, [(pv.spk_to_bytes(v, s), a) for v, s, a in outputs])
        return pv.journal_digest(pre)


# ---------------------------------------------------------- script pieces

def _message_digit(i):
    """main [.. y_i K Q Iq sum] -> [.. y_i K Q Iq sum+a a], a = coef(Q, i)."""
    t = i // 2
    s = bytearray()
    s += num(2) + bytes([OP_PICK])                 # Q
    s += num(t) + num(t + 1) + bytes([OP_SUBSTR])  # byte t
    s += push(b"\x00") + bytes([OP_CAT])           # non-negative: b || 0x00
    s += num(16) + bytes([OP_DIV if i % 2 == 0 else OP_MOD])
    s += bytes([OP_TUCK, OP_ADD, OP_SWAP])         # sum += a, keep a
    return bytes(s)


def _checksum_digit(k):
    """main [.. y K Q Iq ck] -> [.. y K Q Iq ck a]. Cksm << 4 as u16 gives the
    nibbles ck/256, (ck/16)%16, ck%16 (ck <= 960, so ck/256 <= 3)."""
    s = bytearray([OP_DUP])
    if k == 0:
        s += num(256) + bytes([OP_DIV])
    elif k == 1:
        s += num(16) + bytes([OP_DIV]) + num(16) + bytes([OP_MOD])
    else:
        s += num(16) + bytes([OP_MOD])
    return bytes(s)


def _chain(i, hash_op):
    """main [.. K Q Iq acc a y] -> [.. K Q Iq acc], z_i pushed to the alt stack.
    Expects y_i at index 5 after the digit is computed (rolled up here)."""
    s = bytearray()
    s += num(5) + bytes([OP_ROLL])                         # y_i to the top
    s += num(3) + bytes([OP_PICK]) + push(lmots.u16(i))    # Iq || u16(i)
    s += bytes([OP_CAT, OP_SWAP])                          # [.. a P tmp]
    for j in range(lmots.MAX_DIGIT):
        s += num(2) + bytes([OP_PICK]) + num(j) + bytes([OP_LESSTHANOREQUAL, OP_IF])
        # P || u8(j). OP_1..OP_14 push exactly the byte j; only 0 needs a
        # data push, since OP_0 pushes the empty string.
        s += bytes([OP_OVER]) + (num(j) if j else push(lmots.u8(0)))
        s += bytes([OP_CAT, OP_SWAP, OP_CAT, hash_op, OP_ENDIF])
    s += bytes([OP_TOALTSTACK, OP_2DROP])
    return bytes(s)


def _concat_from_alt(count):
    """Pop `count` items off the alt stack (they arrive right to left) and
    concatenate them in order as a balanced tree, so the bytes re-pushed grow
    as n log n rather than n^2."""
    s = bytearray()
    sizes = []
    for _ in range(count):
        s.append(OP_FROMALTSTACK)
        sizes.append(1)
        while len(sizes) >= 2 and sizes[-1] == sizes[-2]:
            s += bytes([OP_SWAP, OP_CAT])        # left || right
            sizes[-2:] = [sizes[-2] * 2]
    while len(sizes) > 1:
        s += bytes([OP_SWAP, OP_CAT])
        sizes[-2:] = [sizes[-2] + sizes[-1]]
    return bytes(s)


def _u32be():
    """main [.. n] -> [.. u32(n)] big-endian, for 0 <= n < 2^16. OpNum2Bin to
    two bytes then OpSubstr keeps one byte, so 0x80..0xff need no sign byte."""
    s = bytearray()
    s += bytes([OP_DUP]) + num(256) + bytes([OP_DIV]) + num(2) + bytes([OP_NUM2BIN])
    s += num(0) + num(1) + bytes([OP_SUBSTR])                  # [.. n hi]
    s += bytes([OP_SWAP]) + num(256) + bytes([OP_MOD]) + num(2) + bytes([OP_NUM2BIN])
    s += num(0) + num(1) + bytes([OP_SUBSTR, OP_CAT])          # [.. hi||lo]
    s += push(b"\x00\x00") + bytes([OP_SWAP, OP_CAT])
    return bytes(s)


def _lms_climb(height, hash_op):
    """main [.. P T Iq K'] -> [..]: leaf, `height` levels, compare with the
    root T, drop the path P. q is read back out of Iq = I || u32(q)."""
    s = bytearray()
    s += bytes([OP_OVER]) + num(16) + num(20) + bytes([OP_SUBSTR])       # u32(q)
    s += bytes([OP_DUP]) + num(0) + num(2) + bytes([OP_SUBSTR])
    s += push(b"\x00\x00") + bytes([OP_EQUALVERIFY])                     # q < 2^16
    s += bytes([OP_DUP]) + num(2) + num(3) + bytes([OP_SUBSTR])
    s += push(b"\x00") + bytes([OP_CAT]) + num(256) + bytes([OP_MUL])
    s += bytes([OP_SWAP]) + num(3) + num(4) + bytes([OP_SUBSTR])
    s += push(b"\x00") + bytes([OP_CAT, OP_ADD])                         # q
    s += bytes([OP_DUP]) + num(0) + num(1 << height) + bytes([OP_WITHIN, OP_VERIFY])
    s += num(1 << height) + bytes([OP_ADD, OP_SWAP])                     # [.. Iq r K']
    # leaf = H(I || u32(r) || 8282 || K')
    s += num(2) + bytes([OP_PICK]) + num(0) + num(16) + bytes([OP_SUBSTR])
    s += num(2) + bytes([OP_PICK]) + _u32be()
    s += bytes([OP_CAT]) + push(lmots.D_LEAF) + bytes([OP_CAT, OP_SWAP, OP_CAT, hash_op])
    for i in range(height):
        # [.. P T Iq r tmp]
        s += num(4) + bytes([OP_PICK]) + num(32 * i) + num(32 * i + 32) + bytes([OP_SUBSTR])
        s += num(2) + bytes([OP_PICK]) + num(2) + bytes([OP_MOD])
        s += bytes([OP_IF, OP_SWAP, OP_ENDIF, OP_CAT])                  # r odd: path || tmp
        s += num(2) + bytes([OP_PICK]) + num(0) + num(16) + bytes([OP_SUBSTR])
        s += num(2) + bytes([OP_PICK]) + num(2) + bytes([OP_DIV]) + _u32be()
        s += bytes([OP_CAT]) + push(lmots.D_INTR) + bytes([OP_CAT, OP_SWAP, OP_CAT, hash_op])
        s += bytes([OP_SWAP]) + num(2) + bytes([OP_DIV, OP_SWAP])        # r /= 2
    s += bytes([OP_NIP, OP_NIP, OP_EQUALVERIFY, OP_DROP])
    return bytes(s)


def signer_block(pol):
    """Verify one signer. main [.. y_66..y_0 C slot] (LMS: [.. P y_66..y_0
    C q slot]), alt [prev M] in; main [..], alt [slot M] out."""
    h = HASH_OP[pol.hash_name]
    s = bytearray()
    s += bytes([OP_FROMALTSTACK, OP_SWAP])                   # [.. C M slot]
    s += bytes([OP_DUP, OP_FROMALTSTACK, OP_1ADD]) + num(pol.n)
    s += bytes([OP_WITHIN, OP_VERIFY])                       # prev < slot < N
    s += bytes([OP_DUP, OP_TOALTSTACK])                      # alt [slot]
    s += num(SLOT_RECORD) + bytes([OP_MUL])                  # [.. C M off]
    s += push(pol.table) + bytes([OP_SWAP, OP_DUP]) + num(SLOT_RECORD)
    s += bytes([OP_ADD, OP_SUBSTR])                          # [.. C M rec]
    s += bytes([OP_DUP]) + num(0) + num(16) + bytes([OP_SUBSTR])          # I
    s += bytes([OP_SWAP]) + num(16) + num(SLOT_RECORD) + bytes([OP_SUBSTR])  # K / root
    if pol.height:
        s += bytes([OP_SWAP]) + num(3) + bytes([OP_ROLL, OP_CAT])           # I || u32(q)
    else:
        s += bytes([OP_SWAP]) + push(lmots.u32(lmots.Q_ONE_TIME)) + bytes([OP_CAT])
    # [.. C M K Iq]; Q = H(Iq || D_MESG || C || M)
    s += bytes([OP_DUP]) + push(lmots.D_MESG) + bytes([OP_CAT])
    s += num(4) + bytes([OP_ROLL, OP_CAT])                   # || C
    s += num(3) + bytes([OP_PICK, OP_CAT, h])                # || M, hash
    s += num(3) + bytes([OP_ROLL, OP_TOALTSTACK])            # alt [slot M]
    s += bytes([OP_SWAP]) + num(0)                           # [.. K Q Iq 0]
    for i in range(lmots.MSG_DIGITS):
        s += _message_digit(i) + _chain(i, h)
    s += num(lmots.MSG_DIGITS * lmots.MAX_DIGIT) + bytes([OP_SWAP, OP_SUB])  # 960 - sum
    for k in range(lmots.P - lmots.MSG_DIGITS):
        s += _checksum_digit(k) + _chain(lmots.MSG_DIGITS + k, h)
    s += bytes([OP_DROP, OP_NIP])                                # [.. K Iq]
    if pol.height:
        s += bytes([OP_DUP])                                     # keep Iq for the tree
    s += push(lmots.D_PBLC) + bytes([OP_CAT])                    # || 8080
    s += _concat_from_alt(lmots.P)
    s += bytes([OP_CAT, h])                                      # K'
    if pol.height:
        s += _lms_climb(pol.height, h)
    else:
        s += bytes([OP_EQUALVERIFY])
    return bytes(s)


def wots_path(pol):
    s = bytearray(pv.journal_reconstruction_fragment(pol.jp))   # M on top
    s += bytes([OP_1NEGATE, OP_TOALTSTACK, OP_TOALTSTACK])     # alt [-1 M]
    for _ in range(pol.k):
        s += signer_block(pol)
    return bytes(s)


def redeem_script(pol):
    s = bytearray([OP_IF])
    s += wots_path(pol)
    s.append(OP_ELSE)
    s += pv.path_b_fragment(pol.jp)
    s.append(OP_ENDIF)
    s.append(OP_1)
    return bytes(s)


def probe_redeem(pol, message):
    """TEST VEHICLE, never deploy: one signer block over a constant message
    instead of the journal digest, so a published test vector (which signs
    its own message) can be verified by the real engine."""
    s = bytearray(push(message))
    s += bytes([OP_1NEGATE, OP_TOALTSTACK, OP_TOALTSTACK])
    s += signer_block(pol)
    s.append(OP_1)
    return bytes(s)


def unlock_script(redeem, signers, selector=OP_1):
    """signers in verification order (increasing slot): [(slot, C, ys)], or
    [(slot, C, ys, q, path)] for an LMS policy. selector None for a probe."""
    s = bytearray()
    for entry in reversed(signers):
        slot, c, ys = entry[:3]
        if len(entry) == 5:
            s += push(b"".join(entry[4]))
        for y in reversed(ys):
            s += push(y)
        s += push(c)
        if len(entry) == 5:
            s += push(lmots.u32(entry[3]))
        s += num(slot)
    if selector is not None:
        s.append(selector)            # OP_1: the WOTS path
    s += push(redeem)
    return bytes(s)


def unlock_path_b(preimage, redeem):
    return pv.unlock_script_path_b(preimage, redeem)


# ----------------------------------------------- metered engine model
# Mirrors TxScriptEngine (v2.1.0) for the opcodes above, including the P2SH
# flow and the RuntimeResourceMeter charges. Used to predict the exact script
# units and peak stack depth before the real engine runs; the conformance
# test asserts the real engine agrees to the unit.

class ScriptError(Exception):
    pass


def sn_decode(b):
    if len(b) > 8:
        raise ScriptError("number longer than 8 bytes")
    if not b:
        return 0
    mag = int.from_bytes(b[:-1] + bytes([b[-1] & 0x7F]), "little")
    return -mag if b[-1] & 0x80 else mag


def sn_encode(v):
    if v == 0:
        return b""
    out = bytearray()
    m = abs(v)
    while m:
        out.append(m & 0xFF)
        m >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if v < 0 else 0x00)
    elif v < 0:
        out[-1] |= 0x80
    return bytes(out)


def as_bool(b):
    return any(b[:-1]) or (len(b) > 0 and (b[-1] & 0x7F) != 0)


class TxContext(object):
    """The one-input, two-output spend the vault scripts see."""

    def __init__(self, txid, outpoint_index, input_amount, outputs,
                 lock_time=0, sequence=0):
        self.txid = txid
        self.outpoint_index = outpoint_index
        self.input_amount = input_amount
        self.outputs = outputs        # [(spk_version, spk_script, amount)]
        self.lock_time = lock_time
        self.sequence = sequence


def _parse(script):
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if 0x01 <= op <= 0x4B:
            n = op
        elif op == 0x4C:
            n = script[i]
            i += 1
        elif op == 0x4D:
            n = struct.unpack_from("<H", script, i)[0]
            i += 2
        elif op == 0x4E:
            n = struct.unpack_from("<I", script, i)[0]
            i += 4
        else:
            yield op, None
            continue
        if i + n > len(script):
            raise ScriptError("truncated push")
        yield op, script[i:i + n]
        i += n


class Engine(object):
    def __init__(self, ctx, limit=None):
        self.ctx = ctx
        self.limit = limit
        self.main = []
        self.alt = []
        self.units = 0
        self.max_depth = 0

    def charge(self, n):
        self.units += n
        if self.limit is not None and self.units > self.limit:
            raise ScriptError("ExceededCommittedScriptUnits")

    def push(self, item, metered=True):
        if len(item) > MAX_SCRIPT:
            raise ScriptError("element too big")
        if metered:
            self.charge(len(item))
        self.main.append(bytes(item))

    def pop(self):
        if not self.main:
            raise ScriptError("empty stack")
        return self.main.pop()

    def pop_num(self):
        return sn_decode(self.pop())

    def execute(self, script, push_only=False):
        if len(script) > MAX_SCRIPT:
            raise ScriptError("script too big")
        cond = []
        ops = 0
        for op, data in _parse(script):
            is_push = op <= 0x60
            if push_only and not is_push:
                raise ScriptError("signature script not push only")
            if not is_push:
                ops += 1
                if ops > MAX_OPS:
                    raise ScriptError("too many operations")
            executing = all(c == 1 for c in cond)
            if op in (OP_IF, 0x64):
                if executing:
                    v = as_bool(self.pop())
                    cond.append(1 if v == (op == OP_IF) else 0)
                else:
                    cond.append(2)
            elif op == OP_ELSE:
                if not cond:
                    raise ScriptError("else without if")
                cond[-1] = {1: 0, 0: 1, 2: 2}[cond[-1]]
            elif op == OP_ENDIF:
                if not cond:
                    raise ScriptError("endif without if")
                cond.pop()
            elif executing:
                self._op(op, data)
            depth = len(self.main) + len(self.alt)
            self.max_depth = max(self.max_depth, depth)
            if depth > MAX_STACK:
                raise ScriptError("StackSizeExceeded %d" % depth)
        if cond:
            raise ScriptError("unbalanced conditional")
        self.alt = []

    def _op(self, op, data):
        if data is not None or op == OP_0:
            self.push(data or b"", metered=False)
        elif op == OP_1NEGATE:
            self.push(sn_encode(-1), metered=False)
        elif OP_1 <= op <= 0x60:
            self.push(sn_encode(op - OP_1 + 1), metered=False)
        elif op == OP_VERIFY:
            if not as_bool(self.pop()):
                raise ScriptError("verify failed")
        elif op == OP_TOALTSTACK:
            self.alt.append(self.pop())
        elif op == OP_FROMALTSTACK:
            if not self.alt:
                raise ScriptError("empty alt stack")
            self.main.append(self.alt.pop())
        elif op == OP_2DROP:
            self.pop()
            self.pop()
        elif op == OP_DROP:
            self.pop()
        elif op == OP_DUP:
            self._need(1)
            self.push(self.main[-1])
        elif op == OP_NIP:
            self._need(2)
            del self.main[-2]
        elif op == OP_OVER:
            self._need(2)
            self.push(self.main[-2])
        elif op == OP_PICK:
            n = self.pop_num()
            if not 0 <= n < len(self.main):
                raise ScriptError("pick out of range")
            self.push(self.main[-1 - n])
        elif op == OP_ROLL:
            n = self.pop_num()
            if not 0 <= n < len(self.main):
                raise ScriptError("roll out of range")
            self.main.append(self.main.pop(-1 - n))
        elif op == OP_SWAP:
            self._need(2)
            self.main[-1], self.main[-2] = self.main[-2], self.main[-1]
        elif op == OP_TUCK:
            self._need(2)
            top = self.main[-1]
            self.charge(len(top))
            self.main.insert(len(self.main) - 2, top)
        elif op == OP_CAT:
            b = self.pop()
            a = self.pop()
            self.push(a + b)
        elif op == OP_SUBSTR:
            end = self.pop_num()
            start = self.pop_num()
            data = self.pop()
            if start < 0 or end < start or end > len(data):
                raise ScriptError("bad substring")
            self.push(data[start:end])
        elif op == OP_SIZE:
            self._need(1)
            self.push(sn_encode(len(self.main[-1])))
        elif op in (OP_EQUAL, OP_EQUALVERIFY):
            b = self.pop()
            a = self.pop()
            if op == OP_EQUAL:
                self.push(b"\x01" if a == b else b"")
            elif a != b:
                raise ScriptError("equalverify failed")
        elif op in _ARITH:
            self._arith(op)
        elif op == OP_NUM2BIN:
            size = self.pop_num()
            if not 0 <= size <= 8:
                raise ScriptError("num2bin size")
            n = self.pop_num()
            mag = bytearray(abs(n).to_bytes(8, "little").rstrip(b"\x00"))
            if mag and mag[-1] & 0x80:
                mag.append(0)
            if len(mag) > size:
                raise ScriptError("num2bin: number too long")
            mag = mag.ljust(size, b"\x00")
            if n < 0:
                mag[-1] |= 0x80
            self.push(bytes(mag))
        elif op == OP_SHA256:
            d = self.pop()
            self.charge(len(d))
            self.push(hashlib.sha256(d).digest())
        elif op == OP_BLAKE2B:
            d = self.pop()
            self.charge(2 * len(d))
            self.push(hashlib.blake2b(d, digest_size=32).digest())
        elif op == OP_CHECKLOCKTIMEVERIFY:
            lt = self.pop()
            if len(lt) > 8:
                raise ScriptError("locktime too long")
            v = int.from_bytes(lt.ljust(8, b"\x00"), "little")
            if v > self.ctx.lock_time or self.ctx.sequence == (1 << 64) - 1:
                raise ScriptError("unsatisfied locktime")
        elif op in _INTROSPECT:
            self._introspect(op)
        else:
            raise ScriptError("opcode 0x%02x not modelled" % op)

    def _need(self, n):
        if len(self.main) < n:
            raise ScriptError("invalid stack operation")

    def _arith(self, op):
        if op == OP_1ADD:
            r = self.pop_num() + 1
        elif op == OP_WITHIN:
            u = self.pop_num()
            lo = self.pop_num()
            x = self.pop_num()
            r = int(lo <= x < u)
        else:
            b = self.pop_num()
            a = self.pop_num()
            if op in (OP_DIV, OP_MOD) and b == 0:
                raise ScriptError("division by zero")
            if op == OP_ADD:
                r = a + b
            elif op == OP_SUB:
                r = a - b
            elif op == OP_MUL:
                r = a * b
            elif op == OP_DIV:
                r = abs(a) // abs(b) * (1 if (a >= 0) == (b >= 0) else -1)
            elif op == OP_MOD:
                r = abs(a) % abs(b) * (1 if a >= 0 else -1)
            else:
                r = int(a <= b)
        self.push(sn_encode(r))

    def _introspect(self, op):
        ctx = self.ctx
        if op == pv.OP_TX_OUTPUT_COUNT:
            self.push(sn_encode(len(ctx.outputs)))
        elif op == pv.OP_TX_INPUT_INDEX:
            self.push(sn_encode(0))
        else:
            idx = self.pop_num()
            if op == pv.OP_OUTPOINT_TXID:
                self._input(idx)
                self.push(ctx.txid)
            elif op == pv.OP_OUTPOINT_INDEX:
                self._input(idx)
                self.push(sn_encode(ctx.outpoint_index))
            elif op == pv.OP_TX_INPUT_AMOUNT:
                self._input(idx)
                self.push(sn_encode(ctx.input_amount))
            else:
                if not 0 <= idx < len(ctx.outputs):
                    raise ScriptError("output index out of range")
                ver, script, amount = ctx.outputs[idx]
                if op == pv.OP_TX_OUTPUT_SPK:
                    self.push(pv.spk_to_bytes(ver, script))
                else:
                    self.push(sn_encode(amount))

    @staticmethod
    def _input(idx):
        if idx != 0:
            raise ScriptError("input index out of range")


_ARITH = {OP_1ADD, OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD, OP_LESSTHANOREQUAL, OP_WITHIN}
_INTROSPECT = {pv.OP_TX_OUTPUT_COUNT, pv.OP_TX_INPUT_INDEX, pv.OP_OUTPOINT_TXID,
               pv.OP_OUTPOINT_INDEX, pv.OP_TX_INPUT_AMOUNT, pv.OP_TX_OUTPUT_SPK,
               pv.OP_TX_OUTPUT_AMOUNT}


def run_p2sh(ctx, redeem, unlock, limit=None):
    """Execute a P2SH spend the way TxScriptEngine::execute does: signature
    script (push only), the P2SH script public key, then the redeem script on
    the saved stack, then the clean-stack rule. Returns the engine (units,
    max_depth) or raises ScriptError."""
    spk, _ = pv.p2sh_script_public_key(redeem)
    e = Engine(ctx, limit)
    e.execute(unlock, push_only=True)
    saved = list(e.main)
    e.execute(spk)
    if not as_bool(e.pop()):
        raise ScriptError("p2sh hash mismatch")
    e.main = saved
    e.execute(e.pop())
    if len(e.main) != 1:
        raise ScriptError("clean stack: %d items" % len(e.main))
    if not as_bool(e.main[0]):
        raise ScriptError("eval false")
    return e


# ------------------------------------------------- budget and mass model
SCRIPT_UNITS_PER_BUDGET_UNIT = pv.GRAMS_PER_COMPUTE_BUDGET_UNIT * pv.SCRIPT_UNITS_PER_GRAM


def covering_budget(units):
    """ComputeBudget::checked_covering_script_units: the smallest declared
    budget whose allowance (budget * 10,000 + 9,999 free) covers `units`."""
    charged = max(0, units - pv.FREE_SCRIPT_UNITS_PER_INPUT)
    return -(-charged // SCRIPT_UNITS_PER_BUDGET_UNIT)
