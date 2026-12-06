#!/usr/bin/env python3
"""wallet.slh.engine: a metered model of the rusty-kaspa v2.1.0 script engine,
exact for the opcodes the SLH-DSA vault scripts use.

Ported from spikes/wots/wots_script.py (the Engine, run_p2sh and budget
helpers, unchanged) and spikes/slhdsa/slh_script.py (OpRot). Added for the
product redeem: OpTxInputCount, OpNumEqualVerify, OpGreaterThanOrEqual, and a
transaction context that can carry more than one input, so the one-input rule
can be exercised. Every count it produces is MODELLED; the engine conformance
suite (wallet/conformance/slh_vault_conformance.rs) checks it against the real
engine to the unit.

The spend builder uses it to declare the exact compute budget of a spend: the
units an SLH-DSA verification costs depend on the signature's digits.

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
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
OP_ROT = 0x7B
OP_NUMEQUALVERIFY = pv.OP_NUMEQUALVERIFY
OP_GREATERTHANOREQUAL = pv.OP_GREATERTHANOREQUAL
OP_TX_INPUT_COUNT = pv.OP_TX_INPUT_COUNT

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



# Lock times below this are DAA scores, at or above it milliseconds (consensus).
LOCK_TIME_THRESHOLD = 500_000_000_000

class _JournalParams(object):
    """The four fields pqvault's journal and Path B fragments read."""

    def __init__(self, scheme, pk_hash, recovery_hash, recovery_lock_time):
        self.scheme = scheme
        self.pk_hash = pk_hash
        self.recovery_hash = recovery_hash
        self.recovery_lock_time = recovery_lock_time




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
                 lock_time=0, sequence=0, n_inputs=1):
        self.n_inputs = n_inputs      # input 0 is the vault; others only count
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
        elif op == OP_ROT:
            self._need(3)
            self.main.append(self.main.pop(-3))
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
            if (v < LOCK_TIME_THRESHOLD) != (self.ctx.lock_time < LOCK_TIME_THRESHOLD):
                raise ScriptError("unsatisfied locktime: DAA score against time")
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
        elif op == OP_NUMEQUALVERIFY:
            b = self.pop_num()
            a = self.pop_num()
            if a != b:
                raise ScriptError("numequalverify failed")
            return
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
            elif op == OP_GREATERTHANOREQUAL:
                r = int(a >= b)
            else:
                r = int(a <= b)
        self.push(sn_encode(r))

    def _introspect(self, op):
        ctx = self.ctx
        if op == pv.OP_TX_OUTPUT_COUNT:
            self.push(sn_encode(len(ctx.outputs)))
        elif op == OP_TX_INPUT_COUNT:
            self.push(sn_encode(ctx.n_inputs))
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


_ARITH = {OP_1ADD, OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD, OP_LESSTHANOREQUAL, OP_WITHIN,
          OP_NUMEQUALVERIFY, OP_GREATERTHANOREQUAL}
_INTROSPECT = {pv.OP_TX_OUTPUT_COUNT, OP_TX_INPUT_COUNT, pv.OP_TX_INPUT_INDEX, pv.OP_OUTPOINT_TXID,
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
