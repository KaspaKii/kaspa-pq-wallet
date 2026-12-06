#!/usr/bin/env python3
"""Kaspa address encoding (P2PK / P2SH), stdlib only.

Our own reimplementation of Kaspa's bech32m-style address codec
(charset, polymod generator, and 5/8-bit conversion as defined by the
canonical rusty-kaspa crypto/addresses crate). Verified against the
canonical rusty-kaspa test vectors in test_kaspa_address.py.

Provenance: PROVENANCE.md.

Copyright (c) 2026 KiiLabs.
"""

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
REV = {c: i for i, c in enumerate(CHARSET)}

PREFIXES = {"mainnet": "kaspa", "testnet": "kaspatest",
            "simnet": "kaspasim", "devnet": "kaspadev"}

VERSION_P2PK = 0x00
VERSION_P2PK_ECDSA = 0x01
VERSION_P2SH = 0x08

_GEN = [0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470]


def _polymod(values):
    c = 1
    for d in values:
        c0 = c >> 35
        c = ((c & 0x07ffffffff) << 5) ^ d
        for i in range(5):
            if c0 & (1 << i):
                c ^= _GEN[i]
    return c ^ 1


def _checksum(prefix, payload5):
    pre = [b & 0x1f for b in prefix.encode()]
    return _polymod(pre + [0] + list(payload5) + [0] * 8)


def _conv8to5(data):
    out = []
    buff = 0
    bits = 0
    for c in data:
        buff = (buff << 8) | c
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((buff >> bits) & 0x1f)
    if bits:
        out.append((buff << (5 - bits)) & 0x1f)
    return out


def _conv5to8(data):
    out = []
    buff = 0
    bits = 0
    for c in data:
        buff = (buff << 5) | c
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((buff >> bits) & 0xff)
    return out


def encode_address(payload32, version, network="testnet"):
    if len(payload32) != 32:
        raise ValueError("payload must be 32 bytes")
    prefix = PREFIXES[network]
    data8 = bytes([version]) + payload32
    payload5 = _conv8to5(data8)
    cs = _checksum(prefix, payload5)
    cs5 = _conv8to5(cs.to_bytes(8, "big")[3:])
    body = "".join(CHARSET[v] for v in payload5) + "".join(CHARSET[v] for v in cs5)
    return "%s:%s" % (prefix, body)


def encode_p2sh_address(script_hash32, network="testnet"):
    return encode_address(script_hash32, VERSION_P2SH, network)


def encode_p2pk_address(pubkey32, network="testnet"):
    return encode_address(pubkey32, VERSION_P2PK, network)


def decode_address(addr):
    """Return (version, 32-byte payload). Verifies the checksum."""
    prefix, _, data = addr.partition(":")
    if prefix not in PREFIXES.values() or not data:
        raise ValueError("unknown or empty address")
    values5 = []
    for ch in data:
        if ch not in REV:
            raise ValueError("invalid character %r" % ch)
        values5.append(REV[ch])
    if len(values5) < 9:
        raise ValueError("address too short")
    payload5, checksum5 = values5[:-8], values5[-8:]
    computed = _checksum(prefix, payload5)
    cs8 = _conv5to8(checksum5)
    buf = bytearray(8)
    n = min(len(cs8), 5)
    buf[3:3 + n] = bytes(cs8[:n])
    expected = int.from_bytes(bytes(buf), "big")
    if computed != expected:
        raise ValueError("checksum mismatch")
    payload8 = _conv5to8(payload5)
    if len(payload8) != 33:
        raise ValueError("payload is %d bytes, not 33" % len(payload8))
    # Only the canonical spelling decodes: extra payload bytes or non-zero pad
    # bits would let a look-alike string pay a different script (SLH review F2).
    net = [k for k, v in PREFIXES.items() if v == prefix][0]
    if encode_address(bytes(payload8[1:33]), payload8[0], net) != addr:
        raise ValueError("not the canonical spelling of its own payload")
    return payload8[0], bytes(payload8[1:33])


def address_to_script_pubkey(addr):
    """Return (spk_version, script_bytes) for a Kaspa address.
      P2PK (v0x00): OP_DATA_32 <pubkey> OP_CHECKSIG      (0x20 .. 0xac)
      P2SH (v0x08): OP_BLAKE2B OP_DATA_32 <hash> OP_EQUAL (0xaa 0x20 .. 0x87)
    spk_version is the ScriptPublicKey version (0), not the address version."""
    version, payload = decode_address(addr)
    if version == VERSION_P2PK:
        return 0, bytes([0x20]) + payload + bytes([0xac])
    if version == VERSION_P2SH:
        return 0, bytes([0xaa, 0x20]) + payload + bytes([0x87])
    raise ValueError("unsupported address version %#x" % version)
