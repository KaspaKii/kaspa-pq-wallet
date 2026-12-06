#!/usr/bin/env python3
"""wallet.slh.fips205: reference SLH-DSA (FIPS 205) for SLH-DSA-SHA2-128s and
-128f, the SHA2 category-1 sets. SLH-DSA-SHA2-128s is NIST security category 1.

Ported unchanged from spikes/slhdsa/slhdsa.py, where it agrees with all 56
NIST ACVP sigVer cases for SHA2-128s and SHA2-128f (MEASURED, spike section
1); wallet/test_slh_vault.py re-checks the stored vectors. Added here: a
SigningKey can be rebuilt from its three secret seeds (FIPS 205 algorithm 18,
slh_keygen_internal), so the offline signer can keep one key on disk.

NOT CONSTANT-TIME AND NOT REVIEWED. The offline signer uses it for
testnet-10 only; a value-bearing signer is an external FIPS 205
implementation (docs/SLH-DSA-VAULT.md section 4).

Categories 3 and 5 use SHA-512 for H_msg, H and T_l, which Kaspa script
cannot compute, so they are not implemented (wallet/slh/params.py).

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import hmac
import os


class Params(object):
    def __init__(self, name, n, h, d, hp, a, k, lg_w, m):
        self.name, self.n, self.h, self.d, self.hp = name, n, h, d, hp
        self.a, self.k, self.lg_w, self.m = a, k, lg_w, m
        self.w = 1 << lg_w
        self.len1 = 8 * n // lg_w
        self.len2 = ((self.len1 * (self.w - 1)).bit_length() - 1) // lg_w + 1
        self.len = self.len1 + self.len2
        self.sig_bytes = (1 + k * (1 + a) + h + d * self.len) * n
        self.md_bytes = (k * a + 7) // 8
        self.tree_bytes = (h - h // d + 7) // 8
        self.leaf_bytes = (h // d + 7) // 8
        assert hp * d == h and m == self.md_bytes + self.tree_bytes + self.leaf_bytes


SHA2_128S = Params("SLH-DSA-SHA2-128s", 16, 63, 7, 9, 12, 14, 4, 30)
SHA2_128F = Params("SLH-DSA-SHA2-128f", 16, 66, 22, 3, 6, 33, 4, 34)
PARAMS = {p.name: p for p in (SHA2_128S, SHA2_128F)}

# ADRS types, FIPS 205 section 4.2.
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class Adrs(object):
    """The 32-byte address, and its 22-byte SHA2 compression (section 11.2):
    layer (1) || tree (8) || type (1) || the last 12 bytes."""

    def __init__(self, raw=None):
        self.b = bytearray(raw if raw is not None else 32)

    def copy(self):
        return Adrs(self.b)

    def set_layer(self, x):
        self.b[0:4] = x.to_bytes(4, "big")

    def set_tree(self, x):
        self.b[4:16] = x.to_bytes(12, "big")

    def set_type_and_clear(self, y):
        self.b[16:20] = y.to_bytes(4, "big")
        self.b[20:32] = bytes(12)

    def set_keypair(self, i):
        self.b[20:24] = i.to_bytes(4, "big")

    def set_chain(self, i):
        self.b[24:28] = i.to_bytes(4, "big")

    set_tree_height = set_chain

    def set_hash(self, i):
        self.b[28:32] = i.to_bytes(4, "big")

    set_tree_index = set_hash

    def keypair(self):
        return int.from_bytes(self.b[20:24], "big")

    def tree_index(self):
        return int.from_bytes(self.b[28:32], "big")

    def compressed(self):
        b = self.b
        return bytes(b[3:4] + b[8:16] + b[19:20] + b[20:32])


def base_2b(x, b, out_len):
    """FIPS 205 algorithm 4: out_len base-2^b digits, most significant first."""
    i = bits = total = 0
    out = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


def mgf1_sha256(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def h_msg(p, r, pk_seed, pk_root, m):
    """Section 11.2.1: MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed ||
    PK.root || M), m)."""
    inner = hashlib.sha256(r + pk_seed + pk_root + m).digest()
    return mgf1_sha256(r + pk_seed + inner, p.m)


def prf_msg(p, sk_prf, opt_rand, m):
    return hmac.new(sk_prf, opt_rand + m, hashlib.sha256).digest()[:p.n]


class Hasher(object):
    """F, H, T_l and PRF for one PK.seed. All four are
    Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || input)), so the
    first block is hashed once and its state copied (the standard midstate
    optimisation: the same function, computed faster)."""

    def __init__(self, p, pk_seed):
        self.p = p
        self.st = hashlib.sha256(pk_seed + bytes(64 - p.n))

    def t(self, adrs, data):
        h = self.st.copy()
        h.update(adrs.compressed() + data)
        return h.digest()[:self.p.n]

    def raw(self, adrsc, data):
        h = self.st.copy()
        h.update(adrsc + data)
        return h.digest()[:self.p.n]


# ------------------------------------------------------------- WOTS+

def chain(hs, x, i, s, adrs):
    """Algorithm 5. adrs carries the chain address; steps i .. i+s-1."""
    if s == 0:
        return x
    pre = adrs.compressed()[:21]          # everything before the hash address's last byte
    tmp = x
    for j in range(i, i + s):
        tmp = hs.raw(pre + bytes([j]), tmp)
    return tmp


def wots_digits(p, m):
    msg = base_2b(m, p.lg_w, p.len1)
    csum = sum(p.w - 1 - x for x in msg)
    csum <<= (8 - (p.len2 * p.lg_w) % 8) % 8
    return msg + base_2b(csum.to_bytes((p.len2 * p.lg_w + 7) // 8, "big"), p.lg_w, p.len2)


def _wots_sk(hs, sk_seed, adrs, i):
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_keypair(adrs.keypair())
    sk_adrs.set_chain(i)
    return hs.t(sk_adrs, sk_seed)


def _wots_pk_adrs(adrs):
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_keypair(adrs.keypair())
    return pk_adrs


def wots_pkgen(hs, sk_seed, adrs):
    """Algorithm 6."""
    p = hs.p
    tmp = []
    for i in range(p.len):
        sk = _wots_sk(hs, sk_seed, adrs, i)
        adrs.set_chain(i)
        tmp.append(chain(hs, sk, 0, p.w - 1, adrs))
    return hs.t(_wots_pk_adrs(adrs), b"".join(tmp))


def wots_sign(hs, m, sk_seed, adrs):
    """Algorithm 7."""
    sig = []
    for i, a in enumerate(wots_digits(hs.p, m)):
        sk = _wots_sk(hs, sk_seed, adrs, i)
        adrs.set_chain(i)
        sig.append(chain(hs, sk, 0, a, adrs))
    return sig


def wots_pk_from_sig(hs, sig, m, adrs):
    """Algorithm 8."""
    p = hs.p
    tmp = []
    for i, a in enumerate(wots_digits(p, m)):
        adrs.set_chain(i)
        tmp.append(chain(hs, sig[i], a, p.w - 1 - a, adrs))
    return hs.t(_wots_pk_adrs(adrs), b"".join(tmp))


# ------------------------------------------------------------- XMSS

def xmss_tree(hs, sk_seed, adrs):
    """Every node of one XMSS tree, levels[z][i] (algorithm 9 done bottom-up
    once rather than recursively per authentication node)."""
    p = hs.p
    leaves = []
    for i in range(1 << p.hp):
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_keypair(i)
        leaves.append(wots_pkgen(hs, sk_seed, adrs))
    levels = [leaves]
    for z in range(1, p.hp + 1):
        prev, cur = levels[-1], []
        for i in range(len(prev) // 2):
            adrs.set_type_and_clear(TREE)
            adrs.set_tree_height(z)
            adrs.set_tree_index(i)
            cur.append(hs.t(adrs, prev[2 * i] + prev[2 * i + 1]))
        levels.append(cur)
    return levels


def xmss_sign(hs, m, sk_seed, idx, adrs):
    """Algorithm 10. Returns (WOTS signature list, AUTH list)."""
    levels = xmss_tree(hs, sk_seed, adrs)
    auth = [levels[j][(idx >> j) ^ 1] for j in range(hs.p.hp)]
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_keypair(idx)
    return wots_sign(hs, m, sk_seed, adrs), auth


def xmss_pk_from_sig(hs, idx, sig, auth, m, adrs):
    """Algorithm 11."""
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_keypair(idx)
    node = wots_pk_from_sig(hs, sig, m, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_index(idx)
    for k in range(hs.p.hp):
        adrs.set_tree_height(k + 1)
        if (idx >> k) & 1 == 0:
            adrs.set_tree_index(adrs.tree_index() // 2)
            node = hs.t(adrs, node + auth[k])
        else:
            adrs.set_tree_index((adrs.tree_index() - 1) // 2)
            node = hs.t(adrs, auth[k] + node)
    return node


# ------------------------------------------------------------- FORS

def _fors_sk(hs, sk_seed, adrs, idx):
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.set_keypair(adrs.keypair())
    sk_adrs.set_tree_index(idx)
    return hs.t(sk_adrs, sk_seed)


def fors_sign(hs, md, sk_seed, adrs):
    """Algorithm 16, each tree built bottom-up once (algorithm 15).
    Returns [(sk, AUTH list)] for the k trees."""
    p = hs.p
    out = []
    for i, idx in enumerate(base_2b(md, p.a, p.k)):
        base = i << p.a
        level = []
        for leaf in range(1 << p.a):
            sk = _fors_sk(hs, sk_seed, adrs, base + leaf)
            adrs.set_tree_height(0)
            adrs.set_tree_index(base + leaf)
            level.append(hs.t(adrs, sk))
        auth = []
        for z in range(p.a):
            auth.append(level[(idx >> z) ^ 1])
            nxt = []
            for j in range(len(level) // 2):
                adrs.set_tree_height(z + 1)
                adrs.set_tree_index((base >> (z + 1)) + j)
                nxt.append(hs.t(adrs, level[2 * j] + level[2 * j + 1]))
            level = nxt
        out.append((_fors_sk(hs, sk_seed, adrs, base + idx), auth))
    return out


def fors_pk_from_sig(hs, sig_fors, md, adrs):
    """Algorithm 17."""
    p = hs.p
    roots = []
    for i, idx in enumerate(base_2b(md, p.a, p.k)):
        sk, auth = sig_fors[i]
        adrs.set_tree_height(0)
        adrs.set_tree_index((i << p.a) + idx)
        node = hs.t(adrs, sk)
        for j in range(p.a):
            adrs.set_tree_height(j + 1)
            if (idx >> j) & 1 == 0:
                adrs.set_tree_index(adrs.tree_index() // 2)
                node = hs.t(adrs, node + auth[j])
            else:
                adrs.set_tree_index((adrs.tree_index() - 1) // 2)
                node = hs.t(adrs, auth[j] + node)
        roots.append(node)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.set_keypair(adrs.keypair())
    return hs.t(pk_adrs, b"".join(roots))


# ------------------------------------------------------------- SLH-DSA

def split_digest(p, digest):
    """Section 9.2 / 9.3: md, idx_tree, idx_leaf."""
    md = digest[:p.md_bytes]
    t = digest[p.md_bytes:p.md_bytes + p.tree_bytes]
    l = digest[p.md_bytes + p.tree_bytes:p.m]
    idx_tree = int.from_bytes(t, "big") % (1 << (p.h - p.h // p.d))
    idx_leaf = int.from_bytes(l, "big") % (1 << (p.h // p.d))
    return md, idx_tree, idx_leaf


class Signature(object):
    """A parsed signature: R, [(sk, auth[a])] x k, [(wots[len], auth[hp])] x d."""

    def __init__(self, p, r, fors, ht):
        self.p, self.r, self.fors, self.ht = p, r, fors, ht

    def to_bytes(self):
        out = bytearray(self.r)
        for sk, auth in self.fors:
            out += sk + b"".join(auth)
        for sig, auth in self.ht:
            out += b"".join(sig) + b"".join(auth)
        return bytes(out)

    @classmethod
    def from_bytes(cls, p, b):
        if len(b) != p.sig_bytes:
            raise ValueError("signature is %d bytes, %s needs %d" % (len(b), p.name, p.sig_bytes))
        n = p.n
        vals = [b[i:i + n] for i in range(0, len(b), n)]
        r, pos = vals[0], 1
        fors = []
        for _ in range(p.k):
            fors.append((vals[pos], vals[pos + 1:pos + 1 + p.a]))
            pos += 1 + p.a
        ht = []
        for _ in range(p.d):
            ht.append((vals[pos:pos + p.len], vals[pos + p.len:pos + p.len + p.hp]))
            pos += p.len + p.hp
        return cls(p, r, fors, ht)


def root_from_sig(p, m, sig_bytes, pk):
    """The hypertree root algorithm 20 computes from a signature, before it
    is compared with PK.root. Defined for any signature of the right length,
    valid or not (a differential test target for the script)."""
    sig = Signature.from_bytes(p, sig_bytes)
    pk_seed, pk_root = pk[:p.n], pk[p.n:]
    hs = Hasher(p, pk_seed)
    md, idx_tree, idx_leaf = split_digest(p, h_msg(p, sig.r, pk_seed, pk_root, m))
    adrs = Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_keypair(idx_leaf)
    node = fors_pk_from_sig(hs, sig.fors, md, adrs)
    # Algorithm 13, ht_verify.
    adrs = Adrs()
    for j in range(p.d):
        if j:
            idx_leaf = idx_tree % (1 << p.hp)
            idx_tree >>= p.hp
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        wsig, auth = sig.ht[j]
        node = xmss_pk_from_sig(hs, idx_leaf, wsig, auth, node, adrs)
    return node


def verify_internal(p, m, sig_bytes, pk):
    """Algorithm 20, slh_verify_internal."""
    if len(sig_bytes) != p.sig_bytes or len(pk) != 2 * p.n:
        return False
    return root_from_sig(p, m, sig_bytes, pk) == pk[p.n:]


def pure_message(m, ctx=b""):
    """Algorithms 22 and 24: M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M."""
    if len(ctx) > 255:
        raise ValueError("context longer than 255 bytes")
    return bytes([0, len(ctx)]) + ctx + m


def verify(p, m, sig_bytes, pk, ctx=b""):
    """Algorithm 24, slh_verify (pure)."""
    if len(ctx) > 255:
        return False
    return verify_internal(p, pure_message(m, ctx), sig_bytes, pk)


class SigningKey(object):
    """One throwaway SLH-DSA key, in memory only (algorithms 18, 19, 22)."""

    def __init__(self, p=SHA2_128S, sk_seed=None, sk_prf=None, pk_seed=None):
        """Fresh seeds from os.urandom, or all three given (algorithm 18)."""
        self.p = p
        given = [x is not None for x in (sk_seed, sk_prf, pk_seed)]
        if any(given) and not all(given):
            raise ValueError("give all three seeds or none")
        if all(given) and not all(len(x) == p.n for x in (sk_seed, sk_prf, pk_seed)):
            raise ValueError("each seed is %d bytes" % p.n)
        self._sk_seed = sk_seed if all(given) else os.urandom(p.n)
        self._sk_prf = sk_prf if all(given) else os.urandom(p.n)
        self.pk_seed = pk_seed if all(given) else os.urandom(p.n)
        self.hs = Hasher(p, self.pk_seed)
        adrs = Adrs()
        adrs.set_layer(p.d - 1)
        self.pk_root = xmss_tree(self.hs, self._sk_seed, adrs)[p.hp][0]
        self.pk = self.pk_seed + self.pk_root
        self.signed = 0

    def sign_internal(self, m, addrnd=None):
        p, hs = self.p, self.hs
        if self._sk_seed is None:
            raise RuntimeError("secrets dropped")
        opt_rand = self.pk_seed if addrnd is None else addrnd
        r = prf_msg(p, self._sk_prf, opt_rand, m)
        md, idx_tree, idx_leaf = split_digest(p, h_msg(p, r, self.pk_seed, self.pk_root, m))
        adrs = Adrs()
        adrs.set_tree(idx_tree)
        adrs.set_type_and_clear(FORS_TREE)
        adrs.set_keypair(idx_leaf)
        fors = fors_sign(hs, md, self._sk_seed, adrs)
        node = fors_pk_from_sig(hs, fors, md, adrs)
        ht = []
        adrs = Adrs()
        for j in range(p.d):
            if j:
                idx_leaf = idx_tree % (1 << p.hp)
                idx_tree >>= p.hp
            adrs.set_layer(j)
            adrs.set_tree(idx_tree)
            wsig, auth = xmss_sign(hs, node, self._sk_seed, idx_leaf, adrs)
            ht.append((wsig, auth))
            if j < p.d - 1:
                node = xmss_pk_from_sig(hs, idx_leaf, wsig, auth, node, adrs)
        self.signed += 1
        return Signature(p, r, fors, ht).to_bytes()

    def sign(self, m, ctx=b"", hedged=True):
        """Algorithm 22 (pure). hedged draws addrnd from os.urandom;
        otherwise the deterministic variant (opt_rand = PK.seed)."""
        addrnd = os.urandom(self.p.n) if hedged else None
        return self.sign_internal(pure_message(m, ctx), addrnd)

    def secret_bytes(self):
        """SK.seed || SK.prf || PK.seed || PK.root (FIPS 205 figure 16), for
        the offline signer's key file only."""
        if self._sk_seed is None:
            raise RuntimeError("secrets dropped")
        return self._sk_seed + self._sk_prf + self.pk_seed + self.pk_root

    @classmethod
    def from_secret_bytes(cls, p, b):
        """Rebuild a key from secret_bytes() and check PK.root recomputes."""
        if len(b) != 4 * p.n:
            raise ValueError("an SLH-DSA private key is %d bytes" % (4 * p.n))
        n = p.n
        k = cls(p, b[:n], b[n:2 * n], b[2 * n:3 * n])
        if k.pk_root != b[3 * n:]:
            raise ValueError("PK.root does not match the seeds: corrupt key file")
        return k

    def drop_secrets(self):
        self._sk_seed = self._sk_prf = None
