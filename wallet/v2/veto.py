#!/usr/bin/env python3
"""v2 per-staging veto secrets, committed by the vault policy (WC-RT-67).

Before this, every staging of a vault carried the same veto hashes, so one
veto published preimages that let anyone veto every later staging; and the
guest took the veto set and the cold script as declared inputs, so whoever
held K signing keys could unvault into a staging script with a veto set and
a cold script of their own, and the real vetoers could do nothing during the
delay that exists to stop them.

Now each vetoer i holds a seed s_i and, for staging index k:

    x_{i,k} = SHA256("pqvault-veto-v1" || table_id || s_i || u16_be(k))
    V_{i,k} = SHA256(x_{i,k})                  the hash in the staging script

table_id is 32 random bytes the policy commits, so a seed reused in another
vault, or after a re-pin, yields unrelated secrets (red team S-7).

At vault creation the N columns of V become a table of TABLE_SIZE rows, one
leaf per row, and the root goes into the policy hash next to veto N, veto M,
the table id, the cold script and the fee caps (binding.policy_hash_v3). The guest
verifies the row a staging uses against that root, so a receipt attests a
staging whose veto hashes came from the real vetoers, at the index the
proposal names. A revealed x_{i,k} says nothing about any other row.

    leaf_k = SHA256(0x00 || u16_be(k) || V_{0,k} || ... || V_{N-1,k})
    node   = SHA256(0x01 || left || right)

Seeds never leave their vetoer in production: each vetoer publishes its
column of V once, and before funding every vetoer and keyholder recomputes the
root from all columns and checks its own column in every row
(rows_from_columns, root, check_column), because whoever assembles the table could
otherwise slip their own hashes into a row (red team S-4). The TN10 descriptor
holds the seeds, as it already holds every secret, for rehearsal only.

Copyright (c) 2026 KiiLabs.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet.pqvault import sha256  # noqa: E402

TABLE_DEPTH = 10
TABLE_SIZE = 1 << TABLE_DEPTH          # stagings per vault before a re-pin
MAX_VETOERS = 16
_TAG = b"pqvault-veto-v1"


def _index(k):
    if not 0 <= k < TABLE_SIZE:
        raise ValueError("veto index %d outside 0..%d" % (k, TABLE_SIZE - 1))
    return k.to_bytes(2, "big")


def veto_secret(seed, table_id, k):
    """x_{i,k}: what vetoer i reveals to veto staging k."""
    if len(seed) != 32 or len(table_id) != 32:
        raise ValueError("veto seed and table id are 32 bytes")
    return sha256(_TAG + table_id + seed + _index(k))


def veto_hash(seed, table_id, k):
    return sha256(veto_secret(seed, table_id, k))


def column(seed, table_id):
    """What vetoer i publishes: its veto hash for every row."""
    return [veto_hash(seed, table_id, k) for k in range(TABLE_SIZE)]


def leaf(k, hashes):
    if not 1 <= len(hashes) <= MAX_VETOERS or any(len(h) != 32 for h in hashes):
        raise ValueError("a row holds 1..%d 32-byte veto hashes" % MAX_VETOERS)
    return sha256(b"\x00" + _index(k) + b"".join(hashes))


def node(left, right):
    return sha256(b"\x01" + left + right)


def rows_from_columns(columns):
    """The table from the vetoers' published columns. A repeated hash in a
    row would let one secret fill two slots, so it is refused."""
    if not 1 <= len(columns) <= MAX_VETOERS or any(len(c) != TABLE_SIZE for c in columns):
        raise ValueError("need 1..%d columns of %d hashes" % (MAX_VETOERS, TABLE_SIZE))
    rows = [list(r) for r in zip(*columns)]
    if any(len(set(r)) != len(r) for r in rows):
        raise ValueError("a veto row repeats a hash; every vetoer needs its own seed")
    return rows


def rows_from_seeds(seeds, table_id):
    """The full table: TABLE_SIZE rows of N veto hashes."""
    return rows_from_columns([column(s, table_id) for s in seeds])


def check_column(rows, i, seed, table_id):
    """Vetoer i's check before funding: its own hash sits in slot i of every
    row. Anything else means the table was assembled with someone else's."""
    return all(row[i] == veto_hash(seed, table_id, k) for k, row in enumerate(rows))


def find_row(redeem, seed, table_id):
    """Which row a staging script uses, found by a vetoer from its own seed
    and the redeem the unvault published. None if its hash is not there."""
    for k in range(TABLE_SIZE):
        if veto_hash(seed, table_id, k) in redeem:
            return k
    return None


def _levels(rows):
    level = [leaf(k, row) for k, row in enumerate(rows)]
    if len(level) != TABLE_SIZE:
        raise ValueError("the table has exactly %d rows" % TABLE_SIZE)
    levels = [level]
    while len(level) > 1:
        level = [node(level[j], level[j + 1]) for j in range(0, len(level), 2)]
        levels.append(level)
    return levels


def root(rows):
    return _levels(rows)[-1][0]


def path(rows, k):
    """The TABLE_DEPTH sibling hashes from leaf k up to the root."""
    _index(k)
    levels, out, j = _levels(rows), [], k
    for level in levels[:-1]:
        out.append(level[j ^ 1])
        j >>= 1
    return out


def verify(k, hashes, sibs, want_root):
    """True when row k with these veto hashes sits under want_root."""
    if len(sibs) != TABLE_DEPTH or any(len(x) != 32 for x in sibs):
        return False
    h = leaf(k, hashes)
    for level, sib in enumerate(sibs):
        h = node(sib, h) if (k >> level) & 1 else node(h, sib)
    return h == want_root
