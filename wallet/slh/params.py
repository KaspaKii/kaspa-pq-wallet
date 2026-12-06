#!/usr/bin/env python3
"""wallet.slh.params: the SLH-DSA parameter sets the vault knows, and which of
them Kaspa script can verify.

Pluggable by design: everything else in wallet/slh takes a ParamSet, so a set
drops in by adding a row here, its hash functions in fips205.py and its
known-answer vectors. Today only SLH-DSA-SHA2-128s (NIST security category 1)
can be verified in script. The category 3 and 5 SHA2 sets use SHA-512 for
H_msg, H and T_l (FIPS 205 section 11.2.2, ASSERTED), and v2.1.0 script has
SHA-256, Blake2b and Blake3 opcodes only (source), so their rows carry the
reason instead of a verifier. Their sizes are modelled in section 7 of
docs/SLH-DSA-VAULT.md.

Copyright (c) 2026 KiiLabs.
"""
from collections import namedtuple

from wallet.slh import fips205

ParamSet = namedtuple("ParamSet", "name scheme category fips in_script why_not")

SHA2_128S = ParamSet(
    name="SLH-DSA-SHA2-128s", scheme=0x13, category=1, fips=fips205.SHA2_128S,
    in_script=True, why_not=None)

# Reserved scheme bytes; not verifiable in script, so no vault can be made.
SHA2_192S = ParamSet(
    name="SLH-DSA-SHA2-192s", scheme=0x14, category=3, fips=None, in_script=False,
    why_not="needs SHA-512 for H_msg, H and T_l; Kaspa script has no SHA-512 opcode")
SHA2_256S = ParamSet(
    name="SLH-DSA-SHA2-256s", scheme=0x15, category=5, fips=None, in_script=False,
    why_not="needs SHA-512 for H_msg, H and T_l; Kaspa script has no SHA-512 opcode")

BY_NAME = {p.name: p for p in (SHA2_128S, SHA2_192S, SHA2_256S)}
DEFAULT = SHA2_128S


def get(name):
    """The parameter set called `name`, refused unless script can verify it."""
    p = BY_NAME.get(name)
    if p is None:
        raise ValueError("unknown SLH-DSA parameter set %r" % name)
    if not p.in_script:
        raise ValueError("%s (NIST category %d) cannot be verified in Kaspa script: %s"
                         % (p.name, p.category, p.why_not))
    return p
