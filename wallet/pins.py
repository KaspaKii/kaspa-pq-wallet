#!/usr/bin/env python3
"""Template pin registry: known-good KCC-20 template hashes.

Unknown templates are refused at spend time (fail-closed).
Pins can be extended by adding rows; never by relaxing the check.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import json
import os

# shape -> {name -> {template_hash_hex, prefix_len, suffix_len, notes}}
DEFAULT_PINS = {
    "final": {
        "kcc20-final-v1": {
            "template_hash_hex": None,  # filled when a concrete artifact is pinned
            "prefix_len": None,
            "suffix_len": None,
            "notes": "Final KCC-20 six-field; pin a real artifact hash before mainnet use",
        },
    },
    "legacy": {
        "kcc20-legacy-silverscript": {
            "template_hash_hex": None,
            "prefix_len": None,
            "suffix_len": None,
            "notes": "silverscript kcc20.sil four-field example; pin before use",
        },
    },
    "draft": {
        "kcc20-draft-4field": {
            "template_hash_hex": None,
            "prefix_len": None,
            "suffix_len": None,
            "notes": "pre-Final Draft KCC-20 naming; test only",
        },
    },
}


def _norm_hash(h):
    if not h:
        return ""
    s = str(h).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s


class PinRefuse(ValueError):
    code = "TOKEN_TEMPLATE_UNPINNED"


class TemplatePins(object):
    def __init__(self, data=None):
        self.data = json.loads(json.dumps(data if data is not None else DEFAULT_PINS))

    @staticmethod
    def load(path=None, checksum_path=None):
        if path and os.path.exists(path):
            csum = checksum_path or (path + ".sha256")
            # also try pins.sha256 beside pins.json
            if not os.path.exists(csum) and path.endswith(".json"):
                alt = path[:-5] + ".sha256"
                if os.path.exists(alt):
                    csum = alt
            if os.path.exists(csum):
                import hashlib
                with open(path) as f:
                    blob = f.read()
                with open(csum) as f:
                    want = f.read().strip().lower()
                got = hashlib.sha256(blob.encode("utf-8")).hexdigest()
                if got != want:
                    raise PinRefuse("pins checksum mismatch; refusing to load")
            with open(path) as f:
                return TemplatePins(json.load(f))
        return TemplatePins()

    def save(self, path, checksum_out=None):
        blob = json.dumps(self.data, indent=2, sort_keys=True)
        with open(path, "w") as f:
            f.write(blob)
        if checksum_out:
            import hashlib
            digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
            with open(checksum_out, "w") as f:
                f.write(digest + "\n")
            return digest
        return None

    def verify_checksum(self, path, checksum_path):
        """AUD-07: refuse a pins file that does not match its recorded digest."""
        import hashlib
        with open(path) as f:
            blob = f.read()
        with open(checksum_path) as f:
            want = f.read().strip().lower()
        got = hashlib.sha256(blob.encode("utf-8")).hexdigest()
        if got != want:
            raise PinRefuse("pins checksum mismatch; refusing to load")
        return True

    def pin(self, shape, name, template_hash_hex, prefix_len, suffix_len, notes="",
            template_sha256_hex=None):
        """template_sha256_hex is TokenTemplate.local_digest(): SHA-256 of the
        exact prefix and suffix bytes. The declared template hash is blake3,
        which this wallet does not recompute, so a pin with this field also
        holds the bytes still."""
        template_hash_hex = _norm_hash(template_hash_hex)
        if not template_hash_hex:
            raise PinRefuse("template_hash_hex required")
        if shape not in self.data:
            self.data[shape] = {}
        row = {
            "template_hash_hex": template_hash_hex,
            "prefix_len": int(prefix_len),
            "suffix_len": int(suffix_len),
            "notes": notes,
        }
        if template_sha256_hex:
            row["template_sha256_hex"] = _norm_hash(template_sha256_hex)
        self.data[shape][name] = row

    def lookup(self, shape, name):
        return (self.data.get(shape) or {}).get(name)

    def is_pinned(self, shape, template_hash_hex) -> bool:
        want = _norm_hash(template_hash_hex)
        if not want:
            return False
        for row in (self.data.get(shape) or {}).values():
            h = row.get("template_hash_hex")
            if h and h.lower() == want:
                return True
        return False

    def require_pinned(self, shape, template_hash_hex, name=None, allow_draft=False,
                       template=None):
        """Fail closed: a spend needs a pinned template hash. With a template,
        a pin that recorded the bytes (template_sha256_hex, prefix and suffix
        lengths) must match them too."""
        if shape == "draft" and not allow_draft:
            raise PinRefuse("draft templates are test-only (TOKEN_TEMPLATE_UNPINNED)")
        if not template_hash_hex:
            raise PinRefuse("template hash required; pin it first (TOKEN_TEMPLATE_UNPINNED)")
        if not self.is_pinned(shape, template_hash_hex):
            raise PinRefuse(
                "template %s is not pinned for shape %s (TOKEN_TEMPLATE_UNPINNED)"
                % (template_hash_hex[:16], shape))
        if template is None:
            return
        want = _norm_hash(template_hash_hex)
        for row in (self.data.get(shape) or {}).values():
            if (row.get("template_hash_hex") or "").lower() != want:
                continue
            if row.get("template_sha256_hex") and (
                    row["template_sha256_hex"] != template.local_digest().hex()
                    or int(row.get("prefix_len") or 0) != len(template.prefix)
                    or int(row.get("suffix_len") or 0) != len(template.suffix)):
                raise PinRefuse(
                    "template %s declares a pinned hash but its bytes are not the "
                    "pinned bytes (TOKEN_TEMPLATE_UNPINNED)" % template_hash_hex[:16])

    def require_known_shape(self, shape):
        if shape not in ("final", "legacy", "draft"):
            raise PinRefuse("unknown token shape %r" % (shape,))
