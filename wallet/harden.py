#!/usr/bin/env python3
"""Security hardening helpers used across the wallet.

- constant-time compare for secrets and digests
- safe file writes (0600, exclusive create option)
- JSON size limits (no unbounded parse)
- hex / path validation

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat

MAX_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_JSON_DEPTH = 64
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
HEX32 = re.compile(r"^[0-9a-fA-F]{64}$")  # 32 bytes = 64 hex


class HardenError(ValueError):
    code = "HARDEN"


def ct_eq(a: bytes, b: bytes) -> bool:
    return secrets.compare_digest(a, b)


def require_hex32(s: str, name="field") -> bytes:
    if not isinstance(s, str) or not HEX32.match(s):
        raise HardenError("%s must be 64 hex chars" % name)
    return bytes.fromhex(s)


def require_safe_filename(name: str) -> str:
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise HardenError("unsafe filename")
    return name


def _json_depth_ok(text: str, max_depth: int) -> bool:
    """Nesting of [ and { outside strings. Checked before parsing so the limit
    does not depend on whether the interpreter raises RecursionError (AUD-15)."""
    depth = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def read_json_limited(path: str, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH) -> dict:
    import json
    st = os.stat(path)
    if st.st_size > max_bytes:
        raise HardenError("json file too large (%d bytes)" % st.st_size)
    try:
        with open(path) as f:
            text = f.read()
        if not _json_depth_ok(text, max_depth):
            raise HardenError("json nesting too deep (max %d)" % max_depth)
        return json.loads(text)
    except HardenError:
        raise
    except RecursionError:
        raise HardenError("json nesting too deep")
    except ValueError as e:
        raise HardenError("json parse failed: %s" % e)


def write_secret_file(path: str, data: bytes, exclusive=True):
    """0600 write; refuses to follow a symlink out of the directory."""
    d = os.path.dirname(os.path.abspath(path)) or "."
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if exclusive:
        flags |= os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    # verify mode
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        os.chmod(path, 0o600)
    return path


def require_file_mode(path: str, max_mode=0o600):
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & ~max_mode:
        raise HardenError("%s mode %o is too open (want <= %o)" % (path, mode, max_mode))
    return True


def digest_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
