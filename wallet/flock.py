#!/usr/bin/env python3
"""Cross-process file lock helper (fcntl). No-op fallback on non-POSIX."""
from __future__ import annotations

import contextlib
import os
import threading

# Reentrancy is per-thread: two threads must not skip the lock.
_HELD = {}  # key -> thread id
_HELD_LOCK = threading.Lock()

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None
try:
    import msvcrt
except ImportError:
    msvcrt = None


@contextlib.contextmanager
def locked(path: str, exclusive=True):
    """Hold an advisory lock on path.lock. Reentrant in-process (same path)."""
    lock_path = path + ".lock"
    os.makedirs(os.path.dirname(lock_path) or ".", exist_ok=True)
    key = os.path.abspath(lock_path)
    tid = threading.get_ident()
    with _HELD_LOCK:
        already = key in _HELD and _HELD[key] == tid
        if not already:
            _HELD[key] = tid
    if already:
        yield
        with _HELD_LOCK:
            if key in _HELD and _HELD[key] == tid:
                # nested: outer holder keeps the key
                pass
        return
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        elif msvcrt is not None:  # pragma: no cover
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        yield
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        elif msvcrt is not None:  # pragma: no cover
            try:
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        os.close(fd)
        with _HELD_LOCK:
            if _HELD.get(key) == tid:
                del _HELD[key]
