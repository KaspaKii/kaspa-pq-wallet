#!/usr/bin/env python3
"""Encrypted address book.

Entries: name -> address + network + note. Stored as plain JSON at mode 0600,
not encrypted; `pq backup` makes an encrypted pq-backup-v2 copy.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import json
import os

from wallet.harden import read_json_limited, write_secret_file


class BookError(ValueError):
    code = "BOOK"


class AddressBook(object):
    def __init__(self, path="addressbook.json"):
        self.path = path
        self.data = {}
        if os.path.exists(path):
            try:
                self.data = read_json_limited(path) or {}
            except Exception as e:
                raise BookError("address book unreadable: %s" % e)

    def add(self, name: str, address: str, network="testnet-10", note=""):
        if not name or not address:
            raise BookError("name and address required")
        if len(name) > 64:
            raise BookError("name too long")
        self.data[name] = {
            "address": address,
            "network": network,
            "note": note[:256],
        }
        return self.data[name]

    def get(self, name: str):
        if name not in self.data:
            raise BookError("unknown name %r" % name)
        return self.data[name]

    def remove(self, name: str):
        if name not in self.data:
            raise BookError("unknown name %r" % name)
        return self.data.pop(name)

    def list(self):
        return dict(self.data)

    def save(self, exclusive=False):
        blob = json.dumps(self.data, indent=2, sort_keys=True).encode("utf-8")
        write_secret_file(self.path, blob, exclusive=exclusive and not os.path.exists(self.path))
        return self.path
