#!/usr/bin/env python3
"""Network and value policy for TN10 and mainnet.

Mainnet is gated: token spends and large vault spends refuse until the
operator sets an explicit policy file and the pre-broadcast gate is green.
Testnet-10 is the default for development.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import json
import os
import time

NETWORKS = ("testnet-10", "mainnet")
CODE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Default caps in sompi. Mainnet token spends stay small until a key ceremony.
DEFAULT_POLICY = {
    "network": "testnet-10",
    "mainnet_enabled": False,
    "max_vault_spend_sompi": 10 * 100_000_000,       # 10 KAS
    "max_token_spend_carrier_sompi": 10 * 100_000_000,
    "max_compound_inputs": 80,
    "require_review_hash": True,
    "require_pins": True,
    "require_dual_krc20": True,
    "require_engine_gate": True,
    "allow_krc20_spend": False,
    "min_backup_kdf": "scrypt",  # argon2id | scrypt | pbkdf2-sha256
}


class PolicyRefuse(ValueError):
    code = "POLICY_REFUSE"


class NetworkRefuse(PolicyRefuse):
    code = "NETWORK_REFUSE"


class ValueCapRefuse(PolicyRefuse):
    code = "VALUE_CAP"


class HoursRefuse(PolicyRefuse):
    code = "UTC_HOURS"


class Policy(object):
    def __init__(self, data=None, folder=None):
        self.data = dict(DEFAULT_POLICY)
        if data:
            self.data.update(data)
        # A relative path inside a policy is read from the folder the policy
        # came from, never from wherever the operator happens to be standing.
        self.folder = folder or CODE_ROOT

    @staticmethod
    def load(path=None):
        if path and os.path.exists(path):
            with open(path) as f:
                return Policy(json.load(f), folder=os.path.dirname(os.path.abspath(path)))
        return Policy()

    def save(self, path):
        with open(path, "w") as f:
            json.dump(self.data, f, indent=2, sort_keys=True)

    @property
    def network(self):
        return self.data.get("network", "testnet-10")

    @property
    def mainnet_enabled(self):
        return bool(self.data.get("mainnet_enabled"))

    def require_network(self, want: str):
        if want not in NETWORKS:
            raise NetworkRefuse("unknown network %r" % (want,))
        if want != self.network:
            raise NetworkRefuse(
                "policy network is %s, refusing %s" % (self.network, want))
        if want == "mainnet" and not self.mainnet_enabled:
            raise NetworkRefuse(
                "mainnet is disabled in policy; set mainnet_enabled after "
                "key ceremony + engine gate")

    def require_value(self, amount_sompi: int, kind="vault"):
        cap = (self.data.get("max_token_spend_carrier_sompi")
               if kind == "token" else self.data.get("max_vault_spend_sompi"))
        if int(amount_sompi) > int(cap):
            raise ValueCapRefuse(
                "%s spend %d exceeds cap %d" % (kind, int(amount_sompi), int(cap)))

    def velocity_path(self):
        return os.path.join(self.folder, self.data.get("velocity_log") or "velocity.jsonl")

    def require_utc_hour(self):
        """Refuse outside windows.allow_utc_hours, read as [start, end) in UTC:
        [7, 20] allows 07:00 to 19:59. A policy without the field has no rule;
        a field that cannot be read refuses."""
        windows = self.data.get("windows") or {}
        if "allow_utc_hours" not in windows:
            return None
        hours = windows["allow_utc_hours"]
        if not (isinstance(hours, list) and len(hours) == 2
                and all(type(h) is int for h in hours)
                and 0 <= hours[0] < hours[1] <= 24):
            raise HoursRefuse(
                "windows.allow_utc_hours %r is not [start, end] with 0 <= start < end <= 24"
                % (hours,))
        now = time.gmtime()
        allowed = "%02d:00 to %02d:00 UTC" % tuple(hours)
        if not hours[0] <= now.tm_hour < hours[1]:
            raise HoursRefuse("%02d:%02d UTC is outside the allowed hours, %s"
                              % (now.tm_hour, now.tm_min, allowed))
        return allowed

    def require_krc20_spend(self):
        if not self.data.get("allow_krc20_spend"):
            raise PolicyRefuse("KRC-20 spends are disabled (not PQ-secured)")

    def require_flag(self, name: str):
        if not self.data.get(name):
            raise PolicyRefuse("policy flag %s is required and not set" % name)
