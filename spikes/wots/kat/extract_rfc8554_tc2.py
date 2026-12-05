#!/usr/bin/env python3
"""Extract the public half of RFC 8554 Appendix F, Test Case 2, top level.

    python3 -I spikes/wots/kat/extract_rfc8554_tc2.py rfc8554.txt > rfc8554-tc2-top.json

Test Case 2's top-level tree is LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W4,
the parameter set this spike verifies in script. Its signature sig[0] signs
the serialized second-level public key pub[1].

Reads from "Test Case 2 Public Key" up to "final_signature:" and nothing
else. The RFC also prints a test private key for this case; this script never
reads that section, and its output holds public values only.

Copyright (c) 2026 KiiLabs.
"""
import json
import re
import sys

FIELD = re.compile(r"^\s{3}(levels|LMS type|LMOTS type|I|K|q|C|Nspk|y\[\d+\]|path\[\d+\])\s+([0-9a-f]+)\b")
MORE = re.compile(r"^\s{15}([0-9a-f]{8,})\s*$")
SECTIONS = ("HSS public key", "LMS signature", "LMOTS signature", "LMS public key")


def parse(text):
    start = text.index("Test Case 2 Public Key")
    end = text.index("final_signature:", start)
    out, section, last = {}, None, None
    for line in text[start:end].splitlines():
        s = line.strip()
        if s in SECTIONS:
            section = {"HSS public key": "pub", "LMS signature": "sig0",
                       "LMOTS signature": "sig0", "LMS public key": "pub1"}[s]
            last = None
            continue
        m = FIELD.match(line)
        if m and section:
            label = m.group(1)
            if section == "sig0" and label == "LMS type":
                label = "lms type"           # the LMS type after the OTS signature
            last = (section, label)
            out.setdefault(section, {})[label] = m.group(2)
            continue
        m = MORE.match(line)
        if m and last:
            out[last[0]][last[1]] += m.group(1)
            continue
        if s and not s.startswith(("RFC 8554", "McGrew", "---", "Test Case", "sig[0]", "Nspk")):
            last = None
    sig = out["sig0"]
    return {
        "source": "RFC 8554 Appendix F, Test Case 2, top level (public values only)",
        "hash": "sha256",
        "lms_type": out["pub"]["LMS type"],
        "lmots_type": out["pub"]["LMOTS type"],
        "height": 10,
        "I": out["pub"]["I"],
        "root": out["pub"]["K"],
        "message_pub1": "".join(out["pub1"][k] for k in ("LMS type", "LMOTS type", "I", "K")),
        "q": int(sig["q"], 16),
        "sig_lmots_type": sig["LMOTS type"],
        "C": sig["C"],
        "y": [sig["y[%d]" % i] for i in range(67)],
        "sig_lms_type": sig["lms type"],
        "path": [sig["path[%d]" % i] for i in range(10)],
    }


def main(argv):
    with open(argv[1], encoding="ascii") as f:
        kat = parse(f.read())
    assert kat["lms_type"] == "00000006" and kat["lmots_type"] == "00000003"
    assert kat["sig_lms_type"] == "00000006" and kat["sig_lmots_type"] == "00000003"
    assert all(len(v) == 64 for v in kat["y"] + kat["path"] + [kat["C"], kat["root"]])
    assert len(kat["I"]) == 32 and len(kat["message_pub1"]) == 112
    json.dump(kat, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv)
