#!/usr/bin/env python3
"""Extract SLH-DSA-SHA2-128s cases from NIST's ACVP sigVer vectors.

    python3 -I spikes/slhdsa/kat/extract_acvp_sigver.py prompt.json expectedResults.json \\
        > spikes/slhdsa/kat/acvp-sha2-128s-sigver.json

Source: github.com/usnistgov/ACVP-Server, gen-val/json-files/
SLH-DSA-sigVer-FIPS205/ at commit 112690e8484dba7077709a05b1f3af58ddefdd5d
(vsId 53, revision FIPS205). A sigVer prompt carries public values only:
the public key, the message, the context and the signature; the expected
results carry testPassed. No private key is present in either file.

Keeps the SHA2-128s groups (external/pure and internal), every case NIST
marks as passing, and the failing cases whose message is at most 1,200 bytes,
to keep the file small.

Copyright (c) 2026 KiiLabs.
"""
import json
import sys

PARAMETER_SET = "SLH-DSA-SHA2-128s"
MAX_NEGATIVE_MESSAGE = 1200
FIELDS = ("tcId", "pk", "message", "context", "signature")


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__)
    with open(argv[1]) as f:
        prompt = json.load(f)
    with open(argv[2]) as f:
        expected = json.load(f)
    passed = {t["tcId"]: t["testPassed"] for g in expected["testGroups"] for t in g["tests"]}
    out = {"source": "usnistgov/ACVP-Server 112690e8 SLH-DSA-sigVer-FIPS205 vsId %d" % prompt["vsId"],
           "parameterSet": PARAMETER_SET, "groups": []}
    for g in prompt["testGroups"]:
        if g["parameterSet"] != PARAMETER_SET or g.get("preHash") == "preHash":
            continue
        tests = []
        for t in g["tests"]:
            ok = passed[t["tcId"]]
            if not ok and len(t["message"]) // 2 > MAX_NEGATIVE_MESSAGE:
                continue
            case = {k: t[k] for k in FIELDS if k in t}
            case["testPassed"] = ok
            tests.append(case)
        out["groups"].append({"tgId": g["tgId"], "signatureInterface": g["signatureInterface"],
                              "tests": tests})
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv)
