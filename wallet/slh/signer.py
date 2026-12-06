#!/usr/bin/env python3
"""The SLH-DSA vault's offline signer (docs/SLH-DSA-VAULT.md section 4).
SLH-DSA-SHA2-128s, NIST security category 1. Runs on a machine with no
network; nothing here opens a socket.

    python3 -m wallet.slh.signer keygen <keydir> [--backend auto|openssl|reference]
        one key, in its own directory: slh-key.pem (OpenSSL) or slh-key.json
        (the Python reference), secret, 0600, never overwritten; and
        slh-pubkey.json (public, the only file that leaves)
    python3 -m wallet.slh.signer sign <request.json> <keydir> <sig.json> --expect-policy <hex> --expect-vault <address>
        checks the request from public data, prints the review, signs
        (hedged), verifies its own signature, writes the signature file
    python3 -m wallet.slh.signer digest <request.json> --expect-policy <hex> --expect-vault <address>
        the same checks, then the message for an external FIPS 205 signer
        (HSM, KMS): M for one using the pure interface with an empty context,
        which adds the 00 00 prefix itself; M' = 00 00 || M for one exposing
        slh_sign_internal
    python3 -m wallet.slh.signer import <request.json> <slh-pubkey.json> <sig.bin|hex> <sig.json> --expect-policy <hex> --expect-vault <address>
        verifies an external signature over this request and wraps it

Signing engines. `--backend auto` (the default) uses OpenSSL's SLH-DSA (3.5 or
later, found on PATH or named by PQ_OPENSSL) when present, else the Python
reference (wallet.slh.fips205), which is not constant-time and has had no
review. `sign` uses whichever engine made the key in <keydir>. Every signature,
from either engine, is verified by wallet.slh.fips205 before it is written, so
each OpenSSL signature is also a cross-implementation check. Both are software
keys on disk, so `keygen` and `sign` refuse any network but testnet-10. A
value-bearing key lives in an external signer and comes in through `digest`
and `import`.

Copyright (c) 2026 KiiLabs.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet.slh import fips205                     # noqa: E402
from wallet.slh import params as P                 # noqa: E402
from wallet.slh import vault as V                  # noqa: E402

KEY_FILE = "slh-key.json"
PEM_FILE = "slh-key.pem"
PUB_FILE = "slh-pubkey.json"
REFERENCE_NETWORKS = ("testnet-10",)
BACKENDS = ("auto", "openssl", "reference")
# OpenSSL algorithm name and the fixed SubjectPublicKeyInfo DER prefix (RFC 9909
# layout: SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.20 }, BIT STRING { pk } })
# for each parameter set OpenSSL can sign for here.
OPENSSL = {"SLH-DSA-SHA2-128s": ("SLH-DSA-SHA2-128s",
                                 bytes.fromhex("3030300b0609608648016503040314032100"))}


def _write_new(path, obj, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")


def pubkey_record(pset, pk):
    return {"kind": "slh1-pubkey", "param_set": pset.name, "nist_category": pset.category,
            "pk_hex": pk.hex(), "fingerprint": V.pv.sha256(pk).hex()[:16]}


def find_openssl(pset=P.DEFAULT):
    """An openssl binary that can sign `pset`, or None."""
    if pset.name not in OPENSSL:
        return None
    exe = os.environ.get("PQ_OPENSSL") or shutil.which("openssl")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "list", "-signature-algorithms"], capture_output=True,
                           text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return exe if r.returncode == 0 and OPENSSL[pset.name][0] in r.stdout else None


def _openssl(exe, args):
    r = subprocess.run([exe] + args, capture_output=True, timeout=600)
    if r.returncode != 0:
        raise SystemExit("REFUSED: openssl %s failed: %s"
                         % (args[0], r.stderr.decode(errors="replace").strip()[-300:]))
    return r.stdout


def _openssl_pk(exe, pset, pem):
    """The raw public key of the OpenSSL key at `pem`, from its SPKI."""
    der = _openssl(exe, ["pkey", "-in", pem, "-pubout", "-outform", "DER"])
    prefix = OPENSSL[pset.name][1]
    if len(der) != len(prefix) + pset.fips.n * 2 or not der.startswith(prefix):
        raise SystemExit("REFUSED: %s is not an %s key" % (pem, pset.name))
    return der[len(prefix):]


def _existing_key(keydir):
    for name in (PEM_FILE, KEY_FILE):
        if os.path.exists(os.path.join(keydir, name)):
            return name
    return None


def keygen(keydir, pset=P.DEFAULT, network="testnet-10", backend="auto"):
    """One key in its own directory. Returns the public record."""
    if network not in REFERENCE_NETWORKS:
        raise SystemExit("refusing: the software signer makes testnet-10 keys only")
    if backend not in BACKENDS:
        raise SystemExit("refusing: unknown backend %r" % backend)
    exe = find_openssl(pset) if backend in ("auto", "openssl") else None
    if backend == "openssl" and not exe:
        raise SystemExit("refusing: no openssl with %s found (OpenSSL 3.5 or later; "
                         "PQ_OPENSSL names one)" % pset.name)
    os.makedirs(keydir, mode=0o700, exist_ok=True)
    if _existing_key(keydir):
        raise SystemExit("refusing: %s already holds a key" % keydir)
    if exe:
        return _keygen_openssl(exe, keydir, pset, network)
    key_path = os.path.join(keydir, KEY_FILE)
    k = fips205.SigningKey(pset.fips)
    try:
        _write_new(key_path, {"kind": "slh1-secret-key", "param_set": pset.name,
                              "network": network, "WARNING": "SECRET. TESTNET-10 ONLY.",
                              "sk_hex": k.secret_bytes().hex()}, 0o600)
        rec = dict(pubkey_record(pset, k.pk), backend="reference")
        _write_new(os.path.join(keydir, PUB_FILE), rec, 0o644)
    finally:
        k.drop_secrets()
    return rec


def _keygen_openssl(exe, keydir, pset, network):
    """OpenSSL writes the key straight to <keydir>/slh-key.pem, made 0600 under
    a 077 umask and claimed first with O_EXCL; this process never reads it."""
    pem = os.path.join(keydir, PEM_FILE)
    os.close(os.open(pem, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    old = os.umask(0o077)
    try:
        _openssl(exe, ["genpkey", "-algorithm", OPENSSL[pset.name][0], "-out", pem])
    except SystemExit:
        os.unlink(pem)
        raise
    finally:
        os.umask(old)
    os.chmod(pem, 0o600)
    rec = dict(pubkey_record(pset, _openssl_pk(exe, pset, pem)), backend="openssl",
               network=network)
    _write_new(os.path.join(keydir, PUB_FILE), rec, 0o644)
    return rec


def _sign_openssl(keydir, pset, message, pks):
    """(public key, signature) from the OpenSSL key in `keydir`: pure FIPS 205,
    empty context, hedged (OpenSSL's default for SLH-DSA)."""
    exe = find_openssl(pset)
    if not exe:
        raise SystemExit("refusing: %s holds an OpenSSL key and no openssl with %s was found"
                         % (keydir, pset.name))
    with open(os.path.join(keydir, PUB_FILE)) as f:
        rec = json.load(f)
    if rec.get("network") not in REFERENCE_NETWORKS:
        raise SystemExit("refusing: the software signer signs testnet-10 keys only")
    pem = os.path.join(keydir, PEM_FILE)
    pk = _openssl_pk(exe, pset, pem)
    if pk not in pks:
        raise SystemExit("REFUSED: this key is not in the vault's policy")
    tmp = tempfile.mkdtemp(prefix="slh-sign-")
    try:
        mf, sf = os.path.join(tmp, "m"), os.path.join(tmp, "sig")
        with open(mf, "wb") as f:
            f.write(message)
        _openssl(exe, ["pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", mf, "-out", sf])
        with open(sf, "rb") as f:
            return pk, f.read()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _load_key(keydir, pset):
    with open(os.path.join(keydir, KEY_FILE)) as f:
        d = json.load(f)
    if d.get("kind") != "slh1-secret-key" or d.get("param_set") != pset.name:
        raise SystemExit("refusing: %s is not an %s key" % (keydir, pset.name))
    if d.get("network") not in REFERENCE_NETWORKS:
        raise SystemExit("refusing: the reference signer signs testnet-10 keys only")
    return fips205.SigningKey.from_secret_bytes(pset.fips, bytes.fromhex(d["sk_hex"]))


def _checked(request_path, expect_policy, expect_vault):
    if not expect_vault:
        raise SystemExit("REFUSED, nothing signed: the expected vault address from the key "
                         "ceremony is required (the policy hash pins the signers, not the vault)")
    with open(request_path) as f:
        req = json.load(f)
    try:
        return req, V.check_request(req, expect_policy, expect_vault)
    except (V.VaultError, KeyError, TypeError, ValueError) as e:
        raise SystemExit("REFUSED, nothing signed: %s" % e)


def sign(request_path, keydir, out_path, expect_policy, expect_vault, quiet=False):
    req, c = _checked(request_path, expect_policy, expect_vault)
    if req["network"] not in REFERENCE_NETWORKS:
        raise SystemExit("refusing: the reference signer signs testnet-10 only")
    if os.path.exists(out_path):
        raise SystemExit("refusing: %s exists" % out_path)
    if _existing_key(keydir) == PEM_FILE:
        if not quiet:
            print(c.review)
        pk, sig = _sign_openssl(keydir, c.vp.pset, c.message, c.vp.pks)
        slot = c.vp.pks.index(pk)
        if not quiet:
            print("signed as slot %d (key %s, OpenSSL)" % (slot, V.pv.sha256(pk).hex()[:16]))
    else:
        k = _load_key(keydir, c.vp.pset)
        try:
            if k.pk not in c.vp.pks:
                raise SystemExit("REFUSED: this key is not in the vault's policy")
            slot = c.vp.pks.index(k.pk)
            if not quiet:
                print(c.review)
                print("signing as slot %d (key %s)" % (slot, V.pv.sha256(k.pk).hex()[:16]))
            sig = k.sign(c.message, hedged=True)
        finally:
            k.drop_secrets()
    if not fips205.verify(c.vp.pset.fips, c.message, sig, c.vp.pks[slot]):
        raise SystemExit("REFUSED: own signature does not verify; nothing written")
    _write_new(out_path, V.signature_file(c, slot, c.vp.pks[slot], sig), 0o644)
    return slot


def digest(request_path, expect_policy, expect_vault):
    req, c = _checked(request_path, expect_policy, expect_vault)
    print(c.review)
    mp = fips205.pure_message(c.message)
    print("M  (give this to a pure-interface signer, empty context) %s" % c.message.hex())
    print("M' (00 00 || M, only for a signer exposing slh_sign_internal) %s" % mp.hex())
    return mp


def import_external(request_path, pub_path, sig_path, out_path, expect_policy, expect_vault):
    req, c = _checked(request_path, expect_policy, expect_vault)
    with open(pub_path) as f:
        pk = bytes.fromhex(json.load(f)["pk_hex"])
    if pk not in c.vp.pks:
        raise SystemExit("REFUSED: that public key is not in the vault's policy")
    with open(sig_path, "rb") as fh:
        raw = fh.read()
    try:
        sig = bytes.fromhex(raw.decode().strip())
    except (UnicodeDecodeError, ValueError):
        sig = raw
    slot = c.vp.pks.index(pk)
    if not fips205.verify(c.vp.pset.fips, c.message, sig, pk):
        raise SystemExit("REFUSED: the external signature does not verify over this request")
    if os.path.exists(out_path):
        raise SystemExit("refusing: %s exists" % out_path)
    _write_new(out_path, V.signature_file(c, slot, pk, sig), 0o644)
    return slot


def main(argv=None):
    ap = argparse.ArgumentParser(prog="wallet.slh.signer", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("keygen")
    g.add_argument("keydir")
    g.add_argument("--backend", choices=BACKENDS, default="auto")
    s = sub.add_parser("sign")
    s.add_argument("request")
    s.add_argument("keydir")
    s.add_argument("out")
    s.add_argument("--expect-policy", required=True)
    s.add_argument("--expect-vault", required=True)
    d = sub.add_parser("digest")
    d.add_argument("request")
    d.add_argument("--expect-policy", required=True)
    d.add_argument("--expect-vault", required=True)
    i = sub.add_parser("import")
    i.add_argument("request")
    i.add_argument("pubkey")
    i.add_argument("signature")
    i.add_argument("out")
    i.add_argument("--expect-policy", required=True)
    i.add_argument("--expect-vault", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "keygen":
        rec = keygen(a.keydir, backend=a.backend)
        print("public key %s (fingerprint %s, %s) in %s"
              % (rec["pk_hex"], rec["fingerprint"], rec["backend"],
                 os.path.join(a.keydir, PUB_FILE)))
    elif a.cmd == "sign":
        slot = sign(a.request, a.keydir, a.out, a.expect_policy, a.expect_vault)
        print("wrote %s (slot %d)" % (a.out, slot))
    elif a.cmd == "digest":
        digest(a.request, a.expect_policy, a.expect_vault)
    else:
        slot = import_external(a.request, a.pubkey, a.signature, a.out, a.expect_policy,
                               a.expect_vault)
        print("wrote %s (slot %d)" % (a.out, slot))
    return 0


if __name__ == "__main__":
    sys.exit(main())
