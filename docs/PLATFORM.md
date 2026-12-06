# Platform support: Windows, macOS, Linux

Date: 24 October 2026
Scope: `kaspa-pq-wallet` CLI + device auth + backups + hardware adapters.

## Summary

| Capability | macOS | Windows | Linux |
|---|---|---|---|
| Python 3.10+ CLI (`./pq`) | yes | yes (`py pq`) | yes |
| Unit tests / gate / dry-run | yes | yes | yes |
| Device auth: PIN (all) | yes | yes | yes |
| Device auth: biometric | Touch ID (LocalAuthentication, biometrics only) | Hello (planned) | polkit/PAM (planned) |
| Secret files 0600 | yes | ACL (mapped) | yes |
| File locks (fcntl) | yes | msvcrt fallback | yes |
| OS keychain | Keychain (via `keyring`) | Credential Manager | Secret Service |
| Hardware keys (planned; today an adapter interface and a software mock) | SEP / FIDO2 | Hello / FIDO2 / PIV | FIDO2 / PIV |

The Windows column is asserted, not measured.
| Engine conformance | via rusty-kaspa | WSL2 or native Rust | yes |

The wallet is **stdlib Python + optional Rust prover**. There is no browser
extension and no OS-specific install required for core CLI use.

## Per platform

### macOS
- `./pq` or `python3 -m wallet.cli`
- Touch ID: `pq auth unlock --level biometric` (or `PQ_TOUCHID_HELPER=/path/to/helper`)
- Backups: Argon2id/scrypt `pq-backup-v2`, mode 0600
- Keychain: `keyring` package when present; otherwise one `pq-backup-v2` file
  at 0600, sealed under a passphrase read from the 0600 file named by
  `PQ_KEYCHAIN_PASSPHRASE_FILE` (the file backend refuses without one)

### Windows
- `python -m wallet.cli` or `py -3 -m wallet.cli`
- PIN device auth (Hello integration: `wallet/biometric.py` adapter hook)
- Secret files: we still chmod 0600 in Python; NTFS ACLs should be tightened
  by the operator (or use `pq backup` which writes via `write_secret_file`)
- File locks: `msvcrt.locking` fallback when `fcntl` is missing
- WSL2 is supported for the full POSIX path (recommended for prover + conformance)

### Linux
- `./pq` / `python3 -m wallet.cli`
- PIN auth; polkit/PAM biometric can be wired via `PQ_TOUCHID_HELPER` equivalent
  (`PQ_BIOMETRIC_HELPER`)
- fcntl locks, 0600 files
- Engine conformance native

## Device auth matrix

| Level | Meaning | macOS | Windows | Linux |
|---|---|---|---|---|
| `none` | CI only (`PQ_AUTH=none`) | y | y | y |
| `pin` | local PIN verifier | y | y | y |
| `biometric` | Touch ID / Hello / polkit | partial | stub | stub |
| `hardware` | FIDO2 / HSM attest | adapter | adapter | adapter |

Policy: `min_auth_level` in `policy.json`. Spends refuse below the level.

## Prover / guest (all platforms)

The proving stack has been exercised on macOS; Linux and Windows support is asserted, not measured. Conformance is heaviest on Linux
or macOS; on Windows use WSL2 for `token_spend_conformance`.

## What is not platform-specific

Journal scheme 0x03, review-hash, pins, gate, velocity, audit log, cosign
rules. Those are pure Python and run identically everywhere.

## Install sketch

    # all platforms
    python3 -m unittest discover -s wallet -p 'test_*.py' -t .
    python3 -m wallet.verify_pins
    python3 -m wallet.tn10.dryrun_spend --network testnet-10

Optional: `pip install argon2-cffi cryptography keyring` for Argon2id, AES-GCM
and OS keychain. Without them the wallet uses scrypt and the HMAC-SHA256
fallback cipher of `pq-backup-v2`, recorded in each backup's header, so a
backup opens on any machine that has the cipher it names.
