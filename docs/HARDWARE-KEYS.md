# Hardware-backed keys and biometric device UX


Version 1.0, 24 October 2026
Owner: KiiLabs

## Non-negotiable

**No private key, seed phrase, or recovery preimage enters the device-auth module.**
Hardware adapters sign or authorize in place; they never export key material.
PQ policy keys remain offline ceremony material.

## 1. Biometric device UX (built)

`wallet/biometric.py` + `./pq auth unlock`

| Backend | Platform | Behaviour |
|---|---|---|
| `touchid` | macOS | LocalAuthentication, biometrics only, no password fallback (`wallet/touchid.swift`, run by `/usr/bin/swift`) |
| `windows_hello` | Windows | placeholder adapter (raises NotImplemented with guidance) |
| `pin` | all | fallback: one-shot PIN; its verifier is signed with the device-session key below (no rate limit yet) |
| `none` | CI | explicit `PQ_AUTH=none` only |

Flow:
1. Operator runs `./pq auth unlock` (default `--ttl 3600`, longer than a v1
   proof; `pq vault spend` checks the session before it proves)
2. Device prompt (Touch ID) or PIN
3. One-shot **session token** written 0600, bound to hostname + boot session,
   and signed (HMAC-SHA256) with a device-session key. On macOS the key is a
   login Keychain item made at the first unlock, so a session file written by
   anything that cannot read that item is refused; elsewhere it is a 0600 file.
   Code already running as the operator can read the key, so this is not a
   boundary against malware on the machine. Sessions written before signing
   was added are refused: run `./pq auth unlock` once again
4. Spend builders require a valid session token (`AUTH_REQUIRED`)
5. Token expires; `pq auth lock` destroys it

This is **operational fresh-auth**. It does
**not** replace K-of-N ML-DSA signatures.

## 2. Hardware-backed keys (plan + adapter)

### Problem
ML-DSA-44 (FIPS 204) is not yet in consumer HSMs the way secp256k1 is. Platform
keystores protect classical keys. We need the same class of
assurance for **threshold policy keys** or for **operational co-sign keys**.

### Target architecture

```
                    offline ceremony (air-gapped)
                            |
                     ML-DSA policy keys
          (offline today; one share per P3+ ML-DSA HSM, future)
                            |
                     RISC Zero guest
                     (K-of-N verify)
                            |
                         receipt
                            |
                     Path A vault spend

   P0 to P2 device keys and the PIN / Touch ID session: an off-chain local
   check before a spend is built. Not an input to any script, guest or
   receipt, and never on the veto or recovery path (Path B preimages).
```

### Adapter interface (`wallet/hwkey.py`)

| Method | Contract |
|---|---|
| `attest()` | device id, firmware, algorithm list |
| `sign_digest(msg)` | signature over a review-bound message; key never leaves |
| `public_key()` | verifying key or commitment only |
| `close()` | zeroize session |

### Device roadmap

| Phase | Device | Algorithms | Use |
|---|---|---|---|
| P0 | OS secure enclave (macOS SEP / Android StrongBox) | ECDSA/P-256, Ed25519 | **ops co-sign + session binding** |
| P1 | FIDO2 / WebAuthn authenticator | ECDSA, Ed25519 | **fresh auth + challenge** |
| P2 | PKCS#11 smartcard (YubiKey PIV, Nitrokey) | ECDSA, RSA | **admin attestation** |
| P3 | ML-DSA capable HSM / smartcard (when shipped) | ML-DSA-44/65 | **policy key share** |
| P4 | MPC threshold HSM | custom | **K-of-N without a single device** |

P3 is the real hardware-backed PQ path. Until an ML-DSA token exists, the
**policy keys stay offline** and the hardware holds only operational secrets
and co-sign authority for non-vault paths.

**P0 to P2 are classical.** ECDSA, Ed25519 and RSA fall to a quantum
adversary, who can forge their signatures from the public key. So no P0 to P2
key may be a vault spend, veto or recovery authority, or appear in any script,
guest input or receipt. They may gate a spend only as an off-chain local check
that the K-of-N holders can pass again on a replacement machine; today that
check is the PIN or Touch ID session (`wallet/biometric.py`, called from
`wallet/gate.py` when the policy sets `require_device_auth`). They must never
gate a veto or a recovery: both stay reachable with no device at all, which
`wallet/test_hw_biometric.py` checks. Only P3 or later hardware may hold vault
authority.

### Threat model additions

| ID | Sev | Finding | Mitigation |
|---|---|---|---|
| HW-01 | HIGH | Adapter could exfiltrate digests for later | Attestation + audit log every sign |
| HW-02 | HIGH | Fallback PIN weaker than biometric | Force `auth_level` policy; refuse spend if below required level |
| HW-03 | MEDIUM | Session token theft | Bind to hostname + boot id + TTL; 0600 |
| HW-04 | MEDIUM | Fake "hardware" Python mock used in prod | `PQ_ALLOW_SOFT_HWKEY=1` required for mock |
| HW-05 | LOW | Biometric bypass on unlocked laptop | Still requires K-of-N signatures for vault spends |
| HW-06 | MEDIUM | P0 to P2 keys are classical: a quantum adversary with the public key forges their signatures | Off-chain local spend gate only; never a spend, veto or recovery authority, never on the veto or recovery path (test in `wallet/test_hw_biometric.py`); vault authority is P3 ML-DSA hardware only |

### Acceptance

- [x] Biometric / PIN unlock with TTL session
- [x] Session required for token spend build + gate + token_runbook submit
- [x] Velocity + audit log on gate/submit
- [x] Pins auto-checksum on load
- [x] Hardware adapter interface + soft mock (test only)
- [x] Attestation record in audit log
- [ ] Real Touch ID integration verified on hardware
- [ ] P1 FIDO2 adapter
- [ ] P3 ML-DSA HSM (blocked on hardware)

## 3. Policy integration

`policy.json`:

```json
{
  "require_device_auth": true,
  "min_auth_level": "pin",
  "session_ttl_seconds": 900
}
```

`min_auth_level`: `none` < `pin` < `biometric` < `hardware`.

## 4. What this does not do

- It does not store or export PQ private keys.
- It does not replace the offline key ceremony.
- It does not make Path A spendable without K-of-N proofs.
