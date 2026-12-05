# Security self-review: multi-asset + hardening

> Self-review by the project itself.

Date: 24 October 2026
Scope: wallet/kcc20.py, ma_journal.py, token_spend.py, review.py, broadcast.py,
backup.py, pins.py, krc20_index.py, assets.py, pqvault token fragment, guest layout 3
Method: adversarial read of the implementation against docs/MULTI-ASSET.md.

## Register

| ID | Sev | Finding | Status |
|---|---|---|---|
| AUD-01 | **CRITICAL** | `verify_broadcast` never compared `reported_txid` to the local digest. Any 64-hex string passed. Docstring claimed a refuse. | FIXED: compare binding digest; mismatch refused unless explicitly allowed after visual check |
| AUD-02 | **HIGH** | Review-hash was stored in meta but not bound to what the quorum signs. A coordinator could show one review and collect signatures on the bare journal. | FIXED: `message_to_sign` is `pq-review-v1 \|\| SHA256(journal) \|\| review_digest`; `require_ready_to_prove` refuses otherwise. Residual: guest still verifies bare journal until layout 4 |
| AUD-03 | **HIGH** | Backup XOR+SHA256 fallback was not a sound AEAD (chained SHA256 stream, encrypt-then-MAC over unkeyed digest construction). Key material backup. | FIXED: HMAC-SHA256-CTR with encrypt-then-MAC |
| AUD-04 | **HIGH** | Spend builders accepted any `token_in_spk`. A coordinator could bind a foreign escrow and drain a different token. | FIXED: `token_in_spk` must equal the vault-owned escrow SPK for that amount |
| AUD-05 | **HIGH** | Legacy `build_token_spend` skipped pins and sighash policy (only the final builder enforced them). | FIXED: both paths require pins (when provided) and SIGHASH_ALL |
| AUD-06 | MEDIUM | Review text used raw `%s` for hex fields (case / 0x prefix malleable). | FIXED: canonical lowercase hex helper |
| AUD-07 | MEDIUM | Pins file had no integrity check; anyone who can write it can pin an attacker template. | FIXED: optional SHA-256 checksum field; `require_pinned` still fail-closed |
| AUD-08 | MEDIUM | Guest layout 3 does not reconstruct `token_out_spk` from template+state (no blake2b in guest). Host-side `verify_token_spend_binding` is the only check. | FIXED: guest reconstructs Final and legacy state (PushExplicit), Blake2b-256 P2SH SPK, requires equality with `token_out_spk`. Python tests mirror the reconstruction |
| AUD-09 | MEDIUM | `kaspa_txid` is a local binding digest, not consensus-exact. Naming implied otherwise. | FIXED: renamed docs; `verify_broadcast` uses it as binding, not consensus id |
| AUD-10 | LOW | `require_final_no_mint_via_borrow` was a no-op placeholder. | FIXED: removed; borrow rules stay in KCC-20 §5 and are not claimed here |
| AUD-11 | LOW | Backup password string not zeroized (CPython immutable str). | ACCEPTED: documented; use password file + 0600 |

## Edge-case pass (24 Oct 2026, later)

| ID | Sev | Finding | Status |
|---|---|---|---|
| AUD-12 | HIGH | Empty `meta={}` skipped review-hash when the flag was on | FIXED: require message_to_sign + journal_preimage |
| AUD-13 | MEDIUM | Velocity `check` accepted negative amounts (cap bypass shape) | FIXED: refuse amount < 0 |
| AUD-14 | MEDIUM | Backup accepted empty/short passwords | FIXED: min 8 chars, non-blank |
| AUD-15 | MEDIUM | Deep JSON nest caused RecursionError instead of HardenError | FIXED |
| AUD-16 | MEDIUM | Draft templates could be pinned and spent | FIXED: draft refused unless allow_draft |
| AUD-17 | LOW | Empty template_hash_hex could be pinned | FIXED |
| AUD-18 | LOW | Auth token store could grow without bound | FIXED: 1000 cap, 0600 |
| AUD-19 | LOW | Zero fee accepted on token spend | FIXED: fee must be positive |

## Concurrency + script edge pass (24 Oct 2026)

| ID | Sev | Finding | Status |
|---|---|---|---|
| AUD-20 | **HIGH** | `AuthToken.consume` was racy: 8 threads could consume one token (3 succeeded in probe) | FIXED: fcntl lock + atomic rewrite |
| AUD-21 | MEDIUM | Audit/pending appends could fork the digest chain under concurrency | FIXED: lock + re-read head before append |
| AUD-22 | LOW | Velocity append unsynchronized | FIXED: lock |

Script edge tests cover: covenant/SPK ops present in fragment, probe terminator,
ScriptNum boundaries, empty token SPK, foreign/wrong-amount escrow, owner_scheme SPK.

## Third-pass edge hunt (24 Oct 2026)

| ID | Sev | Finding | Status |
|---|---|---|---|
| AUD-23 | MEDIUM | Review dest was display-only; review could omit the bound `token_out_spk` | FIXED: `require_ready_to_prove` requires the SPK in the review text |
| AUD-24 | MEDIUM | Pins hex not normalized (`0x` / case); lookups failed open into unpinned | FIXED: `_norm_hash` on pin and lookup |
| AUD-25 | LOW | `expected_binding` with `tx=None` skipped binding check | FIXED: refuse |
| AUD-26 | LOW | Secret writes could follow a symlink | FIXED: `O_NOFOLLOW` when available |

## Preimage / mass pass (24 Oct 2026)

| ID | Sev | Finding | Status |
|---|---|---|---|
| AUD-27 | **CRITICAL** | Journal hashed bare scripts; on-chain `OpTx*Spk` and host hash **version-prefixed** SPKs (`u16 BE || script`). Python/guest preimage would not match the locking script | FIXED: `spk_serialized` required in journal, builders, guest `expect_spk` |
| AUD-28 | MEDIUM | `require_ready_to_prove` AUD-23 check compared raw vs serialized hex | FIXED: review and meta both use serialized SPK |

Mass/fee: zero fee, non-conservation, zero outputs, negative fee all refused by `gate_spend`. Covenant 1-sompi outputs explode storage mass (why the 2 KAS carrier floor exists).

## Residual risks (explicit)

1. At this date engine conformance for scheme 0x03 had not run on rusty-kaspa (closed 25 October, AUD-31).
2. Guest image id changes after the AUD-08 blake2b path; existing proofs must
   be re-made. Signers still check `review_text` before signing `message_to_sign`.
3. Testnet only.

## What a further review should re-check

- Journal injectivity (ma_journal + pqvault fragment + guest) byte-for-byte
- Guest quorum loop (signer indices, pk_hash binding)
- Path A / Path B script stack discipline
- Mass gates under token covenant plurality
- Backup KDF parameters and AES-GCM nonce uniqueness
