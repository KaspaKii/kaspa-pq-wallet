# v2 offline signer (HS-1)

KiiLabs, 5 December 2026. Testnet-10 only. No guest source, image ID, vault
script or address changed. The testnet-10 run record (T1) is not part of this
repository.

Basis of every claim: **measured** (run on the development machine on
5 December 2026, test named), **source** (read from the file named),
**asserted** (not checked here).

## The gap

Every live v2 spend signed inside `prove_vault_v2_tn10`, with the policy
seeds in `keys/tn10-vault-v2` on the networked proving machine. v1 has had
an offline signer since August (`sign_proposal sign`); v2 had none. The
project's own review of its signing (finding HS-1) rated this HIGH and a
mainnet blocker.

## What was built

| Piece | Where | What it does |
|---|---|---|
| Shared v2 logic | `prover/host/src/v2.rs` | Parses a request, repeats every check the v2 guest makes before its quorum, rebuilds the policy hash, the 226-byte preimage and the staging script, renders the review, signs hedged, collects signatures |
| Offline signer | `sign_proposal sign-v2 <request.json> <index> <keydir> <sig.json> [policy_hash]` | Refuses a bad request before signing, prints the review, checks its key is the policy entry at its index, signs, verifies, writes `(index, pk, sig)` |
| Prover, offline keys | `prove_vault_v2_tn10` with `PQ_PK_HASHES` | Reads no seed and creates none. Policy mode needs nothing more. A spend takes `PQ_SIGS=<sig.json,...>` and refuses any set the guest would refuse before the proof starts |
| Request | `wallet/v2/tn10.py sign_request` | The prover's environment (`prover_env`) plus `PQ_PK_HASHES`: one list of variables, kept in one place |
| CLI | `pq vault sign-request <name>`, `pq vault unvault <name> --sigs ...`, `pq vault new --v2 --pk-hashes <file>` | Writes the request beside the proposal; proves from collected signatures; derives a policy from offline key hashes |
| Key hashes | `sign_proposal keygen` | Now also writes `<outdir>/pk_hashes.json` (public) for `--pk-hashes` |

The flow, with no seed on the networked machine:

    offline:   sign_proposal keygen 5 <keydir>          -> pk_hashes.json
    online:    pq vault new --v2 --pk-hashes pk_hashes.json --cold ...
    online:    pq vault propose <name> --to <address>:<amount>
    online:    pq vault sign-request <name>              -> request.json
    offline:   sign_proposal sign-v2 request.json <i> <keydir> sig<i>.json <policy_hash>
    online:    pq vault unvault <name> --sigs sig1.json sig3.json

## Why the signer rebuilds the staging script

The v2 preimage carries only the SHA-256 of the staging output. The guest
rebuilds the staging script from destinations the coordinator supplies and
refuses an output that is not its P2SH (WC-RT-59), but it cannot know which
destinations a signer was shown. A coordinator could show the signers one
set of destinations and stage another: every signature would verify, the
guest would accept, and the completion would pay the coordinator's set.
`host::v2::check` rebuilds the staging script from the destinations it is
about to display, with the tier's delay and the policy's veto row, and
refuses unless the output is that script's P2SH (test o3). That is what
makes the review describe the spend.

## Red team

| ID | Area | Finding | Severity | Resolution |
|---|---|---|---|---|
| OS-1 | Technical | The preimage commits to the staging output's hash only; a coordinator can show signers destinations the output does not commit | CRITICAL | **Resolved.** The signer rebuilds the staging script and refuses a mismatch (o3); the guest refuses the swapped request too |
| OS-2 | Technical | The tag-0x21 verifier is not sound (RISC Zero GHSA-g6qg-9j8p-7j87, see `SECURITY.md`), so a forged UNVAULT needs no signature at all. An offline signer does not change that | HIGH | **Open, outside HS-1.** Closing HS-1 is necessary, not sufficient, for mainnet. Waits on a sound verifier |
| OS-3 | Technical, operational | A signature over another vault's request (another policy hash that also lists this key) is valid for that vault. The signer prints the policy hash but cannot know which vault the operator means | MEDIUM | **Mitigated.** Optional last argument: the policy hash recorded at the key ceremony; any other is refused (o7). Without it the signer prints a note. Money still goes only to the destinations shown (OS-1). Open question: make it mandatory before mainnet |
| OS-4 | Operational | The review prints script pubkeys as hex, in full. A director compares an invoice address, not hex | MEDIUM | **Open.** Render Kaspa addresses in the signer. Full hex, never a prefix, until then |
| OS-5 | Technical | Seeds sit on the signer as plain hex files (`signer<i>.seed`), as in v1; the air gap is procedural | MEDIUM | **Open, predates this.** P3 hardware path; KEY-CEREMONY |
| OS-6 | Operational | `keygen` makes all N keys in one directory, a test convenience. A ceremony makes each key on its own signer | MEDIUM | **Open.** The release ships no supported ceremony keygen; unchanged |
| OS-7 | Technical | The prover keeps its own request parsing and preimage code beside `host::v2`, so two host copies exist | LOW | **Fails closed.** The prover verifies every collected signature over its own preimage before proving (o8 covers the verifier). Fold the prover onto `host::v2` after a TN10 rehearsal |
| OS-8 | Technical | A signature set the guest would refuse (duplicate, key under another index, other preimage, short quorum) costs a 19-minute proof before failing | LOW | **Resolved.** Refused before proving (o2, o8) |
| OS-9 | Operational | The signer prints the review and signs without waiting, as v1 does | LOW | **Open, parity with v1.** The operator's control is whether the signature file leaves the machine |
| OS-10 | Technical | The request could leak a veto seed or recovery secret if built from the vault file | LOW | **Resolved.** Built from `prover_env`, which holds neither; tested (Python) |
| OS-11 | Operational | The validity window is in DAA scores; an offline signer cannot check the current score | LOW | **Open.** Shown in the review; the vault script enforces it |
| OS-12 | Technical | `pq vault new --v2 --pk-hashes` is not covered by a test (it needs a node) | LOW | **Closed 2026-12-05.** Exercised on TN10: it made `hs1-offline` from the five offline key hashes, then funded and spent (T1) |

Every CRITICAL is resolved. The one HIGH (OS-2) is the unsound zk verifier,
outside HS-1, and is flagged as open, not dropped.

## Tests

No key touched a disk. The Rust tests generate throwaway ML-DSA-44 keys in
memory; the cross-language run below used no key at all.

| ID | Where | Shows | Result |
|---|---|---|---|
| o1 | `prover/host/tests/v2_offline.rs` | a 2-of-5 quorum (signers 1 and 3) signed by `sign_unvault`, handed over as files and collected as PQ_SIGS is, passes the real v2 guest, which commits exactly the preimage that was signed | pass |
| o2 | same | the upper tier needs K=3 with a 1,000-block window; two signatures are refused before proving, three non-adjacent (0, 2, 4) pass the guest | pass |
| o3 | same | destinations the staging output does not commit are refused by the signer, and the guest refuses the same request with a valid quorum (its staging check, `main.rs:478`) | pass |
| o4 | same | a veto row whose path does not reach the policy root is refused | pass |
| o5 | same | an unvault fee over the policy cap is refused | pass |
| o6 | same | a key that is not the policy entry at its index, or an index past N, is refused | pass |
| o7 | same | a policy hash other than the expected one is refused; the expected one signs | pass |
| o8 | same | the collector refuses a duplicate signer, a flipped signature byte, a valid signature over a request one sompi different, and a real key filed under another index | pass |
| o9 | same | a missing field, a bounded top tier and non-string JSON values are refused; the JSON and map readers agree | pass |
| Host | `cargo test --release -p host` | signing 8, hedged_guest 6, v2_offline 9, run before o10 was added | 23 of 23 |
| Py | `wallet/test_offline_signer.py` | the request is `prover_env` plus the key hashes, all strings, with no veto seed or recovery secret; `unvault --sigs` names no keydir; `unvault` without it is unchanged; `sign-request` writes the request beside the proposal | 6 of 6 |
| Suite | `make test` | Python | 435 of 435 |
| X1 | scratch run of the built binaries | `sign_proposal sign-v2` accepts a request whose staging script, veto path and destination digest the Python wallet built (`wallet/v2/scripts.py`, `veto.py`, `binding.py`), prints the review and stops only at the missing key; the same request with one destination swapped is refused and no signature file is written | pass |
| X2 | same | `prove_vault_v2_tn10` in policy mode with `PQ_PK_HASHES` prints the policy hash Python's `policy_hash_v3` computes, and creates no key directory | pass |
| T1 | testnet-10, kaspad 2.0.1, 2026-12-05 (run record not part of this repository) | vault `hs1-offline` from the five offline key hashes (policy hash `d30516e3...c3b6`); `sign-request`; `sign-v2` by signers 0 and 2 with the expected policy hash, each review showing the one destination, 3.5 KAS to the main wallet's script; `unvault --sigs` with one file refused before proving; with both, a real 2-of-5 receipt (31.8 min) and UNVAULT `f0ffb37c...` accepted; COMPLETE `00b8a6ef...` accepted after the 600-DAA delay, paying 3.5 KAS. All three transactions are in the node's accepted ids with their outputs in the UTXO set or spent by the next step | pass |

Guest sources are untouched, so the image IDs are unchanged (no guest file
in the diff; not rebuilt in Docker for this change). The test command:

    cd prover && cargo test --release -p host --test v2_offline

## What is not done

- The TN10 run (T1) is done. Its UNVAULT acceptance shows function only:
  the zk spend path is not sound (RISC Zero GHSA-g6qg-9j8p-7j87). It ran
  with the built binaries in place of `cargo run`, because the container
  runtime was down.
- A one-signature `unvault --sigs` is refused before proving. Since prover
  `a977259` the refusal is one clean line (`REFUSED, no proof started: ...`,
  exit code 3, test `o10` in `host/tests/v2_offline.rs`); before it, a panic
  (exit 101).
- OS-4 (addresses in the review), and whether the expected policy hash
  becomes mandatory (OS-3).
