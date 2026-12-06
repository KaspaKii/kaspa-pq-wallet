# SLH-DSA vault: an alternative implementation beside the zk design

KiiLabs, 5 December 2026. Testnet-10 only. In-script SLH-DSA-SHA2-128s, built
as an alternative implementation beside the zk design. The zk design stays the
design of record. The run records cited in section 11 are not part of this
repository.

**SLH-DSA-SHA2-128s is NIST security category 1.** That is stated here once
for the whole document and holds wherever this vault is described. The zk
design (ML-DSA-44) is category 2. The vault is quantum-resistant (ASSERTED:
its security rests on SHA-256 as FIPS 205 uses it); no stronger claim is made.

Marks, as everywhere in this repository: **MEASURED** (run, and named),
**MODELLED** (arithmetic, a model or a design argument), **ASSERTED** (read
from a standard, a vendor or a document, not checked here).

Status of this file: draft 1 was written, red-teamed (section 9) and revised;
this is the revised final. Section 10 lists what the red team changed.

## 1. What it is

A K-of-N vault, K at most 3, whose spend path verifies K SLH-DSA-SHA2-128s
signatures (FIPS 205, pure interface, empty context) directly in Kaspa script,
over the v0.1 journal digest the script rebuilds from introspection. No zkVM,
no precompile, no new opcode, no signer state. It keeps the timelocked
hash-preimage recovery (Path B) with its output binding and fee cap, and adds
two rules the zk v1 vault has or needs: one input only, and a fee cap on the
spend path. Signers sign offline: no signing key sits on the networked
machine.

It is the spike `spikes/slhdsa/` (measured on rusty-kaspa v2.1.0 and accepted
once on testnet-10, 30 October) turned into wallet code, with the product
rules added. Its verifier is the spike's, byte for byte (section 8, test U1).

| | zk vault v1 (design of record) | SLH-DSA vault (this) |
|---|---|---|
| Authorisation | K-of-N ML-DSA-44 proved in RISC Zero, checked by tag 0x21 | K-of-N SLH-DSA-SHA2-128s verified in script |
| NIST category | 2 | 1 |
| Trusted beyond script | RISC Zero guest, verifier, tag 0x21 (not sound today: RISC Zero GHSA-g6qg-9j8p-7j87, see `SECURITY.md`) | SHA-256 |
| K | up to 8 | 1 or 2; 3 only with an explicit flag (section 5) |
| Signer work | 15 to 32 minutes of proving per spend (MEASURED, repo) | about 0.1 s per signature with OpenSSL 4.1.1, M1 Max under load (MEASURED, 6 December); 1.75 s with the Python reference, idle (MEASURED, spike) |
| Signer state | none | none |
| 2-of-3 spend | compute 474,136, transient 893,664 (MEASURED, repo) | compute about 190,000, transient about 664,000 (MEASURED, spike; product figures in section 8) |
| Hardware signer | none tested | none tested |

## 2. Why the first cut is the v1 shape

The first cut is the two-path v1 shape (spend, Path B), not v2 (staged
unvault, veto, complete). Reasons:

1. **It is what was measured.** The spike's engine runs, NIST vectors and the
   testnet-10 spend are all v1-shaped. The smallest thing that works is the
   measured thing plus the product rules.
2. **v2 needs the staging binding, which is not adopted.** A v2 vault's
   protection rests on the staging shape (delay, veto row, cold, fee caps).
   Today only the zk guest checks it. An unpublished spike, spike (f), binds
   it in script and is verifier-agnostic, but adopting it is a separate design
   decision with its own preconditions (cold rule, delay floor). An SLH-DSA
   v2 built before that decision would have to reinvent it.
3. **Tiers need per-amount K in script.** The v2 policy sets K by amount. In
   script that means the redeem carries the signer blocks for the largest K
   and skips some by amount, at about 75 KB of redeem per block (MEASURED,
   spike). With K at most 3, the tier table is at most three distinct K.

### How v2 would layer on (MODELLED, not built)

- **UNVAULT.** The vault script's UNVAULT branch replaces the precompile with
  K signer blocks over the v2 journal digest (the 226-byte preimage), and
  binds the staging output exactly as spike (f) does: staging rebuilt from a
  template (tier delay chosen by the input amount, veto row proved against
  the veto root, destination count and digest free), output 0 its P2SH,
  `output 0 + unvault fee cap >= input`. The number of signer blocks executed
  is chosen by the same amount comparison that chooses the delay. Size: the
  largest tier's K signer blocks plus spike (f)'s fragment (about 1.3 KB of
  script, MODELLED from its +1,262 grams) plus the 226-byte journal rebuild,
  so a 2-signer UNVAULT is about the size of a 2-of-3 spend here.
- **VETO, COMPLETE, RECOVER.** Unchanged in kind. They live in the staging
  script and the RECOVER branch and use hash preimages and timelocks, not
  signatures, so they need no SLH-DSA.
- **Cold.** Spike (f)'s CRITICAL precondition is that a vault's cold must not
  itself be spendable through an unbound zk branch. An SLH-DSA vault has no
  zk branch, so it is a valid end of a cold chain. **The first practical use
  of this vault beside the zk design is as the cold for v2 vaults** (MODELLED;
  needs spike (f) adopted).
- **Offline signing.** HS-1's rule carries over: the signer rebuilds the
  staging script from the destinations it displays.

## 3. Script

```
OP_IF                                         spend path (selector 1)
    OpTxInputCount 1 OpNumEqualVerify         one input (WC-RT-70)
    out0 + out1 + max_spend_fee >= in         spend fee cap, in script
    journal rebuild -> M                      pqvault.journal_reconstruction_fragment, unchanged
    M' = 00 00 || M                           FIPS 205 pure interface, empty context
    K x signer block                          the spike's, byte for byte
OP_ELSE                                       Path B (selector 0)
    pqvault.path_b_fragment, bound            CLTV horizon, 32-byte preimage, one input,
                                              one output to the pinned script, fee <= cap
OP_ENDIF
OP_1
```

- **Journal.** The 161-byte v0.1 preimage: scheme byte, policy hash, this
  input's outpoint and amount, and both outputs (script and amount). The
  script rebuilds it from introspection; the signers sign its SHA-256. Exactly
  two outputs, as in v1.
- **Scheme byte 0x13**, "SLH-DSA-SHA2-128s in script, v1 shape". The spike
  used 0x13 spike-locally; it is now allocated here. 0x01 is ML-DSA-44, 0x02
  is reserved for Falcon-512, 0x03 is the token journal. 0x14 and 0x15 are
  reserved for SHA2-192s and SHA2-256s, which cannot be verified in script
  today (section 7).
- **Policy hash** = SHA-256(0x13 || K || N || pk_1 || ... || pk_N), each pk
  the 32-byte PK.seed || PK.root, sorted and unique (one policy, one hash).
  Slot i in the script is the i-th sorted key.
- **Signer block.** Slot check `previous < slot < N` (so K distinct signers),
  key cut from an N x 32-byte table, H_msg, FORS (14 trees), 7 hypertree
  layers of WOTS+ and XMSS, root compared with PK.root. Every F, H and T_l is
  Trunc_16(SHA-256(PK.seed || 0^48 || ADRSc || input)). Unchanged from
  `spikes/slhdsa/slh_script.py`.
- **Fee cap.** The spend path refuses a transaction whose fee exceeds
  `max_spend_fee`, fixed in the redeem for the life of the UTXO. Default
  5 KAS, bounds 1 to 50 KAS (section 9, T8).
- **Path B.** `pqvault.path_b_fragment` with the binding every vault since
  30 October has: after the horizon, the 32-byte preimage may pay exactly one
  output to the pinned script, from exactly one input, leaving at most
  `recovery_max_fee` (default 1 KAS) to the miner.

## 4. Offline signing (mirrors HS-1)

```
offline, per signer:  python3 -m wallet.slh.signer keygen <keydir>          -> slh-pubkey.json
online:   pq vault new --slh-dsa --pubkeys pk0.json pk1.json pk2.json -k 2
online:   pq vault fund <name> <amount>
online:   pq vault propose <name> --to <address>:<amount> [--change <address>]
                                                                             -> <name>-slh-request.json
offline:  python3 -m wallet.slh.signer sign <request.json> <keydir> <sig.json> \
              --expect-policy <hash> --expect-vault <address>
online:   pq vault spend <name> --sigs sig0.json sig2.json
```

- **keygen** makes one key per call, in its own directory (the ceremony
  shape; HS-1's OS-6 noted that a keygen making all N keys in one folder is a
  test convenience). The secret file is written 0600 and never overwritten;
  the public file is what leaves the signer.
- **sign** trusts nothing in the request it can recompute. It rebuilds the
  redeem script from the public fields, checks that its P2SH is the vault the
  request spends, recomputes the policy hash and checks it equals
  `--expect-policy` (mandatory here, unlike HS-1's optional argument, `docs/V2-OFFLINE-SIGNER.md`),
  checks that the vault address equals `--expect-vault` (mandatory; the
  policy hash names the signers, not the vault, red team T15), checks its own key is the policy entry at its slot, recomputes the journal
  digest from the outpoint, amount and outputs, refuses a fee above the
  vault's in-script cap, prints the review with every output as a Kaspa
  address and amount (HS-1's OS-4), then signs (hedged) and verifies its own
  signature before writing it.
- **External signers.** `signer digest` prints M' = 00 00 || M after the same
  checks, for an HSM or KMS that signs pure SLH-DSA with an empty context;
  `signer import` verifies the returned signature against the request and the
  public key and wraps it as a signature file. No external signer has been
  tested through this path in this repository.
- **Signing engine.** `keygen --backend auto` (the default) makes the key
  with OpenSSL's SLH-DSA (3.5 or later, on PATH or named by `PQ_OPENSSL`)
  when present, written by OpenSSL straight to `slh-key.pem`, 0600; the
  Python reference (`slh-key.json`) is the fallback, or chosen with
  `--backend reference`. `sign` uses the engine that made the key. Every
  signature, from either engine, is verified by the wallet's own FIPS 205
  code before it is written, so each OpenSSL signature is also a
  cross-implementation check. Interoperation is MEASURED both ways (tests
  o1 to o4): OpenSSL signatures verify in the wallet and spend in the
  script model, and reference signatures verify under OpenSSL.
- **Software keys sign testnet-10 only.** Both engines keep the key as a
  file on the signer's disk, and the Python reference is not constant-time
  and has had no review (spike R4), so `keygen` and `sign` refuse any other
  network. A value-bearing signer is an external FIPS 205 implementation
  (HSM) through `digest` and `import`.
- **spend** verifies every signature file, takes the K with the lowest slots,
  assembles the unlock, runs the exact spend through the metered engine model
  to get the script units, declares the covering compute budget plus one unit
  of margin, checks the relay fee floor, the fee cap and the block limits, and
  only then submits. It needs no key.

## 5. Limits and K

From the spike (MEASURED on v2.1.0, spike section 4): a signer block is about
74,800 B of redeem and 7,969 B of witness. The 250,000-byte signature-script
cap and the 1,000,000 transient limit bind.

- **K = 1 or 2: supported.** 2-of-3 keeps about 84 KB of signature script and
  336,000 transient grams of headroom (MEASURED, spike).
- **K = 3: only with `--allow-k3`.** 3-of-3 had 1,572 B of signature script
  and 5,276 transient grams to spare in the spike; the product rules add
  bytes and each extra key adds 32 B per block. A redeem cannot be edited
  after funding, so any tightening of the cap or of transient pricing would
  leave a 3-of-N vault spendable only through Path B. `pq vault new` refuses
  any policy whose worst-case spend does not fit with a margin (section 8 has
  the measured product figures).
- **K = 4: impossible** in one transaction (three limits fail, MODELLED,
  spike). Section 7 models a quorum chained over several transactions.
- **N at most 8**, the zk vault's own bound.

## 6. What this does not change

- The zk design stays the design of record. Nothing in `wallet/guest-wallet`
  or `prover/methods` changed, so no image ID moved.
- Path A, v2 and every existing vault address are unchanged. The SLH-DSA
  vault is a new descriptor type (`vault_type: slh1`) beside them.
- Testnet-10 only, as the whole wallet. No mainnet transaction.

## 7. Categories 3 and 5, and the K ceiling (MODELLED)

The SLH-DSA sets above category 1 use SHA-512 for H, T_l and H_msg (FIPS 205
section 11.2.2, ASSERTED), and Kaspa script has no SHA-512 opcode, so
categories 3 and 5 would need a consensus change, not a wallet change. The
model behind this section (an unpublished spike, 15 of 15 tests) assumes a
hypothetical SHA-512 opcode at 0xdb priced like OpSHA256. Every figure here is
MODELLED; the 128s rows reproduce the spike's figures from byte-identical
scripts, and the 192s and 256s scripts match the reference on 40 of 40 random
signatures each, with no NIST vector checked for those two sets.

| set | NIST category | signature | K = 1 unlock / transient | K ceiling in one transaction |
|---|---|---|---|---|
| SHA2-128s | 1 | 7,856 B | 82,896 / 332,596 | 3 |
| SHA2-192s | 3 | 16,224 B | 130,373 / 522,504 | 1 |
| SHA2-256s | 5 | 29,792 B | 197,373 / 790,504 | 1 |

- Transient mass (4 x transaction size against 1,000,000 per block) binds
  first for every set, 253 B of unlock before the 250,000 B signature-script
  cap. One step past the ceiling fails the cap and transient (and the
  244-item stack for 128s K = 4). The opcode's price barely matters: fees
  follow transient mass.
- **A quorum chained over K transactions,** one signature per transaction,
  with a 72-byte state in each hop's redeem and the body read back from the
  hop's own signature script (design a'), fits every limit for every set:
  about 83 kB and 0.167 KAS a hop at 128s, 131 kB and 0.263 KAS at 192s,
  198 kB and 0.397 KAS at 256s; a chain of K hops spans at least K blocks;
  at 128s K = 3 it costs 0.7 % more than one transaction. Carrying the body
  in the witness (design a) fails for 256s; covenant ids alone (design b)
  bind lineage, not the next script, so they cannot replace it.
- Its red team has two HIGH findings, both open: one signer can start
  chains that stall and are aborted, freezing the quorum path and bleeding
  up to about 0.32 KAS a cycle at 128s (proposed fix, not modelled: the
  last initiator may not start the next chain; default: do not ship
  chaining, keep single-transaction quorums at K <= 3 for 128s); and the
  category 3 and 5 route depends on a consensus change outside this
  project's control. The self-read has not run on a real engine (MEDIUM).

So: category 1 works today at K <= 3; category 3 or 5 would need a SHA-512
opcode in consensus, and then gives K = 1 per transaction, or K-of-N only
through the chained design once its HIGH finding is fixed and it passes engine
conformance.

## 8. Build and measurements

See section 11: the build, the engine conformance run on v2.1.0 and the
testnet-10 rehearsal, with their figures.

## 9. Red team of draft 1

Draft 1 was the spike's redeem with the spike's Path B, an offline signer that
signed the digest the request carried, K up to 3 by default and the change
defaulting to the vault itself. Findings:

| ID | Area | Finding | Rating | Resolution |
|---|---|---|---|---|
| T1 | Technical | A coordinator can show signers one spend and have them sign another if the signer takes the digest, the redeem or the vault from the request | CRITICAL | **Resolved.** The signer recomputes the redeem, its P2SH, the policy hash and the journal digest from public fields and the outputs it displays, and refuses any mismatch (tests U5 to U8) |
| T2 | Technical | Draft 1 kept the spike's unbound Path B: a revealed recovery preimage is a bearer instrument in the mempool | CRITICAL | **Resolved.** Path B uses the bound fragment every vault since 30 October uses: one input, one output to the pinned script, fee at most the cap (tests U10, U11; TN10 cases) |
| T3 | Technical | Two vault UTXOs signed for the same two outputs could be spent together, paying the outputs once and the rest to the miner (WC-RT-70); the spike's S9 allowed extra inputs | HIGH | **Resolved.** One input only, in script (test U9). Fee bumps re-sign instead, which is free of hazard because SLH-DSA keeps no state |
| T4 | Technical | The Python reference is not constant-time and unreviewed (spike R4); a signer using it for value can leak its key through timing | HIGH | **Resolved for scope, open for value.** The signer now uses OpenSSL's SLH-DSA by default where OpenSSL 3.5 or later is present, with the reference as the fallback; every signature is still verified by the wallet before it is written (6 December, tests o1 to o4). Both engines hold the key as a file, so both refuse any network but testnet-10. A value-bearing signer must be an external FIPS 205 implementation (`digest`/`import`); no hardware signer is tested (spike R3; C1 below) |
| T5 | Technical | Category 1 only; no route to 3 or 5 without a SHA-512 opcode (spike SLH R1) | HIGH | **Open,** with default: accept category 1 for this alternative, and keep the zk design for policies that need category 2 or higher. Model in section 7 |
| T6 | Technical | K = 3 sits on two limits, and the product rules and every extra key add bytes; a funded K = 3 vault is one pricing change from Path B only (spike R2) | HIGH | **Resolved.** K at most 2 by default; K = 3 needs `--allow-k3`, and `pq vault new` refuses any policy whose worst-case spend does not fit the cap and transient limit with a margin (test U12) |
| T7 | Technical | The verifier is an unreviewed spike port; a bug could accept a forgery or strand honest spends | HIGH | **Partly resolved, rest open.** The signer blocks are byte-identical to the spike's (U1), whose blocks passed NIST ACVP vectors and 212 differential probes in the engine; the product redeem is re-run on rusty-kaspa v2.1.0 (section 11) |
| T15 | Technical | Found in the TN10 rehearsal (MEASURED: vaults A and B, same signers, other recovery terms, one policy hash). The policy hash covers the signer set only, and the journal binds the policy hash and the outpoint, not the redeem; so a signature over a request naming a look-alike vault (same signers, recovery to someone else) verifies in the real vault's script, and change shown "back to this vault" goes to the look-alike. `--expect-policy` alone does not catch it | HIGH | **Resolved.** The signer requires `--expect-vault <address>` from the key ceremony and refuses any other vault; the wallet pins its own descriptor's address; the review marks an unpinned "own vault" output NOT PINNED (test U15; the testnet-10 rehearsal showed the refusal). A wider fix, a journal field committing to the redeem, would change the message format and is left to a future scheme byte |
| T11 | Operational | The SLH-DSA spend did not pass through `wallet/gate.py` (hours, device session, value cap, velocity), which assumes the zk pipeline's metadata. Rated MEDIUM in draft 1; the final TN10 rehearsal sent one at 01:1x UTC, outside the shipped policy's 07:00 to 19:59 UTC | HIGH | **Resolved (wallet S1).** `pq vault spend` holds it to the policy the v1 spend uses: hours and device session are checked before the request is read, and the gate runs before submit (network, value cap on what leaves the vault, hours, session, velocity, and the transaction binding taken when the review is printed). An accepted spend is counted in the velocity log. The gate's review hash checks the zk pipeline's `message_to_sign` and is skipped for this spend: its signers sign the journal digest the wallet recomputes from the outputs shown (T1). Recovery stays outside the gate, as for v1 Path B and v2 RECOVER (tests `SlhSpendIsGated`, `SlhRecoveryIsNotGated`) |
| C1 | Commercial, operational | No hardware signer is tested with this vault | HIGH | **Open (spike R3)**, default: evaluate one HSM that signs SLH-DSA-SHA2-128s through `digest`/`import` before any value. Until then this vault suits throwaway testnet keys only |
| T8 | Technical | The in-script spend fee cap is fixed for the life of the UTXO; a large rise in the relay fee could strand the spend path | MEDIUM | **Mitigated.** Default 5 KAS, about 15 times the measured 2-of-3 relay floor and 10 times the 3-of-3 floor; bounds 1 to 50 KAS at creation; Path B stays |
| T9 | Technical, operational | Change paid back to the same vault address keeps that vault's Path B horizon, so the change becomes recoverable at the old horizon | MEDIUM | **Mitigated.** `propose` takes `--change`; the default is the vault itself and prints the horizon; rolling to a fresh vault is `--change <new vault address>` |
| T10 | Technical | A key in two vaults: a signature over one vault's request is not valid for the other's UTXO (the journal binds the policy hash and the outpoint), but a signer might sign for a vault the operator did not mean | MEDIUM | **Resolved.** `--expect-policy` and `--expect-vault` are mandatory (the zk signer keeps its optional argument); see T15 |
| T12 | Technical | The declared compute budget comes from the Python model; if the engine counts more, the node rejects | MEDIUM | **Mitigated.** Engine and model agree to the unit (spike S1; re-checked in section 11); one budget unit of margin is declared; the budget is not signed, so a rejected spend can be resubmitted with more without re-signing |
| O1 | Operational | Stateless keys copy safely, so copies proliferate: every backup is a full signing key | MEDIUM | **Open, ceremony matter.** Per-signer keygen, 0600 files, one key per directory; backup policy belongs to the key ceremony doc |
| O2 | Operational | The Path B preimage sits in the descriptor on the networked machine, as for v1 | MEDIUM | **Pre-existing, unchanged.** Split it with `wallet.tn10.custody` as v1 does |
| O3 | Operational | Testnet acceptance is on kaspad 2.0.1; the mainnet release is 2.1.0 | MEDIUM | **Mitigated.** Engine conformance runs on v2.1.0; TN10 shows relay and mining only |
| O4 | Operational | The shared TN10 node and the main funding wallet are used by another testnet-10 run at the same time; UTXO selection can collide | LOW | **Mitigated.** One small funding transaction, sequential steps, retry on a conflict |
| R1 | Commercial | 0.33 to 0.5 KAS relay floor and one spend per block network-wide (MEASURED, spike); not for frequent payments | MEDIUM | **Accepted.** Treasury cadence only, the same block share as Path A |
| R2 | Commercial | Two implementations double the review scope | MEDIUM | **Open,** default: review first only the implementation that is to hold value |
| L1 | Legal | Public description risk: an "alternative" must not read as a stronger-security upgrade; category 1 must be stated wherever it is described | MEDIUM | **Resolved.** The category sentence opens this document and the public README's description of this vault, which calls it an alternative, never an upgrade |
| L2 | Regulatory | Export control on cryptographic software | LOW | **ASSERTED, counsel to confirm.** SLH-DSA is a published NIST standard, and this code goes out as source in the wallet's public release; no change to the wallet's position |
| L3 | Regulatory | Custody regulation | LOW | Self-custody software, testnet only, no service, no asset issued |
| L4 | Legal, IP | SLH-DSA is a NIST standard (FIPS 205); the in-script construction is KiiLabs' own work | LOW | No third-party code copied; the reference is KiiLabs' own port of FIPS 205 |
| K1 | Competitive | A native PQ signature opcode in Kaspa would make in-script SLH-DSA obsolete | LOW | **Accepted.** It is a bridge that needs no consensus change; Path B covers a migration |
| T13 | Technical | Witness items are length-checked from below only; a relay can pad a witness and raise its mass (spike R9) | LOW | **Accepted.** Cannot change a verdict or a txid |
| T14 | Technical | Empty FIPS 205 context (spike R13) | LOW | **Accepted for interoperability** with external signers that take no context. The journal digest already carries the scheme byte and policy hash |

Every CRITICAL is resolved. Of the HIGH findings, T3, T6 and T15 are
resolved; T4 is resolved for testnet and open for value; T5 (category)
and C1 (hardware) are open, with defaults; T7 is partly open. None is dropped.

## 10. What the red team changed (draft 1 to final)

- Path B: unbound to bound (T2).
- One input only, and an in-script spend fee cap (T3, T8).
- Signer: recompute everything, mandatory expected policy hash, addresses in
  the review, reference backend testnet-only, external `digest`/`import` path
  (T1, T4, T10, C1).
- K = 3 behind a flag with a fit check at creation (T6).
- `--change`, with the horizon printed (T9).
- Mandatory `--expect-vault` in the signer, after the rehearsal showed two
  vaults with one policy hash (T15).
- One budget unit of margin (T12).

## 11. Build, measurements and rehearsal

### Build

`wallet/slh/` (engine model, FIPS 205 reference, verifier generator, parameter
sets, vault, offline signer, CLI, conformance fixture generator), dispatch in
`wallet/cli.py` (`vault new --slh-dsa`, `propose`, `spend --sigs`, `recover`,
`drill`; `sign-request`, `unvault`, `veto` and `complete` refuse an SLH-DSA
vault), `wallet/test_slh_vault.py`, `wallet/conformance/slh_vault_conformance.rs`
and two lines in `wallet/conformance/run.sh`. `prover/` and `wallet/guest-wallet`
are untouched. The parameter set is pluggable (`wallet/slh/params.py`): 192s
and 256s are listed with scheme bytes 0x14 and 0x15 reserved and refused,
because script cannot verify them.

- Python: `wallet/test_slh_vault.py` 19 of 19 pass, tests U1 to U15
  (MEASURED).
- Engine conformance on a clean `git archive` of rusty-kaspa v2.1.0 (commit
  `01b532e8`), `make conformance`: 78 of 78 across 11 suites, the new
  `slh_vault_conformance` 10 of 10 (V1 to V9, M1), and the spike suite 12 of
  12 on the same archive (MEASURED on the development tree; the log is not
  part of this repository). Engine script units equal the Python model's to
  the unit on every honest, at-cap and Path B spend; the
  consensus masses equal `pqvault.transaction_masses` on all six M1 spends.

M1, at the budget the wallet declares (MEASURED in the engine; units vary by
key, sizes do not):

| spend | redeem B | unlock B | units | budget | compute | transient | sig-script headroom B | transient headroom |
|---|---|---|---|---|---|---|---|---|
| 1-of-3 | 75,003 | 82,979 | 1,270,410 | 128 | 96,773 | 332,932 | 167,021 | 667,068 |
| 2-of-3 | 149,799 | 165,745 | 2,469,263 | 247 | 191,439 | 663,996 | 84,255 | 336,004 |
| 3-of-3 | 224,595 | 248,511 | 3,655,038 | 366 | 286,105 | 995,060 | 1,489 | 4,940 |

### Rehearsal on testnet-10

On kaspad 2.0.1, three throwaway vaults (the run records are not part of
this repository): A (2-of-3, the full offline-signer flow), B (2-of-3, short
horizon, Path B),
C (3-of-3, `allow_k3`, 1 KAS spend fee cap, keys in memory). 6 of 6 expected
acceptances are in the virtual chain with every output accounted for, and 12
of 12 expected refusals were refused with the node's reply kept (MEASURED,
by a node check of every transaction):

- accepted: three fundings; the honest 2-of-3 spend by `pq vault spend --sigs`
  from two offline signature files; the 3-of-3 spend at exactly the fee cap
  (relayed and mined within seconds, so K = 3 works on a live node); the
  honest Path B recovery after the horizon by `pq vault recover -y`;
- refused: wrong signature (R bit; a WOTS+ chain value advanced one step),
  fewer than K, one signer twice, a signature under another slot, two
  tampered outputs, a 3-of-3 spend one sompi over the fee cap, recovery not
  yet final, recovery with its lock time below the horizon, recovery one
  sompi over its cap, and recovery paid to another script.

The rehearsal found T15 (section 9). Testnet acceptance on kaspad 2.0.1 is
not mainnet-release evidence; the v2.1.0 result is the conformance run.

## 12. Adversarial review, 6 December

A fresh-eyes review that did not start from this document's conclusions read the verifier,
the engine model, the binding, Path B and the signer against FIPS 205 and the rusty-kaspa
script engine source, and ran its own probes. It is not the independent review T7 asks for:
it was run inside this project. Its findings and what was done:

| id | finding | rating | status |
|---|---|---|---|
| F1 | Path B carries the whole redeem, so its relay floor is 0.15, 0.30 and 0.45 KAS at K = 1, 2, 3 (MEASURED), against a 1 KAS cap (2.2x headroom at K = 3) and an allowed 0.1 KAS cap that could never relay | HIGH | **Resolved.** A new vault's recovery cap must be at least twice the recovery's own relay floor (`new_descriptor`); `vault new` sets it to ten times the floor rounded up to whole KAS, at least 1 KAS: 2, 4 and 5 KAS at K = 1, 2, 3 for 3 keys. The floor is in the descriptor's `fit` and printed. The higher cap is also what a holder of a leaked preimage could burn after the horizon (owner question D30) |
| F2 | The address decoder ignored payload bytes past the 33rd, so a look-alike string could pay another script, ground to match the displayed tail in thousands of tries (MEASURED) | MEDIUM | **Resolved.** Only the canonical spelling decodes (exact length, re-encodes to the same string), for every wallet version; request outputs must be `kaspatest:` addresses |
| F3 | The signed message does not cover lock time, sequence, payload or output covenant bindings, so anyone holding the K signatures, or a miner, can publish a variant with another transaction id; no value moves differently | LOW | **Accepted, open.** Pinning covenant ids in script changes the redeem; left for the next script revision |
| F4 | A horizon of 0 or below opened Path B at once (lock time 0 is pushed as OP_0) | LOW | **Resolved.** The horizon must be a DAA score above 0 and under the time threshold; `vault new` refuses `--recovery-blocks` of 600 or less |
| F5 | `build_recovery` sent recoveries the model refused, and treated DAA equal to the horizon as open | LOW | **Resolved.** It refuses on any script error before the preimage is used, and opens only once the DAA score is past the horizon |
| F6 | The engine model did not refuse a time lock checked against a DAA lock time, as the engine does | LOW | **Resolved** in `wallet/slh/engine.py` |
| F7 | `signer digest` labelled M' as the input for a pure-interface signer; such a signer needs M and adds 00 00 itself | LOW | **Resolved.** `digest` prints M for a pure-interface signer and M' for an `slh_sign_internal` one; test r5 imports a pure signature over M |

Found sound (the review's own marks): index arithmetic for the tree, leaf, all 14 FORS indices
and the address fields against the reference on 302 digests, and the WOTS+ layer on 12 boundary
messages (MEASURED); the full signer block refused all 300 random invalid signatures
(MEASURED); slot order, key uniqueness, the binding and the Path B rules (ASSERTED, read); a
3-of-8 vault fits with 1,007 B under the signature-script cap (MEASURED in the model). Tests r1
to r5 cover the fixes. After them the engine conformance on v2.1.0 is again 78 of 78, the
SLH suite 10 of 10 with engine units equal to the model's (MEASURED,
`results/2026-12-06-slh-review/`).
