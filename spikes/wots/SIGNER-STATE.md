# Signer state for the in-script LMS vault (spec v1.0)

KiiLabs, 2026-10-30.

**Status.** Draft 1 had a separate adversarial review by the project on 2026-10-30,
which raised 27 findings: 3 CRITICAL, 7 HIGH, 11 MEDIUM and 6 LOW. Every
CRITICAL and HIGH finding is resolved in this version or listed in section
12 as open; the appendix maps each finding to where it went.

**Scope.** The in-script LMS design measured in `FINDINGS.md`, which is not
adopted. This spec states what a signer must do for spike
risk R1 to be acceptable. Nothing here is built.

**Claims.** Signatures are RFC 8554 format. A software signer under this
spec does not conform to NIST SP 800-208, which expects stateful hash-based
keys to be generated and used inside a validated hardware module that
exports no private keys (stated from SP 800-208, not re-read).

## 1. Invariants and blast radius

A signature reveals, on each of 67 hash chains, one position from which
anyone can hash forward. Two signatures on one leaf reveal the lower position
of each pair. Forging any message then costs 2^40 or fewer hash trials for
about 21% of leaves, 2^61.5 at the median (FINDINGS section 7, modelled).

- **I1. One signature per leaf.** For every tree identifier I and leaf q, the
  signer computes at most one signature. It is only ever released as those
  exact stored bytes.
- **I2. A counter that only moves forward.** On every device that holds a
  tree's secret, the next-leaf counter only moves forward. That holds across
  crashes, restarts, updates, downgrades, restores and copies.
- **I3. Only messages the signer built.** The signer signs only an M it
  built itself, inside its signing boundary, from a spend it validated
  (section 4).

**Blast radius.** One reused leaf lets anyone forge that slot's signature on
any M. The slot is then compromised in every redeem that embeds its root,
for the whole life of the tree, not only until one UTXO is spent. A silently
compromised slot turns a 2-of-3 into a 1-of-2 against the attacker. A fault
that hits every signer at once, such as a shared bug or a fleet-wide
snapshot revert, can compromise K slots together, and that loses the vault.

## 2. The signing boundary

The **signing boundary** is the process or device that does all of this:

- holds SEED and the state;
- parses the spend and displays it for review;
- builds M, reserves a leaf and signs.

These steps never cross a process or device line, because host malware can
otherwise rewrite the spend after review.

- **Software signer.** The boundary is the signer process on its host, so
  host compromise is slot compromise. Say so to the operator.
- **HSM signer.** Either the HSM parses the spend and shows it on a trusted
  display, or the host is documented as trusted for that slot (section 9).
- **Review.** The signed message is exactly M, the script's journal digest.
  The display and M are built from the same parsed fields. The repo's
  existing review hash (`wallet/review.py`, "pq-review-v1") does not apply
  to this path: the script cannot rebuild it.

## 3. State

**Per tree:**

| Item | Size | Notes |
|---|---|---|
| SEED | 32 B | Secret, one per device (section 7). Chain secrets are derived as in RFC 8554 Appendix A: x_q[i] = H(I \|\| u32(q) \|\| u16(i) \|\| 0xff \|\| SEED) |
| I | 16 B | Public tree identifier; unique per device registry |
| h, LMS and LM-OTS types | | Public: LMS_SHA256_M32_H10 or H15, LMOTS_SHA256_N32_W4 |
| slot record | 48 B | Public: I \|\| root, as embedded in the vault redeem |
| range | | The leaf range this device may sign, sealed with SEED (section 7) |
| reserved_high | u32 | Durable reservation high-water mark (section 6) |
| next_q | u32 | Next leaf; always < reserved_high |
| log | per leaf | q, M, outpoint, status (reserved, released or burned), and the **full signature bytes**, about 2.5 KB at h=10. Hash-chained and MACed |

**Per device:** a registry keyed by (I, root, SEED fingerprint). It has no
import or export path. Keygen refuses an I that is already registered, and
a tree serves exactly one vault lineage.

**Protecting SEED:**

- encrypted at rest, in storage bound to this device: Keychain items set to
  ThisDeviceOnly and non-synchronizable on macOS;
- in memory: pages locked with mlock, core dumps disabled, and the process
  excluded from crash reporters;
- public tree nodes cached, so that building an authentication path never
  derives every leaf's secrets again.

**Randomizer.** C is 32 bytes from the system CSPRNG, as RFC 8554 Algorithm
3 specifies. Idempotency comes from stored bytes, so no deterministic C is
needed. That also keeps HSMs, which choose C themselves, in scope.

## 4. Request validation

A signing request carries the full spend, never a digest:

- the spent outpoint and its amount;
- both outputs as full scripts;
- for a change output to a vault, the next vault's complete redeem
  parameters.

The signer then checks, through its own node:

1. **The source vault.** The spent UTXO exists, its script is the P2SH of a
   vault this signer enrolled in, and the amount matches.
2. **The next vault.** It recomputes the P2SH from the supplied parameters
   and checks:
   - its own (I, root) is in its own slot;
   - the other slots hold the roots pinned at enrolment;
   - K, N, h, the scheme and the recovery hash match their pinned values;
   - the recovery lock time is at least the current DAA score plus the
     minimum horizon.
3. **One M.** It builds M from the same parsed fields it displays.
4. **Outstanding signatures on this outpoint.** If it already signed a
   different M for the same outpoint, it shows the earlier outputs and
   requires an explicit acknowledgement that either spend may execute.
   Resuming the same M and rebroadcasting the same bytes is preferred.
5. **No mergeable twins.** It refuses an M whose output pair equals the
   output pair of an outstanding M for another outpoint, and the change
   script is made unique per spend. Inputs are not bound, so two such spends
   can be merged into one transaction that turns a whole input into fee.
6. **Parents at depth.** It signs a spend of a UTXO created by an earlier
   vault spend only once that parent is accepted at depth. Inputs are
   unbound, so a parent can be re-issued under a new txid.
7. **Ignore leaf hints.** Any q or path supplied in the request is ignored.

## 5. Signing procedure

1. Validate the request (section 4).
2. **Idempotency.** If the log holds a released signature for this tree and
   this M, return those stored bytes and stop. If the stored bytes are lost,
   the leaf counts as used and a fresh leaf is taken.
3. **Lock.** Take the tree's exclusive, single-writer lock. If the lock
   cannot be taken, fail; never continue without it. Exactly one signing
   process per tree; no pre-fork workers holding tree state.
4. **Read the state** from storage inside the lock, never from a cached
   copy. Refresh the external high-water mark (section 6), and set
   q = max(next_q, mark).
5. **Reserve.**
   - If q + 1 > reserved_high, durably write reserved_high = q + B first,
     with B = 16.
   - Append {q, M, outpoint, reserved} to the log durably, then set
     next_q = q + 1.
   - Refuse if q is outside this device's range or within the last R leaves
     of the tree, unless the spend is a sweep (section 6).
6. **Sign.** Draw C, derive the chain secrets for q, and compute the
   signature.
7. **Verify twice before release:**
   - with the reference verifier against the root;
   - by executing the full unlock against the real transaction context in
     the consensus engine, the route the conformance harness already uses,
     as an independent implementation.

   On any failure, mark the leaf burned, halt the tree and diagnose. A wrong
   signature can expose chain positions below the correct ones, and a
   common bug would burn a leaf on every retry.
8. **Store, then release.** Store the full signature bytes with status
   released, durably, then release them. Drop the lock.

The signer never computes a second signature on a leaf whose status is
reserved, released or burned.

## 6. Counter monotonicity: storage, restores, copies

**State and SEED are one unit.**
- The state carries I and a fingerprint of SEED.
- Missing, corrupt or mismatched state is fatal.
- The signer never initialises a counter for an existing SEED.

**External high-water mark.** Before every reservation, q is at least one
more than the highest leaf for this I that has been seen:
- on chain or in the mempool, through an indexer of spend witnesses (open
  item O1);
- in reports from the coordinator;
- in reports from peer signers.

A jump of more than 64 leaves driven by reports needs operator approval, so
a hostile coordinator cannot burn the tree that way. Tripwire: a UTXO of
this vault lineage that moved with no logged spend halts every tree in it.

**Where state may live.**
- On a local internal disk only.
- Never in a VM, a container that can be snapshotted, a vTPM, or a network
  or synced filesystem, unless the state is bound to a physical monotonic
  counter.
- State and SEED are excluded from OS backups (`tmutil addexclusion`,
  NSURLIsExcludedFromBackupKey).
- The log head is anchored in a monotonic hardware counter where one exists.

**Durable writes.** Every durable write in section 5 uses the strongest
flush the platform has:
- **Darwin:** F_FULLFSYNC on the file and on its directory. A plain fsync
  does not flush the drive cache.
- **Linux:** fsync on the file and on its directory.
- **SQLite:** `synchronous=FULL`, and on Darwin also `fullfsync` and
  `checkpoint_fullfsync`.

Because reservations are made in blocks, a lost write costs leaves, never a
reuse. A torn log tail counts as a consumed block. The repo's
`write_secret_file` (`wallet/harden.py`) is not atomic or durable enough for
this counter and must not be reused for it.

**Updates.** The state keeps one permanent location and format, or moves by
a one-way migration that destroys the old copy. A downgrade test proves that
an old version cannot read a stale counter.

**Exhaustion.**
- The signer refuses ordinary spends once next_q reaches 2^h - R.
- The last R leaves (default 8 per signer) are kept for sweep-only spends
  to a recomputed next vault.
- Leaves are per tree, across every UTXO and every vault that embeds the
  root. A roll costs one leaf per signer per UTXO. Dust sent to a published
  address is never spent automatically.
- Retired trees are kept until every address that embeds them is empty.

## 7. Backup and restore

- **Default: no backup of SEED or state.** A lost signer means a lost slot.
  The vault survives on its spare slots and is then rolled with a
  replacement. This needs N >= K + 1, ideally K + 2, with signers in
  separate sites and administrative domains. That separation also limits a
  correlated restore. Recovery of a lost quorum is Path B; see open item
  O3.
- **Option: disjoint ranges with independent secrets.** One root, two
  devices, two independent SEEDs:
  - device A derives the leaves in [0, 512) from SEED_A, and device B the
    leaves in [512, 1024) from SEED_B;
  - the tree is built once, in a ceremony, from the exchanged public leaf
    keys;
  - each device's range bounds are sealed with its secret, and it refuses
    any q outside them;
  - neither device can sign in the other's range.
- **Forbidden:**
  - copying a SEED;
  - restoring a counter and skipping ahead by a guessed margin;
  - "disjoint ranges" that share one SEED.

## 8. K-of-N sessions, caps and fees

- **Per tree:** a global cap on signatures, counted from log entries, not
  wall-clock time. Only an operator can reset it, and hitting it raises an
  alert.
- **Per outpoint:** a cap on outstanding Ms, default 4, kept in the
  outstanding log.
- **Fee bumps:** add a fee-paying input of exactly the extra fee instead of
  re-signing. The spend has exactly two outputs, so the whole value of that
  input becomes fee. Kaspa replace-by-fee for these spends is untested (open
  item O6).

## 9. HSM profile

- **Parameters:** LMS_SHA256_M32_H10 or H15 over LMOTS_SHA256_N32_W4. An HSS
  signature must have L = 1, with its HSS prefix stripped before the
  witness is built.
- **Division of work:** the HSM chooses q and C. The host logs {request, M,
  pending} before the call and {q, full signature} after it. Idempotency
  comes from the stored bytes only; the host never asks for the same M
  twice.
- **Before enrolment:** a vendor statement, plus tests, that LMS keys cannot
  be backed up, restored, synchronised across a cluster or cloned. Cluster
  replication is disabled for these keys.
- **Not yet verified:** that any particular HSM meets this (open item O2).

## 10. Detection and incident response

- **Detection.**
  - The coordinator and an independent watcher check (I, q) uniqueness for
    every signature they receive, see in the mempool or see on chain.
  - Any q on chain that the signer's log does not hold is an incident.
- **Response.**
  - Stop the tree.
  - Roll every vault that embeds that root, at priority fee.
  - Assume the attacker can sign for that slot.
  - If K slots are affected, the vault is lost unless the roll confirms
    first.
- **Privacy.** On-chain q values reveal each slot's usage and its time to
  exhaustion.

## 11. Tests a build must carry

1. Concurrency: 100 parallel requests on one tree yield 100 distinct q.
2. A crash at every step of section 5: no leaf ever yields two different
   signatures.
3. A power cut with real flush semantics, on real hardware or with
   dm-log-writes.
4. Missing, corrupt or mismatched state is fatal.
5. A snapshot revert and a second copy are caught by the external mark.
6. A downgrade cannot read a stale counter.
7. A re-request returns the stored bytes, across a software version change.
8. An injected fault in signing or in C is never released, burns its leaf
   and halts the tree.
9. A substituted next vault is refused: wrong root, wrong recovery hash,
   past lock time.
10. A mergeable twin is refused.
11. An external-mark jump above the cap waits for an operator.
12. Exhaustion: refusal at 2^h - R; a sweep is allowed in the reserve.
13. The HSM profile tests of section 9.

## 12. Open items (not resolved by this spec)

- **O1 (from finding 2, CRITICAL dependency).** The external high-water mark
  needs an indexer of spend witnesses by tree identifier. rusty-kaspa does
  not index spend witnesses (from memory). Until one exists, the mark rests
  on coordinator and peer reports, and a correlated restore of every signer
  is not caught.
- **O2 (from finding 8, HIGH; spike risk R3).** No HSM has been tested, and
  vendor behaviour on state, backup and clustering is unverified.
- **O3 (from finding 10, HIGH). Closed later on 2026-10-30 for new vaults
  (WC-RT-65); text as raised:** Path B binds no outputs. A recovery spend
  publishes the preimage in the mempool, and anyone can replace it with a
  spend to themselves. DAA-score horizons also shorten if blocks per second
  rise. This affects the main vault's Path B, not only this design. The fix
  belongs in the redeem script: bind the recovery output's script and
  amount, use a fresh recovery hash per instance, and leave a margin on the
  horizon. That is outside this spec.
- **O4 (from finding 18, MEDIUM). v1 Path A of new vaults now takes one input
  (WC-RT-70); this design is unchanged.** Inputs are unbound, so identically
  shaped spends can be merged into one transaction and a whole input becomes
  fee. Path A's journal has the same property. Section 4 mitigates it at
  the signer; the redeem-level fix, binding the input count or every
  outpoint, is outside this spec.
- **O5 (from finding 21, MEDIUM). Since measured in `spikes/slhdsa/`; text as
  raised:** A stateless alternative,
  SLH-DSA (FIPS 205), has not been modelled. Rough arithmetic for
  SLH-DSA-SHA2-128s:
  - about 2,100 hashes per verification;
  - a 50 to 60 KB redeem per signer;
  - witness packing required;
  - perhaps 4 to 8 times this design's mass.

  It would carry no signer state at all. Model it before risk R1 is accepted.
- **O6 (from finding 24, LOW).** Replace-by-fee for these spends is untested
  on testnet-10.

## Appendix: red-team record (2026-10-30)

| # | Severity | Finding | Where it went |
|---|---|---|---|
| 1 | CRITICAL | No single-writer rule; racy read-modify-write reuses leaves under concurrency | Resolved: section 5 steps 3 and 4; test 1 |
| 2 | CRITICAL | I2 cannot be enforced from local storage: snapshots, OS copies, reinstalls, vTPM rollback | Resolved: section 6 (one unit with SEED, external mark, storage rules, MACed log); test 5. Indexer dependency open as O1 |
| 3 | CRITICAL | Next-vault and source-vault checks missing; the change can be redirected | Resolved: section 4 checks 1 and 2; test 9 |
| 4 | HIGH | Durability primitives under-specified; storage that lies | Resolved: section 6 durable writes, block reservation; test 3 |
| 5 | HIGH | Idempotency stored a hash only; recomputing with a deterministic C can make a second valid signature | Resolved: full signature stored, no recompute, random C (sections 3 and 5); test 7 |
| 6 | HIGH | Disjoint ranges sharing one SEED are a clone | Resolved: independent secrets per range (section 7) |
| 7 | HIGH | Trust boundary undefined; existing review hash does not apply | Resolved: section 2 |
| 8 | HIGH | HSM integration assumed | Resolved as a profile (section 9); vendor behaviour open as O2 |
| 9 | HIGH | Blast radius understated; no incident response | Resolved: sections 1 and 10 |
| 10 | HIGH | Path B unsafe as a backstop: preimage replaceable in the mempool, DAA horizons | Open as O3 (redeem-level, affects the main vault too) |
| 11 | MEDIUM | Unbroadcast and abandoned signatures stay valid | Section 4 check 4; section 8 per-outpoint cap |
| 12 | MEDIUM | Exhaustion arithmetic: leaves are per tree, not per UTXO | Section 6 exhaustion; FINDINGS corrected |
| 13 | MEDIUM | Leaf-burn caps do not bound what they claim | Section 8: global cap counted from the log |
| 14 | MEDIUM | Verify-before-release shares failure modes; no halt | Section 5 step 7: engine verify and halt; test 8 |
| 15 | MEDIUM | State keying and multi-vault tree reuse | Section 3 device registry; one tree per lineage |
| 16 | MEDIUM | Updates and downgrades | Section 6 updates; test 6 |
| 17 | MEDIUM | SEED protection | Section 3 |
| 18 | MEDIUM | Identically shaped spends can be merged | Section 4 check 5; test 10; redeem-level fix open as O4 |
| 19 | MEDIUM | Test list incomplete | Section 11 |
| 20 | MEDIUM | SP 800-208 and regulatory claims | Header claims; section 2 |
| 21 | MEDIUM | Stateless alternative not evaluated | Open as O5 |
| 22 | LOW | k_C derivation unspecified | Removed: C is random (section 3) |
| 23 | LOW | No spare slots in 2-of-2 or 3-of-3 | Section 7: N >= K + 1 |
| 24 | LOW | Fee input value; replace-by-fee untested | Section 8; O6 |
| 25 | LOW | Child spends after parent re-issue | Section 4 check 6 |
| 26 | LOW | Wording (I1, derivation, slot record, leaf hints) | Sections 1, 3, 4 check 7 |
| 27 | LOW | Privacy of on-chain q | Section 10 |
