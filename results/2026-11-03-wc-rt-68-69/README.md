# WC-RT-68 and WC-RT-69 fixed, 3 November 2026

Owner: KiiLabs. Engine: clean `git archive v2.1.0` (01b532e8), the release on
mainnet. Python 3.13 on macOS. Testnet only.

Evidence marks: MEASURED (the run produced it), MODELLED (a mass model),
ASSERTED (reasoned).

## What landed

**WC-RT-69 (LOW), relay fee no longer prices storage.** The v2.1.0 mempool
prices the relay fee on `fee_mass = max(compute_mass, normalized_transient_mass)`
and leaves storage out of the floor on purpose
(`mining/src/mempool/check_transaction_standard.rs`: "Storage mass does not
require an additional relay-fee floor here since storage growth is sufficiently
protected even under worst-case block-limit usage"). `gate_spend` and
`fees.estimate_fee` priced the floor on `max(compute, transient, storage)`
instead, so the local gate refused spends the network relays. Recovering a
0.03 KAS vault was the reported case (MEASURED by the wallet's own model:
storage 52,172 g, so the old floor 5,217,200 sompi exceeded the 3,000,000
sompi the vault held; the mempool's floor is 406,000 sompi). The gate now
prices `min_relay_fee_sompi(m["fee_mass"])`. Storage stays a hard block-fit
limit and stays in the `normalized` figure the mass report prints. The
consensus `normalized_max` that includes storage is untouched: this is only
the relay floor.

**WC-RT-68 (MEDIUM), a roll's change vault is no longer a bare P2SH to the
signer.** The proposal schema takes an optional `roll_target` block with the
same fields as `vault`: image id, control id, recovery hash, horizon, and the
Path B destination and fee cap. `validate` re-derives the change address from
those params and refuses a proposal whose change output does not pay exactly
that vault, so a coordinator cannot name one vault and roll into another.
`render_human` prints the roll target's own recovery story: the re-derived new
vault address, the Path B destination as an address, its fee cap, the absolute
DAA horizon, and whether Path A is single or multi input. An absent
`roll_target` is stated in the review as an unknown recovery story rather than
silently rendering a P2SH. The new vault address shown is re-derived from the
params, not read from the output, so the two cannot drift apart.

## Tests

- `python-suite.log`: 390 tests OK (MEASURED). Six new ones cover these two
  findings: the storage-dominated 0.03 KAS recovery is now accepted at the
  mempool's floor and was unbroadcastable at the old one; `fee_mass` leaves
  storage out while `normalized` keeps it; a roll target round-trips, renders
  its destination, cap and horizon; a roll target renamed to another vault or
  rebound to another destination is refused; an unbound roll target renders
  UNBOUND; an absent roll target is stated.
- `engine-conformance-v2.1.0.log`: 68 of 68, 10 targets, exit 0 (MEASURED).
  Nothing skipped. This is the full suite including the bound Path B and
  staging tests and the real-receipt anchors, re-run after the two fixes. The
  guest is unchanged here: WC-RT-68 and WC-RT-69 are wallet-side, no image id
  moves.

## Files

| File | What it is |
|---|---|
| `python-suite.log` | The whole wallet suite, 390 tests |
| `engine-conformance-v2.1.0.log` | 68 of 68 against a clean v2.1.0 archive |

Note, 5 December 2026: absolute checkout paths in `python-suite.log` were
made repository-relative after the run. Nothing else in the log changed.
