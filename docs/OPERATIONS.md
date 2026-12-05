# Operations

Version 1.0, 5 August 2026. The half of this system that is untested rather
than unproven. The cryptography has been exercised on a live network; the
procedures below mostly have not, and saying so is more useful than pretending
otherwise.

## Roles

**Signers.** Hold policy keys. K of them authorize a spend. They sign a
proposal offline and never see a coordinator's machine.

**Coordinator.** Collects signatures, drives the prover, broadcasts. By design it holds
no keys (the testnet tooling does not yet separate them) and cannot move funds alone. The guest computes the spend amount itself
and selects the tier from it, so a compromised coordinator cannot buy a smaller
quorum for a larger amount.

**Vetoers.** Hold veto secrets. M of them can stop a staged spend and send it
to a pre-committed cold script. They cannot redirect it anywhere else, which is
what makes veto authority safe to give to people you would not trust to move
funds: compliance, audit, a board member.

**Watchtower operator.** Runs a read-only process that alarms on an unvault.
Holds nothing. The delay window is not a control unless somebody is watching
it.

**Recovery share holders.** Hold Shamir shares of the Path B preimages. They
are not a signing quorum and should not overlap heavily with one.

## The normal path (v2)

    pin the vault  ->  fund  ->  pin a proposal  ->  sign offline (K signers)
    ->  prove  ->  UNVAULT  ->  the delay elapses  ->  COMPLETE

Two things about the ordering are not negotiable, because both are enforced by
addresses that cannot be edited after funding. The vault address commits to the
policy and the recovery parameters. The staging address commits to the exact
destinations, the delay, the veto set and the cold script. Anything recomputed
differently at a later step produces a different address and an unspendable
UTXO, which is why both artefacts are written once and re-read rather than
recomputed.

Every command re-verifies the policy hash from the recorded ladder and keys
before it does anything, so a descriptor edited by hand fails loudly.

## Before every broadcast

Run the exact bytes through the real script engine. This has caught real bugs,
including one that had left Path B unspendable (WC-RT-22), and it costs a few
seconds:

    cargo test -p kaspa-txscript --test tn10_anchor_conformance \
        --test v2_anchor_conformance --test witness_control_conformance

The builders also refuse locally on any of the three block mass limits or an
underpaid relay fee. Read the mass line; a v1 spend sits near 474k of the 500k
compute limit and there is no room to pad anything.

## Monitoring

    python3 -m wallet.v2.watchtower <watch.json>

It alarms on an unvault, counts down to the earliest completion height, and
distinguishes a completion from a veto from something it cannot explain. An
unvault the treasury did not initiate means K keys are compromised, and the
countdown is the time available to act. The response is a veto, not an
investigation; investigate afterwards.

## Incidents

**An unvault nobody authorized.** Veto immediately. Do not wait to establish
which keys leaked. The cold script is pre-committed, so a veto cannot make
things worse. Then treat all N policy keys as compromised and roll to a new
vault with a fresh key set.

**The verifier stops accepting our receipts.** This is the scenario Path B
exists for. Confirm with an engine conformance run against the new release
before concluding it. If Path A really is dead, recover through Path B after
the horizon, using M recovery shares. A bound vault pays only its pinned
recovery destination; re-vault from there under whatever the new verifier accepts.

**A recovery share is lost.** Not urgent while M of the remaining shares
survive, but roll the vault at the next opportunity, which generates a fresh
secret and a fresh split. Do not re-split the same secret: a share that has
been out of custody stays out of custody.

**The descriptor is lost.** If the shares survive, rebuild the secret with
`custody rebuild` and reconstruct the descriptor from the public parameters,
then verify the address matches before doing anything. If both the descriptor
and M shares are gone, Path B is gone and the vault depends entirely on the zk
path continuing to work.

## Rolling

A roll spends the vault into a fresh vault with a new recovery secret and a
refreshed horizon. It is an ordinary Path A spend whose first output is the new
vault address, so it costs one proof and one on-chain transaction.

Roll when the horizon approaches, when a share holder leaves, when the key set
changes, and on a schedule regardless. Exercised on-chain on 5 August 2026:
`6f8f531c9e4c3e77087aa36759d9fb2babee96a57fcb8048e87353b4fbfed5de`.

## Two rules that come from the design, not from taste

**Keep a v2 vault consolidated.** Tiering is decided per transaction over the
inputs supplied, and each vault UTXO is independently spendable at whatever
tier its own amount selects. Forty 10,000 KAS UTXOs at a two-signature tier
move 400,000 KAS that the ladder says needs five signatures. One UTXO is
unaffected. If the vault receives deposits, sweep them into a single UTXO
before the ladder means what it claims.

**Signers should still derive the staging script themselves.** Since WC-RT-59
and policy version 3 the guest rebuilds the staging script from the tier's delay
and the committed veto table, cold and caps, and refuses any other output.
Signer derivation is a second check.

## What is not built

Named plainly, because an operations document that only describes what exists
is a sales brochure.

- No high availability anywhere. One node, one prover, one coordinator. A spend
  takes 15 to 20 minutes of proving before it can even be broadcast, and there
  is no second prover to fail over to.
- No alerting. The watchtower prints to a terminal. Wiring it to a pager is
  deployment work nobody has done.
- No hardware signing. Policy keys are files. An HSM or smartcard integration
  for ML-DSA is a real project and does not exist here.
- No multi-operator authorization on the coordinator itself. It cannot move
  funds alone, but it can waste a proof and it can broadcast a proposal the
  signers approved to a network at a time of its choosing.
- Roughly one post-quantum spend per block, network-wide. That is a property of
  the design's cost. Any operation that assumes it can move funds quickly under
  contention should be reconsidered before, not during.
