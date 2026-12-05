# G1: On-Chain Anchor Result (testnet-10)

Date: 5 August 2026. Network: Kaspa testnet-10. Node: kaspad 2.0.1, synced, following tip.

Historical record of 5 and 8 August 2026. These vaults use the legacy unbound Path B and the earlier v2 staging and veto shapes (superseded, WC-RT-65 to 73), and guest image ids since replaced. Current evidence: results/2026-10-30-tn10-rehearsal/.

A post-quantum vault was funded and then spent on-chain with no signature in the
transaction. Authorization was a RISC Zero succinct receipt proving a 2-of-3
ML-DSA-44 quorum, verified by the consensus KIP-16 `OpZkPrecompile` (0xa6) under
tag 0x21, with the spend's outpoint and outputs bound into the receipt's journal
and reconstructed in-script.

## Evidence

| | |
|---|---|
| Vault address | `kaspatest:pz3uss0az06z6a7r0fuc07n50flj2vzm09axrza7r97zge8v73fwj46xxulg8` |
| Policy | 2-of-3 ML-DSA-44, `policy_hash 3ffa914b…2767fad8` |
| Guest image id | `b27473636e07e8630b9d838f00723e363a9e65aa21276a508929025d2eac21eb` |
| Control id | `7a8f24092c34ed3eb81b3d0a0b796c588c615d3488ef9e61c21dbd1e4b83ea6e` |
| Funding tx | `c0fecb9516dd3ebf27a643d3c9906d67b23d3f6b143d44f2244d099989d76cab:0`, 50 KAS, DAA 535,721,458 |
| Journal digest | `0c12db2df57f22212bfe1d8c1192d0f0429ab7491be68f9b43fd7c5300ce16ed` |
| **Spend tx** | **`af7bd62c57bdd3dddde75dd72c8a3be779e6e96ee63f089b3d4c95169dfeb787`**, accepted at DAA 535,739,164 |
| Outputs | 30 KAS and 19 KAS, exactly as bound at proving time |
| Fee | 1 KAS paid, 0.474094 KAS minimum |

Proving cost on an M-series laptop: composite STARK 1,182.1 s, succinct
compression 182.9 s. Seal 222,668 B; signature script 223,162 B.

## Mass, measured not estimated

| quantity | value | limit |
|---|---|---|
| serialized size | 223,414 B | |
| compute mass | 474,094 grams | 500,000 per block |
| transient mass | 893,656 grams | 1,000,000 per block |
| declared compute budget | 2,500 units | measured requirement 2,500 |

Roughly 95% of a block's compute limit, so one such spend per block network-wide.
That is a property of the design's cost, not of this implementation, and it is the
number to argue about when discussing whether this is practical at scale.

## What was gated before broadcast

`wallet/conformance/tn10_anchor_conformance.rs` ran the exact bytes that were
broadcast against the real `TxScriptEngine`, 5/5 green:

- **A1** the real spend verifies through the real tag-0x21 precompile.
- **A2** moving one sompi between the bound outputs breaks the binding.
- **A3** redirecting a bound output to another script breaks the binding.
- **A4** the script engine does NOT enforce the declared compute budget (see below).
- **A5** the declared budget covers what `get_zk_script_units_upper_bound` requires.

Plus `wallet/conformance/sighash_conformance.rs` 4/4 and 107 Python tests.

## v2, the two-phase corporate vault, on-chain

The v1 anchor proves the cryptography. v2 is the design an institution would
actually run, and it was exercised through a full cycle on testnet-10.

| | |
|---|---|
| Vault | `kaspatest:pz27dj3ph0d3kvh40q6lynpu7ndfpqhmfjjd2vqxrlw9m9n57rgmc87zztvah` |
| Policy | tiered 2-of-5 ML-DSA-44, `policy_hash c25252dd…cdf39e0b` |
| Tier ladder | ≤10k KAS → K=2, delay 600; ≤100k → K=3, delay 4320; above → K=5, delay 17280 |
| Guest image | `83f08c29cc17881d383b6437005375338151218f0bf24889490f785e599238af` |
| Funding | `77d637f9…c967d823:0`, 20 KAS |
| **UNVAULT** | `98c1ac29c3d2179d3a40c657a231da7f2df01931189858a285539a37d1f9aadd`, staging UTXO born at DAA 535,778,061 |
| **COMPLETE** | `cea784166cd83f421b37a8e00060504c5c625045f6dbea96c644a9fcd26d0a59`, accepted at DAA 535,779,097 |
| Outputs | 10 KAS and 8.99 KAS, exactly the destinations committed at unvault time |

Proving: composite 888.4 s, succinct 155.7 s. The guest computed the total
input itself and selected K=2 from the ladder, so the coordinator could not
have bought a cheaper tier for a larger amount.

The delay is a relative timelock measured from the staging UTXO's own birth
height, using `OpTxInputDaaScore` + `OpAdd` + `OpCheckLockTimeVerify`. A
completion attempted at DAA 535,778,622, thirty-nine blocks early, was
rejected; the same transaction succeeded once the height passed.

Before broadcast the exact bytes were run through the real engine
(`wallet/v2/conformance/v2_anchor_conformance.rs`, 6/6): the unvault verifies,
and it fails if the staging script is altered, the staged amount is altered,
the window has not opened, more than one output is paid, or the spender
invents a control_id.

### VETO, also on-chain

The delay is only worth having if something can act inside it. A second cycle
was run to the other ending: a proposal explicitly labelled "veto drill: this
spend must be stopped", unvaulted, then stopped.

| | |
|---|---|
| Proposal | `PROP-TN10-0002`, 15 KAS in, one destination for 13.99 KAS |
| UNVAULT | `6958a1d78db591f55c2fdf63150ba25ed082e7429be6d53939aa8504f224376c` |
| **VETO** | `d53914012c65da619bc1f53d00d2e29b0fa992c44e7221bb1b5c41d6c3e29054`, accepted at DAA 535,793,624 |
| Result | 13.99 KAS at the cold address. The proposed destination was never paid. |

Two properties matter here and both held. The veto needed no delay: it was
broadcast immediately after the unvault confirmed, well inside the 600-block
window. And the vetoers could not have stolen anything even by colluding: the
staging script's veto branch pays exactly one output, to a script committed at
unvault time. That is what makes veto authority safe to hand to people you
would not trust to move funds, which is the whole point of separating it from
the signing quorum.

## Path B rehearsed, on-chain

The verifier-drift argument rests entirely on Path B
working, so it was exercised for real rather than asserted. A second vault was
funded with 5 KAS at a near-term recovery horizon (DAA 535,759,536) and then
recovered with the 32-byte preimage and no proof of any kind.

The same transaction, byte for byte, was rejected twice and accepted once:

| DAA | outcome |
|---|---|
| 535,751,548 | `Rejected: transaction input #0 is not finalized` |
| 535,757,335 | `Rejected: transaction input #0 is not finalized` |
| 535,760,313 | accepted, `04a920b250e023f9ea8c3b6a951b1919f49ba8a804ea200ce0214803d031edc4` |

Two things worth separating there. The redeem script enforces the horizon with
`OpCheckLockTimeVerify`, and consensus independently refuses a transaction
whose lock time has not been reached while any input is non-final. Both had to
pass. The recovery transaction is 425 bytes and 1,765 grams, against 223,414
bytes and 474,094 grams for the zk spend: the escape hatch is three orders of
magnitude cheaper than the front door, which is the right way round.

## control_id no longer sits in the address

Originally the redeem script pushed `control_id` as a constant, which put it
in the P2SH address. That is stricter than RISC Zero's own verification, which
only requires the control_id to be present in the allowed control tree, and it
carried a serious consequence: a change to the consensus `ALLOWED_CONTROL_ROOT`
would have stranded every already-funded vault on Path A, because a funded
script can never be edited.

It now comes from the witness, in both v1 and v2. Verified on the real engine:
the variant spends the real receipt end to end (anchor A1, and `witness_control_conformance`
W1), and a control_id the spender invents is still rejected (W2), because the
precompile requires it to equal the one decoded from the seal and to prove
merkle inclusion under the consensus root.

The v1 redeem script drops from 189 to 158 bytes and the v2 vault script from
307 to 276. Recorded as WC-RT-26.

## Two findings from this run

**WC-RT-24 (MEDIUM, fixed): a padded compute budget makes the spend unminable.**
The declared budget is charged into compute mass at 100 grams per unit. The
previous default of 3,000 units put a real Path A spend at ~523,700 grams against
a 500,000 per-block compute limit, so it would have been relayed and then never
mined. The default is now the measured 2,500. `wallet/pqvault.py` mirrors
`transaction_estimated_serialized_size` and the builder refuses to produce a
transaction that cannot fit a block. Pinned by `TestSpendMassBudget` and by the
size conformance test.

**WC-RT-25 (INFORMATIONAL): the script engine does not enforce the declared
compute budget.** The same spend executes successfully with a declared budget of
zero. Enforcement lives in mass validation, not script execution. Consequence:
engine conformance alone cannot tell you the broadcast budget is adequate, and an
under-declared budget presents as a rejected or unminable transaction rather than
a script error. A4 pins the current behaviour so a change surfaces in tests.

## What this does and does not establish

It establishes that the full chain works on a live network: ML-DSA
signatures from throwaway keys on the proving machine, threshold proof inside the zkVM, succinct receipt, consensus verifier,
journal-bound spend, real coins moved. It closes WC-RT-02 on-chain rather than
only locally.

It does not establish that the wallet is production-ready. Testnet evidence is
perishable, the keys here are throwaway keys generated on a networked machine,
and the open gate in `docs/SECURITY.md` section 10 is unchanged: a real
offline key ceremony. Verifier stability is held as a
monitored risk, with no commitment from Kaspa core. Testnet-10 only. Never mainnet.


## Rolling, and the watchtower, on-chain

Two procedures that existed only as code until 5 August.

**A roll.** The witness-form v1 vault was funded with 40 KAS and spent into a
fresh vault carrying a new recovery secret and a refreshed horizon:
`6f8f531c9e4c3e77087aa36759d9fb2babee96a57fcb8048e87353b4fbfed5de`. This was
also the first on-chain spend of the witness-form redeem script, so the
mitigation for WC-RT-26 is now proven on a live network rather than only
against the engine. The new vault's recovery secret was then split 2-of-3 with
Shamir, and every threshold subset was verified to rebuild it before the shares
were written.

**The watchtower.** It had never watched anything. Pointed at a real vault, it
ran the whole lifecycle against the live chain: idle, then an alarm on the
unvault listing the authorized destinations, then a countdown of the veto
window in real blocks (600, 454, 317, 175, 16), then settlement.

| | |
|---|---|
| UNVAULT | `7468a988b80bc7e575e1e7c8386308a68b11db76fdcf7bde16f442bc3d5249aa`, staged at DAA 535,843,343 |
| VETO | `d12cec7a17fde7e9b6fa420ea7e56787b0861a894f62a20f220be17fc1d58d2b`, inside the window |
| Result | 10.99 KAS to the cold script; the authorized destination was never paid |

Running it found WC-RT-41: it announced "completed or vetoed, confirm which
on-chain", which is precisely the question an operator needs answered at the
moment of maximum stress, and its own docstring claimed it answered. It now
looks for the money and says which, or says UNEXPECTED rather than guessing.
Re-run against the real settlement above, it correctly reports VETOED with the
amount.

## The adversarial review

Two separate read-only self-reviews on 5 August found fourteen defects,
WC-RT-27 through WC-RT-40, all now fixed with regressions. The one that
mattered most: the Path B horizon was pushed as a truncated little-endian
integer rather than ScriptNum, so any horizon at or above 2^31 encoded as a
negative number and CLTV rejected it (recovery permanently dead), and 2^31
exactly encoded as negative zero, which reads as 0 and disables the timelock
entirely. Kaspa's DAA reaches 2^31 in roughly five years, which is exactly when
a long-horizon cold vault's recovery matures. Every horizon in use here sits
below 2^31 and encodes identically, which is why every test passed and why no
funded address changed when it was fixed.

What the reviews could not break: the sighash, the mass model, and the script
stack discipline including the alt-stack change. One fuzzed storage mass over
120,000 random shapes against the Rust with zero divergence; the other executed
all six branch shapes and confirmed every one ends with exactly one item on the
stack and an empty alt stack.


## The guest now enforces the veto window

The largest design-level reliance in v2 was that the guest committed the
tier's staging delay and never checked the output carried it, so a compromised
coordinator could have staged funds behind a zero-length window and only a
signer's independent derivation would have caught it.

The staging script builder is now ported into the zkVM. The guest rebuilds the
script from the tier's delay and the declared veto set, and refuses unless the
single output is the P2SH of exactly that script. The receipt therefore
attests the veto window itself.

The port was byte-wrong on the first attempt, using the wrong introspection
opcodes and encoding small numbers as OP_1..OP_16 rather than one-byte data
pushes. The assertion caught it immediately and the proof refused to generate,
which is the whole argument for having the guest rebuild the script rather
than trust a hash it was handed.

Alongside it, the vault script now requires exactly one input (`OpTxInputCount`),
and the guest asserts one input and one output, so guest and script authorize
the same shapes and nothing else.

Proven on-chain with the rebuilt guest, image id
`06e6445a7bedb225dc441673f7f9e815357b6ec080ce958452085d7cb9eadc02`:

| | |
|---|---|
| Vault | `kaspatest:pq9dzlt5c6tc3el0ygade020l5qc8z76lvrv7gfqv56glh2um9xe5had9gxa8` |
| Funding | `80169b46791593f61ab461b891d9befa4b30036855846c5276f77fdd26b7292e:0`, 12 KAS |
| **UNVAULT** | `7185f1aaec98c20ae386aa00f70c55973948715efe300e04a71ca5c1ed1458fe`, staged at DAA 535,902,973 |
| **COMPLETE** | `0a4903fff8c10d4e85136f26ee370a25bcd42e15b75f1750871330107d456445`, accepted at DAA 535,903,887 |
| Result | 10.9 KAS to the committed destination, after the 600-block hold |

Proving: composite 974.7 s, succinct 162.8 s. Pre-broadcast engine gate 6/6 on
the exact bytes. That image id has since been replaced (wallet/v2/GUEST_V2_IMAGE_ID.txt).

## The whole v2 cycle from one command (8 August 2026)

Every earlier v2 run above was driven by hand: environment variables assembled
by eye, module invocations in a particular order, a proposal file passed from
step to step. That is a fine way to prove a protocol and a bad way to run a
vault, because the operator is the part most likely to get it wrong at three in
the morning. This run used `pq` and nothing else.

    ./pq vault new --v2 --name tn10-v2-cli --cold kaspatest:qrcaey5e...
    ./pq vault fund tn10-v2-cli 12
    ./pq vault propose tn10-v2-cli --to kaspatest:qrcaey5e...:10.9
    ./pq vault unvault tn10-v2-cli
    ./pq vault complete tn10-v2-cli

| | |
|---|---|
| Vault | `kaspatest:prhcd7luehmakdm6tsctzvhq2jjmcejfl4xw3ev5g0xe4k2rqva76h4raxwal` |
| Funding | `e338c2666177981c2e194bdaecd406674839d87cbbedbd3497f4131bbb868f18:0`, 12 KAS |
| Proposal | `PROP-1787350461`, tier K=2, delay 600 blocks |
| **UNVAULT** | `a6156ed691af7795440d628d4a4e665e4a971f3bae6eecef3f77619d84418081` |
| **COMPLETE** | `5b7474b27e2710cd4debe3e184ad472281cf3306d171198b12787f04b1f969c4`, staging born at DAA 549,930,646 + 600, accepted at 549,932,434 |
| Result | 10.9 KAS to the committed destination |

Proving: composite 1132.8 s, succinct 157.8 s, 22.5 min wall clock. Mass at
broadcast: compute 473,929 of 500,000, transient 894,236 of 1,000,000, storage
76 of 500,000. Fee 1 KAS for the unvault and 0.1 for the completion. Between
the two, `pq status` rendered the hold as a countdown:

    staging   11.00000000 KAS held
    VETO WINDOW OPEN, 215 blocks, about 21s before it can complete

### What this run found

Two defects, both in the new orchestration rather than in the protocol, and
both caught before they cost anything. They are WC-RT-62 and WC-RT-63 in the
register.

The first is the more interesting. Pinning a vault needs the RISC Zero control
id, which until now was scraped out of an old proof export. That couples a new
vault to whatever toolchain produced some directory lying around, so this run
tried to take it from the compiled-in constant instead:
`risc0_zkvm::ALLOWED_CONTROL_ROOT`. That constant is not the field the tag-0x21
script pushes. The script pushes the succinct receipt's own control id, and the
two are different 32 bytes: `a54dc85a…` against the `7a8f2409…` that every real
receipt carries. A vault was pinned and funded with the wrong one before the
mismatch showed up.

It cost nothing, and the reason it cost nothing is the point. `control_id` was
moved out of the redeem script and into the witness precisely so that a change
to it would cost a re-proof rather than strand a funded vault. Re-deriving the
address with both values gives the same address, character for character, so
correcting one field in the descriptor was the entire remedy and the 12 KAS
spent normally afterwards. A design decision taken against a hypothetical
verifier change paid out against an ordinary mistake instead. The check that
would have caught it earlier now runs before the transaction is built.

### Two descriptors retired

`pq drill` walks every descriptor in the key directory. Two v2 vaults pinned
before WC-RT-38 and WC-RT-42 cannot be rebuilt by today's code: one never
recorded its key set, the other used the old variable-width policy encoding.
Both are empty and both were spent through. They have been moved to
`wallet/tn10/keys/retired/` with a note saying why, because a drill that can
never pass is a drill nobody reads.
