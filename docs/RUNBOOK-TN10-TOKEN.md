# RUNBOOK: TN10 KCC-20 token spend from a token vault (scheme 0x03)

Purpose: one KCC-20 token spend from a post-quantum v1 vault on testnet-10,
every gate green before broadcast, and the node's UTXO set checked after.
Executed as written on 6 December 2026; the run record,
`results/2026-12-06-token-tn10/`, is private and not part of the public
release.

> **The zk spend path is not sound.** RISC Zero advisory GHSA-g6qg-9j8p-7j87
> makes the tag-0x21 receipt check unsound (see `SECURITY.md`). A token spend
> rides the same receipt check as v1 Path A, so a forged receipt can satisfy
> the token branch too. This runbook is a testnet demonstration of the
> mechanics. It is not a safe token vault, and nothing of value belongs in one.

## What the spend is

Two inputs, two outputs, built from the node's UTXO set:

| | |
|---|---|
| input 0 | the vault's KAS UTXO, unlocked by the token branch of the redeem (selector 2) with the zk receipt |
| input 1 | the vault's KCC-20 UTXO (legacy four-field state, owner = the vault's script hash), unlocked by the template's `__leader_transfer` with witness 0 |
| output 0 | the token to the destination, same covenant id, authorized by input 1, same carrier |
| output 1 | the vault's KAS less the fee, back to the vault |

The redeem rebuilds the layout 3 journal (257 bytes) from the transaction:
two inputs and two outputs, input 1's covenant id on output 0, the vault
input's outpoint and amount, input 1's script and both outputs. The guest
checks the quorum's ML-DSA-44 signatures over that journal and rebuilds the
delivery script from the template and the destination. The KCC-20 script
requires input 0 to be the owner's P2SH, which is the vault.

Mass (the wallet's computation on the real unlock): compute 476,323 of the
500,000 block limit, so one token spend fills almost a block. The relay floor is about 0.48 KAS; the default fee is
0.6 KAS. The token input runs with a compute budget of 2 (the leader costs
11,186 script units; a budget of 0 is refused, 1 passes).

## Preconditions

1. TN10 node with JSON wRPC: `kaspad --testnet --netsuffix=10 --utxoindex --rpclisten-json=127.0.0.1:18210`
2. A funding wallet (`./pq new`) with about 5 KAS: the 2 KAS KCC-20 carrier
   floor, the vault's KAS leg, the 0.6 KAS fee.
3. A device session (`./pq auth status`). Building, proving and submitting
   all need it, and the session has to outlast the proof (50 minutes).
4. The shipped spend policy, `policies/energy-desk-default.json`, or the one
   `PQ_POLICY` names. Proving and submitting are allowed 07:00 to 19:59 UTC.
   A token spend is capped by `max_token_spend_carrier_sompi` (10 KAS), and
   the amount the gate checks is the KAS that leaves the vault: the carrier
   plus the fee.
5. Python suite and prover tests green. Guest image ids unchanged:
   v1 `842c9e10cb265bdbf3f1e8e86cf2d324df7da975b9653657b92b6edc81d2d89b`,
   v2 `6807296071f45127f4f47bf856d81918082ad8f9aca23c939674815197894ca3`.

## 1. A token vault

    ./pq vault new --token --name tk1
    ./pq vault fund tk1 2.5

`--token` adds the token branch to the v1 redeem (`token branch: yes` in the
output). A vault made without it cannot spend a token, and the builder says
so (`TOKEN_NEEDS_SCHEME_03`). v2 and SLH-DSA vaults have no token branch.

## 2. Pin the template (once)

    python3 -m wallet.tn10.token_runbook pin \
        --artifact wallet/tokens/kcc20-legacy-silverscript-v1.0.0.json \
        --name kcc20-legacy-silverscript-v1.0.0 \
        --pins pins.json --checksum pins.sha256

The pin holds the template hash the artifact declares and the SHA-256 of the
exact prefix and suffix bytes. The wallet does not recompute the declared
(blake3) hash, so the byte digest is what refuses an artifact whose bytes were
changed under the same declared hash. An unpinned template refuses at build,
at the gate and at submit (`TOKEN_TEMPLATE_UNPINNED`).

The shipped artifact is `kcc20.sil` from silverscript v1.0.0 (commit
3ed973335b59269293564805cc2c58a14595ec03), compiled with that tag's
`silverc`. The template is the same for every state; only the 46-byte state
span changes with the owner and amount.

## 3. The token in the vault

A KCC-20 UTXO owned by the vault: `SCRIPT_HASH` owner, the vault's script
hash, not a minter. On testnet the runbook can make one:

    python3 -m wallet.tn10.token_runbook mint \
        --artifact wallet/tokens/kcc20-legacy-silverscript-v1.0.0.json \
        --pins pins.json --descriptor wallet/tn10/keys/tk1.testnet-only.json \
        --amount 1000 --out mint.json --submit

A genesis output with a 2 KAS carrier; the funding wallet's first input
authorizes the covenant, and consensus recomputes the covenant id. The
command waits until the output is in the node's UTXO set. `mint` refuses a
descriptor that is not for testnet.

## 4. Build

    ./pq vault token spend tk1 --to <address> --amount 1000 \
        --artifact wallet/tokens/kcc20-legacy-silverscript-v1.0.0.json \
        --pins pins.json --cov-id <covenant id> --out spend.json

The destination is a P2PK address (a `PUBKEY` owner) or a P2SH address (a
`SCRIPT_HASH` owner). `--amount` is the whole token UTXO: partial spends and
splits are not built. The builder reads both UTXOs from the node; it does not
take an outpoint on trust. `spend.json` holds the transaction, the journal
and review, the binding digest, and the prover's token leg. Nothing is signed.
`python3 -m wallet.tn10.token_runbook build` does the same with
`--descriptor`.

## 5. Review

    ./pq review spend.json

The review names the vault, the token amount, the destination owner, the
template hash and both outputs. The quorum signs `message_to_sign` only.

## 6. Prove

    python3 -m wallet.tn10.token_runbook prove --spend spend.json --dev   # logic check
    python3 -m wallet.tn10.token_runbook prove --spend spend.json         # the real proof

The dev run proves nothing and exports nothing; it checks that the guest
commits this spend's journal. The real run checks the hours first, and
refuses to start unless the device session has 50 minutes left: the token
proof took 44.2 minutes on 6 December 2026 (39.5 composite, 4.7
compression), against 26.9 for the slowest KAS proof. Start it before 19:10
UTC, or the gate's hours check refuses the send after it. It refuses unless
the journal the prover committed is this spend's. Run one real proof on a
machine at a time. The export lands in
`prover/proof-export/token-<journal digest prefix>`.

## 7. Attach

    python3 -m wallet.tn10.token_runbook attach --spend spend.json \
        --export prover/proof-export/token-<prefix>

Attach refuses a receipt for another journal, another image or control id,
a KAS (layout 1) receipt, or an empty export, and refuses if the
transaction's binding digest moved. It reruns the mass check on the real
unlock.

## 8. Gate, then send

    python3 -m wallet.tn10.token_runbook submit --spend spend.json --dry-run
    python3 -m wallet.tn10.token_runbook submit --spend spend.json

The gate runs with kind `token`: device session, network, value cap, UTC
hours, review hash, template pin, the token input owned by this vault, the
binding digest, velocity. Any refusal sends nothing. Submit then waits until
the node's UTXO set holds the token output (with its covenant id) and the KAS
change. A missing policy file refuses rather than falling back to defaults.

## Refusal codes

| Code | Meaning |
|---|---|
| `TOKEN_TEMPLATE_UNPINNED` | Not pinned, or the bytes are not the pinned bytes |
| `TOKEN_NEEDS_SCHEME_03` | The vault has no token branch |
| `TOKEN_REFUSE` | Not this vault's token, wrong amount, partial spend, a proof of another spend, or no export |
| `TX_MASS` | Over a mass limit, or the fee under the relay floor |
| `REVIEW_HASH_MISMATCH` | Review text drifted |
| `TXID_MISMATCH` | The binding digest moved after review |
| `NETWORK_REFUSE` / `POLICY_REFUSE` | Wrong network, or mainnet not enabled |
| `VALUE_CAP` | Over `max_token_spend_carrier_sompi` |
| `UTC_HOURS` | Outside the policy window |
| `AUTH_DEVICE` | No device session, or too short for the proof |

## What this does not do, and what is not bound

- The journal binds the token input's script and covenant id, not its
  outpoint or its carrier amount. The KCC-20 script and consensus constrain
  those; the receipt does not.
- The Final (six-field) KCC-20 shape builds but has no leader encoder, so its
  input 1 unlock is the caller's. Only the legacy shape is end to end.
- No partial spends, splits, merges or mints from a vault.
- It does not hold private keys or recovery secrets, does not spend KRC-20,
  and does not enable mainnet.
