# RUNBOOK: TN10 Final KCC-20 token spend (scheme 0x03)

Purpose: one complete token spend from a PQ vault on testnet-10, with every
gate green before broadcast. Companion to `docs/RUNBOOK-PRODUCTION.md`. Not yet executed with a real receipt or on TN10.

## Preconditions

1. TN10 node with JSON wRPC: `kaspad --testnet --netsuffix=10 --utxoindex --rpclisten-json=127.0.0.1:18210`
2. A funded **v1** vault (`./pq status`) with enough KAS for carrier + fee
   (carrier floor 2 KAS, fee from `policy.json` caps).
3. A Final KCC-20 artifact (or a pinned test template) and its template hash
   in `pins.json` + `pins.sha256`.
4. Python suite green: `python3 -m unittest discover -s wallet -p 'test_*.py' -t .`
5. Guest rebuilt (layout 3 + blake2b). Image id recorded.

## 1. Pin the template (once)

    python3 -m wallet.tn10.token_runbook pin \
        --artifact artifact.json --name kcc20-final-v1

Writes `pins.json` and `pins.sha256`. Unpinned templates refuse at spend.

## 2. Record the token position

After a receive (normal KCC-20 transfer to the vault address):

    python3 -m wallet.tn10.token_runbook receive \
        --vault <name> --amount 5 --cov-id <hex32> --template-prefix-len N \
        --template-suffix-len M

Updates `<vault>.tokens.json`. `./pq status` shows the position.

## 3. Build the unsigned spend (no keys, no broadcast)

    python3 -m wallet.tn10.token_runbook build \
        --vault <name> \
        --dest-owner <hex32> \
        --amount 5 \
        --cov-id <hex32> \
        --template-prefix-hex <hex> \
        --template-suffix-hex <hex> \
        --fee-sompi 1000000 \
        --out spend.json

`spend.json` holds: `tx`, `meta` (journal, review, `message_to_sign`),
`tx_binding`. Nothing is signed.

## 4. Offline review (policy officer)

    ./pq review spend.json

Read the checklist. Sign **only** `message_to_sign` with K ML-DSA-44 keys
(`wallet/pipeline` / `sign_proposal`). Never sign `journal_preimage` alone.

## 5. Prove

    # after collecting K signatures into witness.json
    RISC0_DEV_MODE=1  # logic check first
    cargo run --release --bin prove_proposal witness.json proof-export/

Then real prove (~20 min for K=2). Export writes claim / seal / journal.

## 6. Attach receipt and gate

    python3 -m wallet.tn10.token_runbook attach --spend spend.json --export proof-export/
    ./pq gate --meta spend.json --tx spend.json --network testnet-10 --amount-sompi 300000000 --kind token

Every check must print `ok`.

## 7. Broadcast

    python3 -m wallet.tn10.token_runbook submit --spend spend.json --rpc 127.0.0.1:18210

Refuses unless `pq gate` would pass and the node's txid matches the local
binding digest (or an explicit visual-check flag is set).

## 8. After

    ./pq drill
    ./pq pending
    python3 -m wallet.tn10.token_runbook mark-done --op-id <id> --txid <txid>

## Refuse codes you may see

| Code | Meaning |
|---|---|
| `TOKEN_TEMPLATE_UNPINNED` | Pin the template hash first |
| `TOKEN_REFUSE` | Not this vault's escrow / partial spend / bad amount |
| `REVIEW_HASH_MISMATCH` | Review text drifted |
| `TXID_MISMATCH` | Binding digest or broadcast id |
| `POLICY_REFUSE` / `NETWORK_REFUSE` | Policy or mainnet not enabled |
| `VALUE_CAP` | Over the spend cap |
| `SIGHASH_NOT_ALL` | Co-sign path saw a non-ALL type |

## What this does not do

- It does not hold private keys or recovery secrets.
- It does not spend KRC-20 (indexer-only, `allow_krc20_spend` false).
- It does not enable mainnet.
