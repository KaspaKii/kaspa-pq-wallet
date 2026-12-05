# TN10 first live spend: dry-run

Purpose: print every command and write unsigned templates so the operator can
run the first live KAS spend and the first Final KCC-20 token spend without
guessing order.

## Run

    python3 -m wallet.tn10.dryrun_spend --network testnet-10
    python3 -m wallet.tn10.dryrun_spend --only token

Artifacts land in `tn10-dryrun/` (checklists, templates). No keys, no broadcast.

## What it covers

1. Policy / node / guest / pins preconditions  
2. KAS Path A: status → auth → spend → review → sign → prove → gate → broadcast  
3. Final KCC-20 token: pin → receive → build → review → sign → prove → gate → dry-run submit  
4. Engine conformance commands for `token_spend_conformance` and `pqvault_conformance`

## Related

- docs/RUNBOOK-TN10.md section 1: wallet create + faucet  
- docs/RUNBOOK-TN10-TOKEN.md: token procedure in prose  
- docs/RUNBOOK-PRODUCTION.md: gate order to mainnet  
- ./pq canary: checklist including this dry-run  

## Operator only

Funding, ML-DSA signing, proving (~20 min), and broadcast stay with the operator.
The dry-run never prints or accepts private key material.
