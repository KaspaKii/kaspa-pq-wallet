# Documentation index

Author: KiiLabs. Product: kaspa-pq-wallet (working name).

## Start here

| Doc | Purpose |
|---|---|
| README.md | Overview and commands |
| docs/PLATFORM.md | Windows, macOS, Linux |

## Security

| Doc | Purpose |
|---|---|
| docs/SECURITY.md | Threat model summary |
| docs/SECURITY-AUDIT-2026-10-24.md | Implementation self-review register |
| docs/SECURITY-AUDIT-2026-10-25.md | Addendum: conformance, reproducibility, prover wiring (AUD-29 to AUD-40) |
| docs/AUDIT-PACKAGE.md | Review package: scope, artefacts, where to start |
| docs/AUDIT-FREEZE/ | Hashed freeze of the package |
| docs/GUEST-SPEC.md | Binding preimage and quorum rules |
| docs/PATH-B-OUTPUT-BINDING.md | Recovery output binding (WC-RT-65) and its red-team record |
| docs/STAGING-BINDING.md | v2 staging, veto table, fee caps, and v1 merge binding (WC-RT-66 to 74) |
| docs/HARDWARE-KEYS.md | Device auth and hardware roadmap |
| docs/V2-OFFLINE-SIGNER.md | v2 offline signer (HS-1): flow, red team and tests |

## Product and operations

| Doc | Purpose |
|---|---|
| docs/MULTI-ASSET.md | Token families and journal scheme 0x03 |
| docs/SLH-DSA-VAULT.md | In-script SLH-DSA-SHA2-128s vault (NIST category 1), an alternative to the zk vault |
| docs/RUNBOOK-PRODUCTION.md | Gate order TN10 to mainnet |
| docs/RUNBOOK-TN10-DRYRUN.md | First spend dry-run |
| docs/RUNBOOK-TN10-TOKEN.md | Token spend procedure |
| docs/KEY-CEREMONY.md | Offline key ceremony |
| docs/OPERATIONS.md | Roles and incidents |
| docs/VERSIONS.md | Pinned toolchain and image id |
| docs/TESTING.md | How to reproduce every check |
| wallet/conformance/run.sh | Engine conformance runner (`make conformance RK=...`) |

## Policy packs

| Path | Purpose |
|---|---|
| policies/energy-desk-default.json | Energy/grid desk ladder |
| policy.example.json | Machine policy defaults |
| pins.example.json | Template pin registry |

## Command map

    pq status | portfolio | tokens | kns | tui
    pq vault new|fund|spend|recover|token
    pq auth unlock|status|lock
    pq review | gate | drill | canary
    pq fee | receive --uri | book | compound
    pq backup | unbackup | pending
    python3 -m wallet.verify_pins
    python3 -m wallet.freeze_audit
    python3 -m wallet.tn10.dryrun_spend
    python3 -m wallet.tn10.prep_live
