# Production runbook: multi-asset PQ vault (TN10 then mainnet)

> Not for use with real value. These are gates for a possible future mainnet
> use, after a real key ceremony.

Version 1.0, 24 October 2026
Owner: KiiLabs

## Gate order (do not skip)

1. **Unit + property** green on the release commit.
2. **Engine conformance** for Path A / Path B / witness / **token scheme 0x03**
   on the exact rusty-kaspa revision mainnet nodes run.
3. **Guest rebuild** (layout 3 + blake2b AUD-08). Record the new image id.
4. **TN10**: fund a v1 vault, Path A spend (KAS), Path B recovery rehearsal,
   one Final KCC-20 token spend end to end with `pq gate` green.
5. **Key ceremony** (docs/KEY-CEREMONY.md). Real ML-DSA-44 keys, offline,
   never co-located. Shamir-split every recovery and veto secret.
6. **Policy file** for mainnet:
   - `network: mainnet`
   - `mainnet_enabled: true` (only after 4 and 5)
   - `max_vault_spend_sompi` / `max_token_spend_carrier_sompi` start small
7. **Mainnet canary**: smallest useful vault spend, then Path B drill.

TN10 token procedure: docs/RUNBOOK-TN10-TOKEN.md

## Pre-broadcast (every spend)

    pq gate --meta spend.json --network testnet-10

Must report every check ok. Refusals are loud on purpose.

Checks in `wallet/gate.py`:
network, value cap, review-hash, template pin, token_in ownership,
tx binding digest, broadcast id (when submitting).

## Policy flags (`wallet/network.py`)

| Flag | Default | Meaning |
|---|---|---|
| `mainnet_enabled` | false | Mainnet refuses until true |
| `max_vault_spend_sompi` | 10 KAS | Velocity / blast-radius cap |
| `max_token_spend_carrier_sompi` | 10 KAS | Token spend carrier cap |
| `require_review_hash` | true | AUD-02 binding |
| `require_pins` | true | TOKEN_TEMPLATE_UNPINNED |
| `require_dual_krc20` | true | KRC-20 dual index |
| `allow_krc20_spend` | false | KRC-20 is not PQ |

## Hours and velocity

The shipped `policies/energy-desk-default.json` binds `pq vault spend` to both,
on v1 and SLH-DSA vaults (S1). An SLH-DSA spend has no proof: its hours and
device session are checked before its request is read, and again at broadcast.

- `windows.allow_utc_hours` is `[start, end)` in UTC: `[7, 20]` allows 07:00
  to 19:59. It is checked before the proof and again at broadcast, so a proof
  that finishes outside the window is not sent.
- The velocity window counts spends the node accepted, in `velocity_log`. A
  relative path is read from the policy file's folder.

Neither limit applies to `pq send` or to the v2 vault commands. A spend whose
node reply is lost is not counted, and anyone who can edit the files can reset
the window.

## Template pins

Before any token spend: pin the Final KCC-20 artifact template hash in
`pins.json` and write `pins.sha256`. Unpinned templates refuse.

    python3 -c "from wallet.pins import TemplatePins; p=TemplatePins(); \
p.pin('final','kcc20-final-v1','<hash>',<prefix_len>,<suffix_len>); \
p.save('pins.json', checksum_out='pins.sha256')"

## What is still not production

- Real key ceremony for production keys (CRITICAL)
- Engine conformance re-run on whatever rusty-kaspa release mainnet runs at deployment (CRITICAL)
- Verifier stability: no commitment from Kaspa core; a monitored risk (HIGH).
  Run the conformance suite on every rusty-kaspa release and move funds before
  an announced change to tag 0x21 activates.
- Monitoring / incident response (MEDIUM)

Do not set `mainnet_enabled` until the CRITICAL rows are closed.

## Incident

1. Stop broadcasts. `pq pending` lists open commit/reveal items.
2. `pq drill` re-derives every vault and checks recovery/veto secrets.
3. If Path A is unprovable, wait for the recovery horizon and use Path B. A
   bound vault pays only its pinned recovery destination.
4. Tokens held by a bound vault leave through Path A only (docs/MULTI-ASSET.md):
   move them before Path A is in doubt.
