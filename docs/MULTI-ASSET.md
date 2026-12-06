# Multi-Asset PQ Vault

Version 1.0, 24 October 2026
Owner: KiiLabs
Status: implemented; unit and engine tested; no real token receipt and no TN10 token spend yet. Testnet only. Addresses the token families in the table below

## Why

The vault spent native KAS only. Institutional treasuries hold several token
families on Kaspa. This document defines how one post-quantum vault holds and
spends each family, what is consensus-secured, and what is not.

## Asset families

| Family | On-chain form | Vault hold | Vault spend | Consensus-secured, by design (asserted) | Vault spend made on testnet-10 |
|---|---|---|---|---|---|
| KAS | native UTXO | yes | Path A / Path B | yes | yes (`docs/ANCHOR-TN10-RESULT.md`) |
| KCC-20 | covenant UTXO, 4-field state | yes (SCRIPT_HASH owner) | Path A + token transfer | yes | no |
| KCC-20Minter | controller covenant | tracked | admin spend outside Path A | partial (controller rules) | no |
| Other KCC (KCC20-shaped) | same state layout, any template | yes | same as KCC-20 | yes | no |
| KTT (KCR-20T) | KCC20-shaped + trust tag | yes | same as KCC-20 | yes (covenant) | no |
| KRC-20 | indexer inscription | address balance only | indexer key (separate) | **no** (off-chain indexer) | no |

KRC-20 cannot be consensus-secured by a UTXO vault. The Kasplex indexer credits
an address; movement is a commit-reveal the chain does not enforce. The wallet
shows those balances and can spend them only with an optional indexer key that
is **not** PQ and **not** behind the ZK quorum. That limitation is explicit in
`status` and in every refuse path.

## Binding model

A KCC-20 token UTXO is P2SH over `prefix || state_pushes || suffix`. The SPK
therefore commits to owner, identifier type, amount, and minter flag. Binding
the SPK binds the token state without the vault script parsing it.

### Journal scheme 0x03 (token spend, fixed 257 bytes)

    scheme(1)=0x03 || policy_hash(32) || outpoint_txid(32)
    || SHA256(SN(outpoint_index))(32)
    || SHA256(SN(vault_kas_in))(32)
    || SHA256(token_in_spk)(32)          # input 1, escrow state
    || SHA256(token_out_spk)(32)         # output 0, delivery state
    || SHA256(token_cov_id)(32)          # covenant id, in == out
    || outputs_digest(32)

    outputs_digest = SHA256(
        SHA256(spk0) || SHA256(SN(amt0)) ||
        SHA256(spk1) || SHA256(SN(amt1)) )

Transaction shape (one token send):

    in0  vault UTXO, Path A (authorizer + KAS)
    in1  token UTXO, transfer leader, owner SCRIPT_HASH(vault)
    out0 token to destination (state: dest owner, amount, not minter)
    out1 KAS change to a fresh vault address (rolling)

On-chain Path A (scheme 0x03) additionally requires:

- `OpTxInputCount == 2`
- `OpTxOutputCount == 2`
- `OpInputCovenantId(1) == OpOutputCovenantId(0)` and non-zero

Guest additionally checks: reconstruct expected `token_out_spk` from the named
template and the intended delivery state; require it equals the witnessed
output 0 SPK; require `token_in_spk` is a KCC-20 state owned by this vault's
script hash; require non-minter delivery; require amount conservation across
the transfer.

Scheme byte 0x01 (pure KAS roll) is unchanged. A vault instance is one
redeem script, so a token-capable vault is created with scheme 0x03 and keeps
that shape for life.

### Receive (fund a token into the vault)

No Path A proof. A normal KCC-20 `transfer` to owner `SCRIPT_HASH(vault)` plus
an authorizer KAS UTXO at the vault address if one is not already present.
The wallet records the token position from chain state.

### Recover / veto

Path B and v2 veto/complete move KAS only in the current scripts. Tokens at a
recovered vault address move only if a later scheme-0x03 spend (or a dedicated
recovery transfer) is built. Until then, `drill` reports token positions as
stranded-risk if the recovery horizon has passed and no token exit exists.

On a vault with a bound Path B (every vault created from 30 October 2026,
WC-RT-65) a dedicated recovery transfer is not possible in the current script:
the bound branch allows exactly one input, and a token moves only in a
transaction that also spends the vault UTXO. Tokens held by a bound vault
therefore leave through Path A only, and must be moved while Path A is
healthy. The same one-input rule stops a preimage holder from taking them. A
token-aware bound branch for scheme-0x03 vaults is an open design question
(`docs/PATH-B-OUTPUT-BINDING.md` section 6).

## Families in detail

### KCC-20 and other KCC20-shaped templates

State (kcc20.sil field order):

    ownerIdentifier byte[32]
    identifierType  byte     (0 pubkey, 1 script hash, 2 covenant id)
    amount          int      (fixed 8-byte little-endian in the state push)
    isMinter        bool     (1 byte 0/1)

Ownership for vault-held tokens is always `IDENTIFIER_SCRIPT_HASH`, owner =
blake2b-256(redeem). The token moves only in a transaction that spends the
vault UTXO (authorizer pattern).

Templates are named by `(prefix, suffix, template_hash)`. Any additional KCC
token that uses this four-field layout is supported by the same builders.
Extended-state templates (a fifth field) are refused with
`TOKEN_TEMPLATE_EXTENDED` until a new journal scheme names the extra fields.

### KCC-20Minter

The controller is not a spendable balance. The wallet tracks minter branches
and remaining issuance when the artifact is a KCC20Minter. Minting is an
admin action on the controller covenant, not a Path A vault spend. `status`
lists controllers; `vault token mint` is refused with `TOKEN_MINTER_NOT_VAULT`
until a controller-authorized guest path exists.

### KTT

KCC20-shaped (four fields) plus a trust tag in the locking script. Same
builders when the artifact is KCC20-shaped. Trust-tag and registry checks stay
in the token covenant; the vault binds SPKs as for KCC-20.

### KRC-20

Indexer-only. `assets.py` records `AssetKind.KRC20` positions as
`AddressBalance` with `consensus_secured=False`. Spend path requires an
optional secp256k1 indexer key in the vault descriptor
(`indexer_key_id`, never a raw key in the descriptor). The PQ quorum does not
authorize KRC-20 movement. `status` always prints that warning.

## Mass and fees

Token outputs carry carrier KAS (`MIN_KCC20_OUTPUT`, 2 KAS floor, as in a
legacy KCC-20 implementation) because KIP-9 storage mass charges `p=2` for covenant outputs. The
token spend builder runs `gate_spend` with:

- vault input: zk compute budget as today
- token input: `TOKEN_INPUT_COMPUTE_BUDGET` = 2 (measured in the engine on the
  2-in/2-out spend: the legacy leader for a vault-owned token uses 11,186
  script units; a budget of 0 is refused, 1 passes; the co-spend still pays
  the vault budget)

Fee is paid from the vault KAS input (or a fee input with no covenant).
Value conservation: token amounts conserve on the covenant path; KAS
conservation is `in - out == fee` as today.

## Extension points used

- `wallet/assets.py`: family, id, positions, inventory, coverage matrix
- `wallet/kcc20.py`: state encode/decode, SPK, template check
- `wallet/ma_journal.py`: scheme 0x03 preimage (Python + guest agreement)
- `wallet/token_spend.py`: fund/spend builders, refuse codes
- `wallet/pqvault.py`: opcodes, `gate_spend`, Path A fragments
- guests: `wallet/guest-wallet` and `prover/methods/guest-wallet`

## Red team register

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| MA-RT-01 | CRITICAL | Token destination/amount only in the witness would let a coordinator move tokens where the quorum did not authorize | Journal binds `token_out_spk` from introspection (`OpTxOutputSpk(0)`); guest reconstructs expected SPK from template+state and requires equality |
| MA-RT-02 | CRITICAL | Binding covenant id but not state would authorize any amount to any owner of that template | SPK is P2SH(template||state); binding SPK binds state |
| MA-RT-03 | HIGH | Token input without matching covenant id could ride along and leave with the vault KAS | Script requires `OpInputCovenantId(1)==OpOutputCovenantId(0)` non-zero and input count 2 |
| MA-RT-04 | HIGH | Minter-flag delivery could inflate supply when the vault spends an ordinary branch | Guest refuses `isMinter` on delivery; ordinary branch conservation is the token covenant's job |
| MA-RT-05 | HIGH | KRC-20 presented as PQ-secured would mislead operators | `consensus_secured=False`, CLI warning on every balance and spend |
| MA-RT-06 | HIGH | Foreign covenant token at vault address cannot move | Builders refuse foreign template/covenant; `drill` reports unmatched token UTXOs at vault addresses as `TOKEN_FOREIGN_STRANDED` |
| MA-RT-07 | MEDIUM | Storage mass on covenant outputs understates fee | `utxo_plurality` already takes `has_covenant`; token outputs pass True; floor 2 KAS carrier |
| MA-RT-08 | MEDIUM | Scheme 0x01 vault accidentally asked to spend a token | Refuse `TOKEN_NEEDS_SCHEME_03`; create a token-capable vault |
| MA-RT-09 | MEDIUM | Guest and script disagree on journal layout | Fixed-width 257-byte layout; Python and Rust tests pin byte equality; conformance probe reconstructs on the real engine |
| MA-RT-10 | LOW | KCC-20Minter admin path confused with vault spend | Distinct refuse code and `status` section |

## Coverage matrix (first complete pass)

| Capability | KAS | KCC-20 | Other KCC | KTT | KRC-20 | Minter |
|---|---|---|---|---|---|---|
| Inventory / status | yes | yes | yes | yes | yes (indexer) | yes (tracked) |
| Receive | yes | yes | yes | yes | yes (address) | n/a |
| PQ spend | yes | yes | yes | yes | **no** | **no** |
| Path B recover | yes | no on a bound vault (Path A only); token exit open | same | same | n/a | n/a |
| Engine conformance | yes | yes (token_spend_conformance) | same | same | n/a | n/a |

## Token shapes (updated 24 Oct 2026)

| Shape | State fields | Status |
|---|---|---|
| **final** | amount, owner, owner_scheme, borrow_scheme, borrow_guard, extension_commitment | KCC-20 Final (kcc-0020) |
| **legacy** | ownerIdentifier, identifierType, amount, isMinter | silverscript / a legacy KCC-20 implementation |
| **draft** | same as legacy | pre-Final naming; test only |

New vaults should pin and spend **final**. Journal scheme 0x03 still binds
`token_in_spk` / `token_out_spk` / covenant id, so SPK commits to whichever
state layout the template uses.

Hardening now in-tree:
- `wallet/review.py`: review-hash binding
- `wallet/broadcast.py`: SIGHASH_ALL-only + local txid binding
- `wallet/pins.py`: template pin registry (fail closed)
- `wallet/krc20_index.py`: dual-indexer KRC-20
- `wallet/backup.py`: `pq-backup-v2` (Argon2id or scrypt; AES-256-GCM or an HMAC-SHA256 fallback, named in the header; reads v1)

## What is not built

- Token-aware v2 (unvault/complete/veto with a token leg)
- KCC-20Minter mint through the vault guest
- KRC-20 PQ authorization (impossible under Kasplex trust model)
- Extended-state KCC tokens beyond four fields
- A real (non dev mode) scheme-0x03 receipt and a TN10 token spend (engine conformance for 0x03 passes, 6 of 6 on v2.1.0)
- Mainnet use. Testnet only.
