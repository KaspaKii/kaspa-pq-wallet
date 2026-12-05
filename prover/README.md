# kaspa-pq-wallet prover

The RISC Zero workspace behind the wallet in the parent directory: the zk
guests that every vault address commits to, and the host tools that produce
succinct receipts for them.

> **Testnet only. No warranty.**
> The host tools use test keys held on the proving machine. They are testnet
> tooling, not a production signer.

## Layout

| Path | What it is |
|---|---|
| `methods/guest-wallet/` | v1 vault spend guest (K-of-N ML-DSA-44) |
| `methods/guest-wallet-v2/` | v2 tiered vault guest |
| `methods/guest/`, `guest-slhdsa/`, `guest-falcon/` | signature verification guests used for benchmarking ML-DSA-44, SLH-DSA-128s and Falcon-512. Not on the custody path |
| `host/src/bin/` | provers, signer, anchor tool and benchmark drivers |
| `host/src/lib.rs` | shared helpers. Its `anchor` module is copied from the `kcp-pq-anchor` crate in `github.com/KaspaKii/Portrait` (MIT) |

The two vault guests are copies of the reviewed sources under
`../wallet/guest-wallet` and `../wallet/v2/guest`. The wallet's
`test_guest_sync.py` fails if they differ.

## Requirements

- Rust (stable, with `rust-src`).
- RISC Zero 3.0.5, installed with `rzup`. The Kaspa verifier accepts receipts
  from a compatible version only, so do not change it casually.
- Docker, for the two vault guests. They build in the pinned image
  `risczero/risc0-guest-builder:r0.1.91.1`.

## Build

    cargo build --release --locked -p host --bins

The first build downloads dependencies and takes a while. See the parent
README for how to read back the guest image IDs and compare them with the
recorded values.

Apple Silicon uses Metal automatically. For NVIDIA, add `--features cuda`.

## Run

    RISC0_DEV_MODE=1 cargo run --release --bin prove_wallet   # logic check only
    cargo run --release --bin prove_wallet                    # real succinct receipt

A development-mode receipt proves nothing. A real proof of a 2-of-3 spend took
about 20 to 25 minutes on an Apple M1 Max, longer under load (measured).

The wallet's `./pq vault unvault` and the runbooks in `../docs` call these
tools for real testnet-10 spends. Replication steps for the benchmarks and for
anchoring a receipt on testnet-10 are in [SETUP.md](SETUP.md).

## Licence

MIT. See [LICENSE](LICENSE). Copyright 2026 KiiLabs.
