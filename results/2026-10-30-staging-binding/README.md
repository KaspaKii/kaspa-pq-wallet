# Results, 30 October 2026: WC-RT-66 to WC-RT-74

Logs for `docs/STAGING-BINDING.md`, from the M1 Max. Paths are shortened to
`<worktree>`, `<scratch>`, `<tmp>` and `<home>`; cargo's per-crate compile lines
are dropped.

| File | What |
|---|---|
| `conformance-v2.1.0.log` | `wallet/conformance/run.sh` on a clean `git archive v2.1.0` (01b532e8): 68 of 68 |
| `guest-repro-builds.log` | two cold Docker builds (r0.1.91.1, `--locked`, fresh target dirs, distinct `PQ_REPRO_NONCE`): identical v1 and v2 IDs |
| `guest-exerciser-dev-mode.log` | prover `test_v2_guest` in dev mode, throwaway in-memory keys, against `v2_guest_vectors.json`: 16 of 16 as predicted |
| `v2_guest_vectors.json` | the vectors, from `python3 -m wallet.v2.gen_guest_vectors`; test-only seeds, no keys |
| `host-build.log` | `cargo build --release --locked -p host --bins`: every host binary compiles |
| `python-suite.log` | the wallet suite (381) and the WOTS spike suite (13) |
