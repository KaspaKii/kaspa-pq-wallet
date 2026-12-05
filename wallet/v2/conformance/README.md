# v2 engine conformance

Run through the main runner, which stages the v2 suites too:

    wallet/conformance/run.sh <rusty-kaspa-dir>

12 of 12 (pqvault_v2) and 6 of 6 (v2 anchor) pass on rusty-kaspa v2.1.0
(measured 3 November 2026). Bound staging shapes are covered by
staging_bound_conformance and pathb_bound_conformance. Covers: journal-v2
reconstruction, unvault-to-committed-staging, on-chain valid_from, the
in-script RELATIVE timelock (complete fails one block early, succeeds at the
boundary), destination immutability, M-of-N veto, veto-cannot-redirect, and
M-of-N vault recovery with its absolute horizon.
