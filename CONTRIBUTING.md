# Contributing

## Before anything else

Read `docs/SECURITY.md`. This is custody software. A defect here loses money
that cannot be recovered, and the project has no insurance, so the standard is
higher than the code's age would normally justify.

## The one rule that matters

**Anything that touches a script, a binding, or a mass calculation must be
proven against the real thing, not against a unit test.**

The conformance suites in `wallet/conformance/` and `wallet/v2/conformance/`
run our actual bytes through rusty-kaspa's real `TxScriptEngine` and consensus
mass functions. They have caught real defects, for example WC-RT-21 to WC-RT-23
in `docs/WALLET-CORE_v0.1.md`, one of which had left Path B unspendable
(self-recorded). A change in these areas
without a corresponding conformance test will not be merged.

    python3 -m unittest discover -s wallet -p 'test_*.py' -t .
    make conformance RK=<rusty-kaspa v2.1.0 checkout>

## Changes that change an address

The vault address commits to the policy hash, the guest image id and the
recovery parameters. Touching the guest, the policy encoding or the script
shape changes every address derived from it, and funded vaults become
spendable only through their recovery path. Such a change needs: a version
byte or an image-id bump recorded in `wallet/v2/GUEST_V2_IMAGE_ID.txt`, a
register entry, and a migration note. It is not a refactor.

## Style

- Comments explain why, and especially why something is not the obvious shape.
  Several functions here exist to prevent a specific defect; the comment says
  which one and what it cost.
- Every defect found gets a register entry in `docs/WALLET-CORE_v0.1.md` with
  a WC-RT number, a concrete failure scenario, and how it was caught. Fixing
  something quietly loses the most valuable part of the fix.
- No em-dashes.

## Licensing of contributions

By contributing you agree your contribution is licensed under Apache-2.0, per
section 5 of the licence. Contributions must be your own work and free of
third-party code you do not have the right to relicense. Given the licensing
discipline described in `PROVENANCE.md`, a contribution derived from another
Kaspa wallet's source will be rejected even if that project is permissively
licensed.
