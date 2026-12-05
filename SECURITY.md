# Security policy

## Known issue: the zk spend path is not sound

RISC Zero advisory GHSA-g6qg-9j8p-7j87 (critical, published 11 November 2026,
https://github.com/risc0/risc0/security/advisories/GHSA-g6qg-9j8p-7j87) lets a
prover make a receipt assert any image ID and journal under the same control
root. This code pins `risc0-zkvm` 3.0.5, inside the affected range. Kaspa has
said that its tag-0x21 verifier, which checks these receipts, is unsound and
deprecated until a future hard fork repairs it (asserted by Kaspa). It follows
that the zk branches, v1 Path A and the v2 UNVAULT, can be satisfied without
the ML-DSA quorum by anyone who runs a prover (modelled from the advisory; no
forged spend was attempted). v1 Path B, v2 RECOVER and v2 VETO are
hash-preimage scripts and are not affected, but they do not protect a v2
vault from a forged unvault: the staging script's shape (its delay, veto set
and fee cap) is checked inside the guest, not by the vault script, so a forged
receipt can send a v2 vault's funds straight to any single output (modelled
from the scripts). Do not fund new vaults until the zk path is sound again.
Moving these branches to a sound verifier is open work.

## Status, plainly

**This software carries no warranty and no insurance. It has never held
anything of value and it should not.**

Whatever has been run on chain was run on Kaspa testnet-10 with throwaway
keys, and not everything published here has been run on chain. Testnet coins
are free and valueless. The threat model, the
verification status of every security property, and the full defect register
are in `docs/SECURITY.md` and `docs/WALLET-CORE_v0.1.md`. Read the status
matrix before forming a view: it distinguishes what is proven by test, what is
proven on-chain, what is mitigated, and what is an open reliance.

Three adversarial self-review passes on 5 August 2026, run by the project
itself, recorded 31 defects (WC-RT-27 to WC-RT-57
in `docs/WALLET-CORE_v0.1.md`), two of which would have lost funds. That is the base rate for code of this age
and it is the reason for the paragraph above.

## Reporting a vulnerability

Report privately, not as a public issue, through GitHub private vulnerability
reporting on this repository: the Security tab, then "Report a vulnerability".

Include what you found, how to reproduce it, and what an attacker gains. If it
concerns funds at risk, say so in the subject line.

You will get an acknowledgement within 3 working days and an assessment within
10. Findings are added to the register in `docs/WALLET-CORE_v0.1.md` with
attribution unless you ask otherwise, and the register is public whether or
not the finding is flattering.

There is no bounty programme yet. When one exists it will be announced here.

## Scope

In scope: the wallet core, the script builders, the zkVM guests, the binding
and mass models, the operational tooling, and the documented procedures. A
defect in a procedure that leads a competent operator to lose funds is in
scope; procedures are part of the system.

Out of scope: the Kaspa consensus implementation, the RISC Zero proving
system, and the ML-DSA reference implementation. Report those upstream. Their
place in the trust base is stated explicitly in `docs/SECURITY.md` section 3,
and a defect in any of them defeats this software regardless of what we do.

## What we will not claim

The wording is quantum-resistant, never quantum-proof. No security claim is
made here without its evidence attached and its caveats stated, and no claim
of production readiness is made.
