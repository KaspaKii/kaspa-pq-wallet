# Key ceremony

Version 1.0, 5 August 2026. Testnet-10 has never used this procedure: every key
this project has used is a throwaway generated on a networked machine and labelled
as such. That is the honest status, and it is why this document exists as a
procedure to be followed rather than a description of something already done.

The point of a ceremony is not ritual. It is that afterwards you can say
precisely who could have seen what, and you can point at evidence rather than
at a memory.

## What is being created

Two unrelated things, and conflating them is the most common way this goes
wrong.

**Policy keys.** N ML-DSA-44 signing keys. K of them authorize a spend. They
are the only thing that can move funds through the zk path. They never touch a
machine that has seen a network.

**Recovery secrets.** Random 32-byte preimages whose hashes go into the vault
script. They move funds through Path B after an absolute timelock, with no
proof and no policy key involved, to the recovery destination pinned in the
redeem script. They are the answer to "what if the zk
verifier changes", so they must survive independently of everything else,
including the machine and the people who ran the ceremony.

A vault whose policy keys and recovery secrets are held by the same person in
the same place has one control, not two.

## Before the day

- Decide N, K, and the tier ladder if this is a v2 vault. Write down why. The
  tier delays are the veto window; choosing them is a governance decision, not
  a technical one, and it is much harder to change afterwards than before.
- Decide who holds what. Policy key holders and recovery share holders should
  overlap as little as the organisation allows.
- Decide the recovery horizon. It is absolute and it is baked into the address,
  so it is refreshed on every roll, not extended in place.
- Decide the recovery destination (a K-of-N P2SH script that does not depend on
  zk) and, for v2, the cold script and fee caps. They are part of the address.
- Prepare the machine: no network interface has ever been configured, storage
  is new, and it will be destroyed or permanently airgapped afterwards.
- Prepare N sealed containers for the policy key material and M-of-N containers
  for the recovery shares, each labelled with a holder and a location.
- Have at least two people present throughout who are not the operator.

## The ceremony

1. **Record the room.** Video, or two independent written logs. Note the time,
   who is present, and the machine's serial number.
2. **Verify the software.** Check out the wallet repository at a specific
   commit and record the hash. Run `python3 wallet/tn10/keytool.py selftest`
   and record which backend it reports. Run the full test suite and record the
   count. If any of this fails, stop; do not proceed and debug.
3. **Generate the policy keys** on the airgapped machine. This release ships
   no supported offline ML-DSA key generation tool; the prover's key code is
   for test keys only. Write each seed to
   its own medium. Verify each one reads back and produces the expected public
   key before sealing it.
4. **Record the public key hashes** in sorted order. These, plus K and N (plus
   the tier ladder for v2), determine the policy hash, and therefore the
   address. Verify the policy hash the wallet computes matches the one the
   prover computes, on the ladder and keys you actually have.
5. **Generate the recovery secrets** and split each M-of-N:

       python3 -m wallet.tn10.custody split --descriptor <descriptor> --m 2 --n 3

   The tool verifies every threshold subset rebuilds the secret before it
   writes anything. Read that output aloud and have it witnessed.
   A v2 descriptor already holds N recovery secrets and N veto seeds, and its
   script takes any M of each, so the same command, without `--m` and `--n`,
   writes one file per holder instead. To write a secret back later, from the
   shares or from the holders' files:

       python3 -m wallet.tn10.custody rebuild --shares <files> --into <descriptor>
6. **For v2, check the veto table.** Each vetoer publishes its column, and every
   vetoer and keyholder runs `veto.rows_from_columns`, `veto.root` and
   `veto.check_column` against its own seed (docs/STAGING-BINDING.md, S-4).
   Then **derive the vault address** and have two people independently confirm they
   read the same address from two different displays. This is the last moment
   at which an error is free.
7. **Seal and disperse.** Shares leave the room in separate hands, to separate
   places. A set of shares sitting in one drawer is worse than one secret in
   one drawer, because it costs more and buys nothing.
8. **Destroy the working copies.** Wipe or physically destroy the machine's
   storage. Record who did it and who watched.
9. **Fund a trivial amount first**, and spend it back out through Path A. Only
   then fund the real amount. A ceremony that has never been followed by a
   successful spend has not been tested.

## Afterwards, on a schedule

- **Rehearse recovery quarterly**, on a test vault, from the actual shares in
  the actual places. `python3 -m wallet.tn10.custody verify` is a five-minute
  version; a full drill that ends in a broadcast is the real one. A share set
  that has never been recombined is a hope, not a backup.
- **Re-verify the descriptor** against the funded address:
  `python3 -m wallet.tn10.vault_params verify`.
- **Roll before the horizon approaches.** The recovery lock is absolute; a
  vault that reaches its horizon is one that anyone with M shares can force to its
pinned recovery destination (a legacy unbound vault can be swept outright).

## What can still go wrong, and is not solved by this document

The prover sees the public keys and one signed preimage per spend. That is not
a key leak and cannot forge anything, but it does expose those public keys to a
future cryptographically relevant quantum computer for the window before the
funds move. Outsourced proving is therefore a latency product, never a custody
one.

The ceremony cannot verify the RISC Zero toolchain or the Kaspa verifier. Those
are in the trust base, stated explicitly in `docs/SECURITY.md` section 3, and
no procedure here changes that.
