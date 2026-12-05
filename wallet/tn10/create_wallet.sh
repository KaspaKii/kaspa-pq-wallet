#!/usr/bin/env bash
# Create a FRESH testnet-10 wallet for the PQ vault test.
#
# Deliberately interactive: you set the password and you record the mnemonic.
# Neither is ever passed through tooling, logged, or seen by anyone else.
#
# Testnet-10 only. Testnet coins are free and valueless. Do NOT reuse this
# wallet, its password, or its mnemonic for anything that holds real value.

set -euo pipefail

WALLET_BIN="${WALLET_BIN:-$HOME/rusty-kaspa-v2.0.0/target/release/kaspa-wallet}"
NODE="${NODE:-127.0.0.1:17210}"
WALLET_NAME="${WALLET_NAME:-pqvault-tn10}"

if [ ! -x "$WALLET_BIN" ]; then
  echo "kaspa-wallet not found at $WALLET_BIN" >&2
  echo "build it:  cd ~/rusty-kaspa-v2.0.0 && cargo build --release --bin kaspa-wallet" >&2
  exit 1
fi

if ! pgrep -f "kaspad.*netsuffix=10" >/dev/null 2>&1; then
  echo "WARNING: no testnet-10 kaspad appears to be running." >&2
  echo "         start one, e.g.:" >&2
  echo "         kaspad --testnet --netsuffix=10 --utxoindex --rpclisten-borsh=127.0.0.1:17210" >&2
  echo >&2
fi

cat <<EOF
------------------------------------------------------------------
 Creating a testnet-10 wallet: $WALLET_NAME
 Node: $NODE

 Type these commands at the "\$" prompt, in order:

   network testnet-10
   server $NODE
   connect
   wallet create $WALLET_NAME
       -> you will be asked for a password (choose one, remember it)
       -> it will print a MNEMONIC. Write it down on paper now.
          It is the only way to recover this wallet.
   address
       -> copy the kaspatest:... address it prints. That is what you fund.
   exit

 Then fund the address from a testnet faucet (see
 docs/RUNBOOK-TN10.md section 1), and re-open later with:
   $WALLET_BIN     then:  open $WALLET_NAME   /   list
------------------------------------------------------------------

EOF

exec "$WALLET_BIN"
