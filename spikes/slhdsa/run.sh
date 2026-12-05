#!/bin/sh
# Run the SLH-DSA spike's engine conformance suite on a clean rusty-kaspa tree.
#
#   spikes/slhdsa/run.sh [clean-rusty-kaspa-tree]
#
# With no argument, archives tag v2.1.0 (the mainnet release, docs/VERSIONS.md)
# from $RUSTY_KASPA (default $HOME/rusty-kaspa) into a fresh temp directory.
# Pass a tree you archived yourself to reuse its build cache. Fresh throwaway
# keys and a new fixture are generated on every run; nothing is written to
# this repository.
#
# Copyright (c) 2026 KiiLabs.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
TAG=v2.1.0
RK=${1:-}
if [ -z "$RK" ]; then
    RK=$(mktemp -d)/rusty-kaspa-$TAG
    mkdir -p "$RK"
    git -C "${RUSTY_KASPA:-$HOME/rusty-kaspa}" archive "$TAG" | tar -x -C "$RK"
    echo "archived $TAG ($(git -C "${RUSTY_KASPA:-$HOME/rusty-kaspa}" rev-parse --short "$TAG")) into $RK"
fi
T="$RK/crypto/txscript/tests"
mkdir -p "$T"
cp "$HERE/slh_conformance.rs" "$T/"
PYTHONDONTWRITEBYTECODE=1 ${PY:-python3} "$HERE/gen_slh_fixture.py" "$T"
cd "$RK"
cargo test --release -p kaspa-txscript --test slh_conformance -- --nocapture --test-threads=1
