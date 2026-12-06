#!/bin/sh
# Stage and run the engine conformance suite against a rusty-kaspa checkout.
#
#   wallet/conformance/run.sh <rusty-kaspa-dir> [e2e-export-dir] [v2-anchor-export-dir]
#
# Synthetic fixtures are regenerated from this repo on every run. Real-receipt
# fixtures come from a proof export when one is given, otherwise from
# wallet/conformance/fixtures/ when committed there. A test whose fixture is
# missing is skipped and named, never silently passed. Run it against the
# exact rusty-kaspa release running on mainnet (docs/VERSIONS.md).
#
# Copyright (c) 2026 KiiLabs.
set -eu

RK=${1:?usage: run.sh <rusty-kaspa-dir> [e2e-export-dir] [v2-anchor-export-dir]}
E2E=${2:-}
V2A=${3:-}
PY=${PY:-python3}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
RK=$(cd "$RK" && pwd)
T="$RK/crypto/txscript/tests"
FIX="$ROOT/wallet/conformance/fixtures"
mkdir -p "$T"
cd "$ROOT"

cp wallet/conformance/pqvault_conformance.rs wallet/conformance/token_spend_conformance.rs \
   wallet/conformance/witness_control_conformance.rs wallet/conformance/tn10_anchor_conformance.rs \
   wallet/conformance/sighash_conformance.rs wallet/conformance/pathb_bound_conformance.rs \
   wallet/conformance/pathb_bound_receipts_conformance.rs wallet/conformance/staging_bound_conformance.rs \
   wallet/v2/conformance/pqvault_v2_conformance.rs wallet/v2/conformance/v2_anchor_conformance.rs "$T/"
$PY wallet/gen_conformance_fixture.py "$T/fixture.rs"
$PY wallet/gen_token_spend_fixture.py "$T/fixture_token.rs"
$PY wallet/v2/gen_v2_fixture.py "$T/fixture_v2.rs"
$PY wallet/gen_pathb_fixture.py "$T/fixture_pathb.rs"
$PY wallet/v2/gen_staging_fixture.py "$T/fixture_staging.rs"
cp wallet/conformance/slh_vault_conformance.rs "$T/"
$PY wallet/slh/gen_conformance_fixture.py "$T"

tests="token_spend_conformance sighash_conformance pqvault_v2_conformance pathb_bound_conformance"
tests="$tests staging_bound_conformance slh_vault_conformance"
skipped=""

if [ -n "$E2E" ]; then
    $PY wallet/gen_e2e_fixture.py "$E2E" "$T/fixture_e2e.rs"
elif [ -f "$FIX/fixture_e2e.rs" ]; then
    cp "$FIX/fixture_e2e.rs" "$T/"
fi
if [ -f "$T/fixture_e2e.rs" ]; then
    tests="$tests pqvault_conformance witness_control_conformance tn10_anchor_conformance"
else
    skipped="$skipped pqvault_conformance witness_control_conformance tn10_anchor_conformance"
fi

if [ -n "$V2A" ]; then
    $PY -m wallet.v2.gen_v2_anchor_fixture "$V2A" "$T/fixture_v2_anchor.rs"
elif [ -f "$FIX/fixture_v2_anchor.rs" ]; then
    cp "$FIX/fixture_v2_anchor.rs" "$T/"
fi
if [ -f "$T/fixture_v2_anchor.rs" ]; then
    tests="$tests v2_anchor_conformance"
else
    skipped="$skipped v2_anchor_conformance"
fi

# WC-RT-65: the real receipts again, beside bound recovery branches.
if [ -f "$T/fixture_e2e.rs" ] && [ -f "$T/fixture_v2_anchor.rs" ]; then
    $PY wallet/gen_pathb_fixture.py "$T/fixture_pathb.rs" "$T/fixture_e2e.rs" \
        "$T/fixture_v2_anchor.rs" "$T/fixture_pathb_receipts.rs"
    tests="$tests pathb_bound_receipts_conformance"
else
    skipped="$skipped pathb_bound_receipts_conformance"
fi

args=""
for t in $tests; do args="$args --test $t"; done
echo "rusty-kaspa: $(git -C "$RK" describe --tags --always 2>/dev/null || basename "$RK")"
echo "running:$(printf ' %s' $tests)"
[ -n "$skipped" ] && echo "SKIPPED (no real-receipt fixture):$skipped"
cd "$RK"
# shellcheck disable=SC2086
cargo test --release --no-fail-fast -p kaspa-txscript $args -- --nocapture --test-threads=1
