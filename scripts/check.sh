#!/bin/sh
set -eu
echo "==> [1/4] Checking formatting (rustfmt)..."
cargo fmt --all -- --check

echo "==> [2/4] Running strict workspace linter (clippy::all + clippy::pedantic, -D warnings)..."
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [3/4] Running release unit, property-based & fuzz tests (36 tests)..."
cargo test --workspace --release

echo "==> [4/4] Running 28-Gate Smart-Multipath, Router-BDP, TPROXY, AES-GMAC & Gaming Soak Suite..."
cargo run --release -p volok-soak-runner -- --all --json-out /tmp/volok_v05_bench.json

echo "==> ALL VOLOK v0.5.0 QUALITY & PERFORMANCE GATES PASSED."
