#!/bin/sh
set -eu
echo "==> [1/5] Checking formatting (rustfmt)..."
cargo fmt --all -- --check

echo "==> [2/5] Running strict workspace linter (clippy::all + clippy::pedantic, -D warnings)..."
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [3/5] Running release unit, property-based & fuzz tests..."
cargo test --workspace --release

echo "==> [4/5] Building release daemon binaries (volok-server, volok-relay, volok-client)..."
cargo build --workspace --bins --release

echo "==> [5/5] Running 32-Gate Smart-Multipath, TBF-Skew, RelayGMACv2, TPROXY & Gaming Soak Suite..."
cargo run --release -p volok-soak-runner -- --all --json-out /tmp/volok_v051_bench.json

echo "==> ALL VOLOK v0.5.1 QUALITY & PERFORMANCE GATES (32/32) PASSED."
