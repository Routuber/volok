# Волок (Volok v0.5.1) — Unified Rust Build, Lint & 32-Gate Verification Makefile
# Engineered by Routuber.org (Apache-2.0)

.PHONY: all check fmt lint test soak openwrt clean

all: check

fmt:
	cargo fmt --all -- --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace --release

soak:
	cargo build --workspace --bins --release
	cargo run --release -p volok-soak-runner -- --all --json-out /tmp/volok_v051_bench.json

openwrt:
	cargo build --profile openwrt --bins

check: fmt lint test soak

clean:
	cargo clean
