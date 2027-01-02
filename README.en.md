# Volok (`Волок v0.5.2`)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-0ea5e9.svg)](LICENSE)
[![Rust: 1.81+](https://img.shields.io/badge/Rust-1.81%2B-f97316.svg)](Cargo.toml)
[![OpenWrt ARM64 Client: 1.76 MiB](https://img.shields.io/badge/OpenWrt_ARM64_Client-1.76_MiB-10b981.svg)](README.md)
[![Soak Gates: 36/36 PASS](https://img.shields.io/badge/Certification_Gates-36%2F36_PASS-22c55e.svg)](README.md)

**[Русская документация (`README.md`)](README.md)** · **[Architecture (`ARCHITECTURE.md`)](ARCHITECTURE.md)** · **[Cascade & OpenWrt Guide (`docs/CASCADE-AND-OPENWRT.md`)](docs/CASCADE-AND-OPENWRT.md)** · **[Security Policy (`SECURITY.md`)](SECURITY.md)**

**Volok (`Волок`)** is a clean-room **Apache License 2.0** multipath transport engine and L3/L4 tunnel daemon written in Rust by **[Routuber.org](https://routuber.org)** for high-loss wireless links, multi-relay traffic engineering, real-time `0.00 ms` UDP gaming/voice, and resource-constrained OpenWrt routers (`1.39–1.76 MiB` stripped `aarch64-musl` binaries).

## Name Origin

Historically, a *volok* (*волок*) was an overland portage connecting two river basins across a watershed. Whenever rapids, shoals, or rocky ridges interrupted a direct river channel, crews hauled their vessels ashore over timber rollers into the neighboring navigable waterway without unloading cargo or abandoning the journey. **Volok** brings the same mechanics to packet networks: seamlessly carrying active flows across fading LTE cells, congested peering links, CGNAT flow quotas, and parallel intermediate `volok-relay` nodes without dropping client connections.

## What's New in `v0.5.2`

- **RFC 9000 §4.1–4.2 Closed-Window Reopen & `0.80 pkt/s` Post-Recovery Idle Discipline (`Gate 33`)**: Replaces fixed-attempt window refreshes with ACK-tracked `Frame::StreamWindow` delivery (`window_acked_max_stream_data`, capped `250 ms -> 1.0 s` backoff) paired with sender-side `0`-byte `Frame::StreamData` blocked-window probes, recovering cleanly across `0.6 s`, `1.5 s`, `3.0 s`, and `10.0 s` reverse-path outages and returning to `0.80 pkt/s` idle silence.
- **100% Fast-Tier Unidirectional Blackhole Isolation, Auto-Heal & Skew Random-Loss Recovery (`Gate 34`)**: Preserves consecutive probe losses across timeouts, isolates dead fast-tier relays across all 5 outage phases (`77.3–80.5 Mbps` on `100 Mbps` TBF) with automatic fast-tier failback upon recovery, expands `AckRanges` horizon to `2,048` packets with RFC 9002 §6.2 spurious-loss undo, and reaches `77.6 / 68.9 Mbps` under `0.5% / 1.0%` random loss across `30/60 ms` relay skew.
- **Per-Path FEC Accumulators for `FlowBalanced` (`Gate 35`)**: Replaces the shared pending FEC block with `[PendingPathBucket; 8]`, delivering `0` cross-relay route violations and full-`K` blocks (`AvgK = 22.3`, `1.215x` wire multiplier at `5%` loss) across 16 interleaved flows with mid-block relay-failure migration.
- **`372.4 Mbps` Single-Stream `60 ms` WAN & `946.5 / 661.9 Mbps` Live 6-Process `TPROXY` on Default Linux `rmem_max = 212992` (`Gate 36`)**: Combines sub-burst pacing (`<= 48` datagrams per low-RTT wakeup + `yield_now()`), Make-Before-Break `retiring_sockets` client port rotation, auto-tuned `2 -> 12 MiB` active stream BDP window (preserving `1.99 MiB` paused isolation in `Gates 26 & 30`), `libc::poll` in `volok-relay`, cross-thread `RxScratchPool`, per-path `est_bw_bps` in `ETT` (`76.5 Mbps` across `80 + 15 Mbps` equal-RTT TBFs), Prometheus counters (`volok_rx_queue_drops_total`, `volok_tx_drop_packets_total`, `volok_relay_auth_failures_total`), and zero-warning `clippy -D warnings` cleanliness on Rust `1.93+` / `1.101+`.

See **[`README.md`](README.md)** for the full `36-Gate` benchmark matrix, version compatibility table, charts, and step-by-step Linux & OpenWrt deployment instructions.

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**. Copyright © 2026–2027 **[Routuber.org](https://routuber.org)**.
