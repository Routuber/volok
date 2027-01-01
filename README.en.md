# Volok (`Волок v0.5.0`)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-0ea5e9.svg)](LICENSE)
[![Rust: 1.81+](https://img.shields.io/badge/Rust-1.81%2B-f97316.svg)](Cargo.toml)
[![OpenWrt ARM64 Client: 1.63 MiB](https://img.shields.io/badge/OpenWrt_ARM64_Client-1.63_MiB-10b981.svg)](README.md)
[![Soak Gates: 28/28 PASS](https://img.shields.io/badge/Certification_Gates-28%2F28_PASS-22c55e.svg)](README.md)

**[Русская документация (`README.md`)](README.md)** · **[Architecture (`ARCHITECTURE.md`)](ARCHITECTURE.md)** · **[Cascade & OpenWrt Guide (`docs/CASCADE-AND-OPENWRT.md`)](docs/CASCADE-AND-OPENWRT.md)** · **[Security Policy (`SECURITY.md`)](SECURITY.md)**

**Volok (`Волок`)** is a clean-room **Apache License 2.0** multipath transport engine and L3/L4 tunnel daemon written in Rust by **[Routuber.org](https://routuber.org)** for high-loss wireless links, multi-relay traffic engineering, real-time `0.00 ms` UDP gaming/voice, and resource-constrained OpenWrt routers (`1.38–1.63 MiB` stripped `aarch64-musl` binaries).

## Name Origin

Historically, a *volok* (*волок*) was an overland portage connecting two river basins across a watershed. Whenever rapids, shoals, or rocky ridges interrupted a direct river channel, crews hauled their vessels ashore over timber rollers into the neighboring navigable waterway without unloading cargo or abandoning the journey. **Volok** brings the same mechanics to packet networks: seamlessly carrying active flows across fading LTE cells, congested peering links, CGNAT flow quotas, and parallel intermediate `volok-relay` nodes without dropping client connections.

## What's New in `v0.5.0`

- **Smart Multipath Scheduling (`AdaptiveStriping` ETT, `FlowBalanced`, `SingleBestPath`)**: Eliminates false repair bloat on heterogeneous relays (`30 / 60 ms` skew on a `50 MiB` transfer: **`0` false repair shards**, **`1.026x` wire ratio**, **`97.1 Mbps`** goodput under a `100 Mbps` cap in `Gate 25`).
- **3-Way Split Flow Control & Per-Stream `DRR` Queues**: Separates transport delivery ACKs from per-stream `Frame::StreamWindow` grants (`2 MiB` initial cap) and isolates short interactive flows (`<= 256 KiB`) from bulk streams. Pausing a `32 MiB` download for **`12 seconds`** caps client buffer growth at **`2.01 MiB`**, serves concurrent `128 KiB` web pages in **`52–67 ms`**, and resumes all `32 MiB` losslessly (`Gate 26`).
- **QUIC RFC 9002 `Frame::AckRanges` Pinpoint SACK & 5-Tier Per-Path Direct `STREAM`**: Clean and low-loss paths transmit `Frame::StreamData` directly without touching `AdaptiveFecEncoder` or `PacketPool`, recovering rare drops in `1 RTT` via multi-range SACK (`Gate 27`).
- **Hardware-Accelerated `RelayEnvelope` (`RFC 4543 AES-128-GMAC`)**: Replaces software `BLAKE2s` with `AES-128-GMAC` (`AESE + PMULL` on ARMv8 `MT7981`, `AES-NI + PCLMULQDQ` on `x86_64`), boosting relay envelope verification to **`15.41 Gbps/core`** (`2.9×` faster than `BLAKE2s`) and full single-core E2E `TransportSession` throughput to **`2.68 Gbps`** (`Gate 23`).
- **Native Linux / OpenWrt Kernel TCP Transparent Mode (`KernelTcpProxy` / `nftables TPROXY`)**: Optional `transparent_tcp_listen` + `volok-client print-tproxy-rules` accepts LAN TCP connections directly via kernel TCP sockets (`IP_TRANSPARENT` + `SO_ORIGINAL_DST`, **`2.42 Gbps`** in `Gate 28`) while keeping `TUN` active for `0.00 ms` UDP gaming and universal L3 routing.
- **Dual-Thread Router Client & Multi-Core CID-Sharded Server**: Dedicated `volok-udp-rx` ingress thread (`RX_ARENA` `1.22 ms` per 4,000 idle polls), receiver-clocked `BBRv3` (`0` UDP socket drops on `192 KiB` router buffers at `37.55 Mbps` with automatic **`210.2 Mbps`** scale-up in `Gate 21`), and lock-free `ShortHeader::peek_path_cid` multi-core worker shards on `volok-server` (`Gate 24`).

See **[`README.md`](README.md)** for full `28-Gate` benchmark tables, charts, testbed details, and step-by-step Linux & OpenWrt deployment instructions.

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**. Copyright © 2026–2027 **[Routuber.org](https://routuber.org)**.
