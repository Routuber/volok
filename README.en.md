# Volok (`Волок v0.5.1`)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-0ea5e9.svg)](LICENSE)
[![Rust: 1.81+](https://img.shields.io/badge/Rust-1.81%2B-f97316.svg)](Cargo.toml)
[![OpenWrt ARM64 Client: 1.76 MiB](https://img.shields.io/badge/OpenWrt_ARM64_Client-1.76_MiB-10b981.svg)](README.md)
[![Soak Gates: 32/32 PASS](https://img.shields.io/badge/Certification_Gates-32%2F32_PASS-22c55e.svg)](README.md)

**[Русская документация (`README.md`)](README.md)** · **[Architecture (`ARCHITECTURE.md`)](ARCHITECTURE.md)** · **[Cascade & OpenWrt Guide (`docs/CASCADE-AND-OPENWRT.md`)](docs/CASCADE-AND-OPENWRT.md)** · **[Security Policy (`SECURITY.md`)](SECURITY.md)**

**Volok (`Волок`)** is a clean-room **Apache License 2.0** multipath transport engine and L3/L4 tunnel daemon written in Rust by **[Routuber.org](https://routuber.org)** for high-loss wireless links, multi-relay traffic engineering, real-time `0.00 ms` UDP gaming/voice, and resource-constrained OpenWrt routers (`1.39–1.76 MiB` stripped `aarch64-musl` binaries).

## Name Origin

Historically, a *volok* (*волок*) was an overland portage connecting two river basins across a watershed. Whenever rapids, shoals, or rocky ridges interrupted a direct river channel, crews hauled their vessels ashore over timber rollers into the neighboring navigable waterway without unloading cargo or abandoning the journey. **Volok** brings the same mechanics to packet networks: seamlessly carrying active flows across fading LTE cells, congested peering links, CGNAT flow quotas, and parallel intermediate `volok-relay` nodes without dropping client connections.

## What's New in `v0.5.1`

- **`RelayEnvelope v2` (`20 B`, `RFC 4543 §2` & `NIST SP 800-38D` Nonce-Unique `AES-128-GMAC-64`)**: Derives an isolated `AES-128` subkey and `64-bit` IV prefix via `BLAKE2s-256` for every `(relay_token, RelayDirection, CSPRNG context_id)` tuple, guaranteeing `(key, nonce)` uniqueness across clients, `Uplink`/`Downlink` directions, restarts, and automatic pre-wrap subkey rotations (`Gate 31`: `96/96` unique contexts, `192` blocked reflections, `7` live rotations, `15.1 Gbps/core`). *Upgrade note*: when `relay_token_hex` is used, upgrade `volok-client` and `volok-relay` to `v0.5.1` together.
- **Cold-Start FEC + Shared `100 Mbps` TBF Resilience & Persistent `FlowBalanced` Pinning**: Preserves scheduler path decisions across full-`K` FEC blocks (`current_fec_block_path`), guards `AdaptiveStriping` against slow-tier reordering on shared bottlenecks (`Gate 29`: **`95.8 Mbps`, `0` TBF drops** on `50 MB` across `30/60 ms` 4-relay skew), and keeps `FlowBalanced` stream bindings stable across `10` steps of RTT drift (**`0 / 16` flow switches**, instant migration on path degradation in `Gate 31`).
- **Mid-Transfer Multi-Pause Isolation (`Gates 26 & 30`)**: Bounds per-stream window grants strictly by remaining session buffer capacity without `8 MiB` runaway expansion and adds periodic `Frame::StreamWindow` loss-recovery. Even with **three** concurrent downloads paused simultaneously after `20 MiB` of warm-up (`12 s` freeze), a 4th `128 KiB` web page completes in **`41.0 ms`** (`Gate 30`).
- **`1.00 pkt/s` RFC 9000 §13.2 Idle Wire Discipline, CSPRNG Handshake Entropy & Live 6-Process `KernelTcpProxy` Half-Close (`Gate 32`)**: Eliminates ACK-of-ACK loops and idle `StreamSync` chatter (`1.00 pkt/s` idle with RFC 9002 §6.2 Tail-Loss PTO and `414.9 Mbps` immediate post-idle throughput), randomizes `DCID`/`SCID` and Initial datagram lengths (`[1200..=1248 B]`) via OS `OsRng` (`24/24` unique CIDs), switches all daemons to zero-alloc `BatchUdpSocket::recv_batch_in_place` on `RX_ARENA`, and verifies clean bidirectional TCP half-close (`shutdown(SHUT_WR)`) across **6 real Linux processes** (`volok-server` + `4 × volok-relay` + `volok-client`).

See **[`README.md`](README.md)** for the full `32-Gate` benchmark matrix, version compatibility table, charts, and step-by-step Linux & OpenWrt deployment instructions.

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**. Copyright © 2026–2027 **[Routuber.org](https://routuber.org)**.
