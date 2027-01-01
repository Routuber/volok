# Volok (`Волок v0.4.0`)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-0ea5e9.svg)](LICENSE)
[![Rust: 1.81+](https://img.shields.io/badge/Rust-1.81%2B-f97316.svg)](Cargo.toml)
[![OpenWrt Client: 1.82 MiB](https://img.shields.io/badge/OpenWrt_Client-1.82_MiB-10b981.svg)](README.md)
[![Soak Gates: 20/20 PASS](https://img.shields.io/badge/Certification_Gates-20%2F20_PASS-22c55e.svg)](README.md)

**[Русская документация (`README.md`)](README.md)** · **[Architecture (`ARCHITECTURE.md`)](ARCHITECTURE.md)** · **[Cascade & OpenWrt Guide (`docs/CASCADE-AND-OPENWRT.md`)](docs/CASCADE-AND-OPENWRT.md)** · **[Security Policy (`SECURITY.md`)](SECURITY.md)**

**Volok (`Волок`)** is a clean-room **Apache License 2.0** multipath transport engine and L3/L4 tunnel daemon written in Rust by **[Routuber.org](https://routuber.org)** for high-loss wireless links, multi-relay traffic engineering, real-time low-latency UDP gaming/voice, and resource-constrained OpenWrt routers (`1.46–1.82 MiB` stripped binaries).

## Name Origin

Historically, a *volok* (*волок*) was an overland portage connecting two river basins across a watershed. Whenever rapids, shoals, or rocky ridges interrupted a direct river channel, crews hauled their vessels ashore over timber rollers into the neighboring navigable waterway without unloading cargo or abandoning the journey. **Volok** brings the same mechanics to packet networks: seamlessly carrying active flows across fading LTE cells, congested peering links, CGNAT flow quotas, and parallel intermediate `volok-relay` nodes without dropping client connections.

## Highlights (`v0.4.0`)

- **Zero-Drop Multi-Relay Cascade Mesh (`volok-relay`, `1.46 MiB`)**: Stripe a single end-to-end `Noise_IK` session across multiple independent intermediate entry IPs (or multi-hop relay chains) into **one final `volok-server`**, with a `12-byte` `BLAKE2s-256` `RelayEnvelope` access token (`0` unauthorized packets forwarded upstream) and live `SIGHUP` / `TOML` hot-reload with **`0` session rehandshakes**.
- **Sticky Best-Route UDP Gaming (`0.00 ms` Hold Delay) + Cross-Relay `1+1`**: Bulk `Split-TCP` aggregates bandwidth across all healthy relays (`WRR`), while `GamingFastLane` pins the primary stream to the single lowest-RTT path (`select_sticky_best_gaming_path` with anti-flap hysteresis), sends a first-arrival `1+1` shadow copy across a second independent relay, and sends sliding-window `XOR` parity across a third (`100.00%` delivery for `Valorant 128Hz` & `CS2 1328B` probes under `12%` burst loss, `0` duplicate packets).
- **Standards-Compliant Wire Framing & Flow-Quota Port Rotation**: Authentic `RFC 9001 QUIC v1 Initial` (`AES-128-GCM` + `AES-128-ECB HP` + 24-domain Multi-CDN `SNI` pool), `RFC 5389 STUN/DTLS 1.2` (`CRC-32 FINGERPRINT`), `TLV CPS` pre-flight compiler, proactive Make-Before-Break port-range rotation before `16 KB / 24-packet` stateful CGNAT/middlebox flow limits, `TCP/443 TLS 1.3 ApplicationData` transport fallback, and zero-wire-overhead **256-bit `PQ-PSK`**.
- **3.1×–10.2× Lower Single-Core CPU Cost & 8.4× Smaller Binary**: `1.40 / 1.36 / 11.05 s/GB` on `Google Colab Broadwell AVX2` (and `0.79 / 0.78 / 4.67 s/GB` — up to **`10.23 Gbps/core`** — on `Intel Xeon 6985P-C`), `1.82 MiB` stripped client binary, and `139.1–141.1 MB` peak RSS across `3,200` concurrent active streams.

See **[`README.md`](README.md)** for benchmark charts, testbed specifications, and step-by-step deployment instructions for `volok-server`, `volok-relay`, Linux clients, and OpenWrt routers.

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**. Copyright © 2026–2027 **[Routuber.org](https://routuber.org)**.
