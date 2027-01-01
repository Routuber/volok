# Руководство оператора: Мульти-релейные каскады и роутеры OpenWrt (`Волок v0.5.1`)

Инженерная памятка **[Routuber.org](https://routuber.org)** по развёртыванию отказоустойчивой каскадной сети `Волок` без разрыва пользовательских сессий.

## 1. Совместимость версий при обновлении до `v0.5.1`

В релизе **`v0.5.1`** внешняя оболочка авторизации промежуточных узлов обновлена до **`RelayEnvelope v2` (`20 байт`)**: к счётчику и аппаратному тегу `AES-128-GMAC-64` добавлен 64-битный `CSPRNG context_id` с битом направления (`Uplink` / `Downlink`) и выводом изолированного подключа `BLAKE2s-256 -> AES-128 + 64-bit IV` (`RFC 4543 §2`).

| Контур взаимодействия | Совместимость `v0.5.1` с `v0.5.0` / `v0.4.x` | Порядок обновления |
| :--- | :--- | :--- |
| **`volok-client` <-> `volok-relay` с `relay_token_hex`** | **Требует `v0.5.1` на обеих сторонах** (`20 Б RelayEnvelope v2` против `12 Б` в `v0.5.0` / `v0.4.x`) | Обновите `volok-relay` и `volok-client` одновременно |
| **`volok-relay` <-> `volok-relay` (многохоповый токен)** | **Требует `v0.5.1` на обоих релеях** | Обновите транзитные узлы цепочки совместно |
| **`volok-client` <-> `volok-server` (прямой режим или релей без токена)** | Проводной формат `Noise_IK`, `ShortHeader` и фреймов `0x00..0x0E` совместим с `v0.5.0` | Рекомендуется обновить `volok-server` до `v0.5.1` первым (исправления планировщика, окон и TCP half-close) |

## 2. Схема каскада «Несколько входных VPS -> Один финальный сервер»

Для отказоустойчивости и распределения полосы используется топология Fan-In:
- **1 финальный выходной сервер (`volok-server`)** на площадке с низким пингом до целевых сервисов и игровых узлов (Франкфурт, Стокгольм, Хельсинки, Амстердам).
- **2–4 лёгких промежуточных узла (`volok-relay`)** на компактных VPS в разных автономных системах (Москва, Санкт-Петербург, Екатеринбург, Алматы). Транзитному узлу достаточно `1 vCPU` и `128 МБ ОЗУ`; приватные ключи выходного сервера на релеях **не размещаются**.

### Конфигурация финального сервера (`/etc/volok/server.toml`)

```toml
listen_addrs = []
listen_port_range = [4430, 4437]
listen_range_ip = "0.0.0.0"
tcp_fallback_listen = "0.0.0.0:443"
metrics_listen = "127.0.0.1:9108"
tun_name = "tun-volok-srv0"
tunnel_subnet_base = "10.240.0.0"
tunnel_subnet_prefix = 16
private_key_hex = "<СГЕНЕРИРОВАТЬ ЧЕРЕЗ: volok-server keygen>"
# Опциональный 256-битный постквантовый ключ (+0 байт в проводе):
# pq_preshared_key_hex = "<64 HEX СИМВОЛА>"
allowed_clients_hex = []
avoid_mod16_lengths = true
enable_gaming_fast_lane = true
cookie_flood_threshold_per_sec = 100
max_sessions = 1024
pool_slots = 65536
session_quota_slots = 4096
worker_threads = 0
multipath_mode = "adaptive_striping"
max_streams_per_session = 256
fec_max_k = 48
fec_flush_deadline_us = 3000
```

### Конфигурация промежуточного релея (`/etc/volok/relay.toml`)

На каждом релее выпустите индивидуальный токен приёма `volok-relay keygen-token`:

```toml
listen_addrs = []
listen_port_range = [4430, 4437]
listen_range_ip = "0.0.0.0"
# Опциональный мост TCP/443 -> UDP для сетей доступа, где не проходит UDP:
tcp_ingress_listen = "0.0.0.0:443"
# Адрес финального volok-server ИЛИ список следующих транзитных volok-relay (для 2-3 хоповых цепочек):
next_hops = ["203.0.113.10:4430"]
upstream_port_range_span = 8
# Токен этого релея (20-байтный аппаратный конверт RelayEnvelope v2 AES-128-GMAC-64):
downstream_relay_token_hex = "<ТОКЕН_ЭТОГО_РЕЛЕЯ>"
# Заполняется только если следующий хоп — ещё один volok-relay с токеном:
# upstream_relay_token_hex = "<ТОКЕН_СЛЕДУЮЩЕГО_РЕЛЕЯ>"
upstream_flow_quota_hop = true
max_flows = 8192
```

## 3. Горячая ротация IP релеев без разрыва клиентских сессий

1. Откройте `/etc/volok/client.toml` на роутере или рабочей станции.
2. Добавьте новые секции `[[cascade_relays]]` или уберите выведенные из эксплуатации узлы и сохраните файл.
3. `volok-client` проверяет `mtime` файла каждую секунду (и мгновенно обрабатывает `kill -HUP $(pidof volok-client)`), перераспределяя субпотоки по актуальным релеям без пересоздания `tun-volok0` и без повторного рукопожатия `Noise_IK`. Точно так же `volok-relay` на ходу обновляет список `next_hops` из `relay.toml`.

## 4. Установка на маршрутизатор OpenWrt (`128–256 МБ ОЗУ`)

1. Соберите компактный бинарник `cargo build --profile openwrt --bin volok-client` (`strip + fat LTO + panic=abort`).
2. Скопируйте `volok-client` в `/usr/bin/volok-client`, конфиг — в `/etc/volok/client.toml`, а init-скрипт `deploy/openwrt/volok.init` — в `/etc/init.d/volok` (`chmod +x /etc/init.d/volok`).
3. Для роутеров со `128 МБ ОЗУ` задайте в `client.toml` компактные размеры буферного пула:
   ```toml
   pool_slots = 1536
   session_quota_slots = 768
   max_tcp_flows = 128
   ```
   С такими параметрами потребление памяти `volok-client` удерживается в пределах **`~6–9 МБ RSS`**, а фоновый обмен в простое не превышает **`~1 пакет/с`**.
4. Примените изолированные правила policy-routing для защиты от перехвата маршрутов через `DHCP Option 121` (`CVE-2024-3661`):
   ```sh
   volok-client print-tunnel-vision-rules --tun tun-volok0 --server-ip 198.51.100.11 | sh
   ```

## 5. Сборка под ARMv8 (`MediaTek MT7981` / Cortex-A53) и прямой режим `nftables TPROXY`

1. Кросс-компиляция статического бинарника `aarch64-unknown-linux-musl` с аппаратными инструкциями `ARMv8 AES + PMULL` (`AESE` и `PMULL` для `AES-256-GCM` и `AES-128-GMAC-64`):
   ```bash
   rustup target add aarch64-unknown-linux-musl
   CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc \
     cargo build --profile openwrt --target aarch64-unknown-linux-musl --bins
   ```
2. Чтобы разгрузить процессор роутера от пользовательского TCP/IP-стека `smoltcp` на тяжёлых TCP-загрузках, включите в `/etc/volok/client.toml` прямой прозрачный сокет ядра Linux и умный планировщик `adaptive_striping`:
   ```toml
   multipath_mode = "adaptive_striping" # либо "flow_balanced" / "single_best_path"
   transparent_tcp_listen = "0.0.0.0:12345"
   tun_name = "tun-volok0"              # сохраняется для UDP, игр и голоса
   ```
3. Сгенерируйте и примените правила `nftables` (`fw4` в OpenWrt 23.05 / 24.10) для перенаправления LAN TCP напрямую в ядерный сокет `volok-client`:
   ```sh
   volok-client print-tproxy-rules --port 12345 --lan-if br-lan | sh
   ```
