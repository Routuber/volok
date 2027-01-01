# Волок (`volok v0.5.1`)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-0ea5e9.svg)](LICENSE)
[![Rust: 1.81+](https://img.shields.io/badge/Rust-1.81%2B-f97316.svg)](Cargo.toml)
[![OpenWrt ARM64 Client: 1.76 MiB](https://img.shields.io/badge/OpenWrt_ARM64_Client-1.76_MiB-10b981.svg)](#сборка-из-исходников)
[![Soak Gates: 32/32 PASS](https://img.shields.io/badge/Certification_Gates-32%2F32_PASS-22c55e.svg)](#полная-матрица-32-сертификационных-испытаний-volok-soak-runner-v051)
[![Engineered by Routuber.org](https://img.shields.io/badge/Engineered_by-Routuber.org-8b5cf6.svg)](https://routuber.org)

**[English Documentation (`README.en.md`)](README.en.md)** · **[Архитектура протокола (`ARCHITECTURE.md`)](ARCHITECTURE.md)** · **[Каскады и OpenWrt (`docs/CASCADE-AND-OPENWRT.md`)](docs/CASCADE-AND-OPENWRT.md)** · **[Безопасность (`SECURITY.md`)](SECURITY.md)**

**Волок** — открытый высокопроизводительный транспортный движок и L3/L4-туннель на Rust (**clean-room Apache License 2.0**), разработанный инженерным сообществом **[Routuber.org](https://routuber.org)** для каналов с высокими пачечными потерями, трафик-инжиниринга через промежуточные узлы, интерактивных UDP-приложений реального времени и встраиваемых маршрутизаторов OpenWrt.

## Почему «Волок»

На старых речных путях Севера и Руси волоком называли сухопутный перешеек между двумя водными бассейнами. Когда прямое русло упиралось в пороги, каменную гряду или сезонное мелководье, караван не разгружали и не разворачивали назад: суда вытягивали на берег, перекатывали по бревенчатым настилам через водораздел и спускали в соседнюю полноводную реку, сохраняя груз и ход экспедиции.

В пакетных сетях ту же задачу решает транспортный уровень. Радиоканал LTE уходит в глубокое замирание на перегоне, магистральный стык теряет пачки кадров в часы пиковой нагрузки, операторский CGNAT обнуляет долгие UDP-трансляции по счётчику байт, а прямой маршрут между автономными системами деградирует по задержке. **Волок** переносит трафик через такие участки на ходу: распределяет потоки по промежуточным релеям `volok-relay`, восстанавливает утраченные сегменты прямыми кодами коррекции ошибок до истечения таймеров TCP и мигрирует между сокетами без разрыва прикладных сессий.

## Ключевые технические решения

1. **Двухконтурная коррекция ошибок (Adaptive FEC) и `0.00 мс` для UDP реального времени**:
   - Массовые загрузки и веб-потоки (`KernelTcpProxy` / `Split-TCP PEP` IPv4/IPv6) защищены пятиступенчатым адаптивным контуром: прямая отправка `DirectStream` на чистой линии (`< 0.4%` потерь), точечный `QUIC RFC 9002 AckRanges SACK` без FEC-блоков (`0.4..1.5%`), 32-байтный развёрнутый `SIMD-XOR` (`4 × u64` под `AVX2` / `NEON`, свыше `10.2 Гбит/с` на одно ядро) при одиночных выпадениях и `Reed-Solomon GF(2^8)` $O(N \log N)$ с приоритетным `Selective NACK` при серийных потерях до `30–35%`.
   - Голосовой трафик и сетевые игры (`Valorant 128Hz`, `CS2 Valve SDR` с пакетами до `1328 Б` при `SafeMTU = 1380 Б`, `Discord Voice`) выделяются по `DSCP` и размеру кадра в полосу **`GamingFastLane`**. Датаграмма уходит в сокет немедленно без ожидания закрытия FEC-блока (**`0.00 мс`** добавленного буферного удержания на `p50` и `p95`).
2. **Параллельные Zero-Knowledge каскады (`volok-relay`) и аппаратный `RelayEnvelope v2` (`RFC 4543 §2`)**:
   - Промежуточные узлы `volok-relay` (`1.38 МиБ` бинарник `aarch64-musl`, потребление ОЗУ от `4 МБ`) не хранят ключей выходного сервера и пересылают сквозную сессию `Noise_IK` в единый финальный `volok-server` как веером через разные входные IP-адреса (*Fan-In*), так и цепочками из 2–3 транзитных узлов.
   - В `v0.5.1` внешний 20-байтный конверт авторизации `RelayEnvelope v2` (`8 Б CSPRNG context_id || 4 Б seq || 8 Б AES-128-GMAC-64`) выводит через `BLAKE2s-256` изолированный подключ `AES-128` и 64-битный префикс `IV` на каждый экземпляр и направление (`Uplink` / `Downlink`) с авторотацией до переполнения счётчика (`Gate 31`, **`15.1 Гбит/с`** на ядро).
   - Для `GamingFastLane` планировщик закрепляет основной поток строго за одним маршрутом с минимальным `SRTT` (`select_sticky_best_gaming_path`), отправляет копию `1+1` через второй релей и скользящий паритет `XOR` через третий. Обновление списка релеев по `SIGHUP` перепривязывает пути на лету с **`0` повторных рукопожатий**.
3. **Стандартный проводной фрейминг, энтропия `OsRng` и ротация портов по квоте потока**:
   - Профиль `quic_v1_rfc9001` формирует криптографически валидный пакет `RFC 9000 / RFC 9001 QUIC v1 Initial` (`AES-128-GCM` + `AES-128-ECB Header Protection`, пул из 24 инфраструктурных Multi-CDN `SNI`), генерируя независимые пары `(DCID, SCID)` и случайный размер `[1200..=1248 Б]` через системный `OsRng` при каждой попытке запуска (`Gate 32`).
   - Профиль `web_rtc_stun_dtls` сочетает стандартный `RFC 5389 STUN Binding Request` (`IEEE 802.3 CRC-32 FINGERPRINT`) и конверт `DTLS 1.2`, профиль `uniform_entropy` выравнивает байтовую энтропию (`> 7.95 бит/байт`) и исключает кратность длин `16 * k` как голой датаграммы, так и пакета внутри `RelayEnvelope v2`, компилятор `TLV CPS` формирует калибровочные UDP-преамбулы, а `TcpRecordFramer` переводит транспорт в `TCP/443 TLS 1.3 ApplicationData` в сетях без пропуска UDP.
   - Режим `flow_quota_port_rotation` выполняет упреждающую `Make-Before-Break` смену клиентского и серверного UDP-портов до исчерпания жёстких квот CGNAT (`16 КБ / ~24 пакета` на один 5-tuple).
4. **Архитектура `v0.5.1` для роутеров ARMv8 (`MT7981`), ограничителей `TBF` и многопоточной изоляции**:
   - **Согласованный `AdaptiveStriping` + `FEC` на общем канале `100 Мбит/с TBF` и постоянная привязка `FlowBalanced`**: выбранный планировщиком маршрут сохраняется на весь `K`-блок FEC (`current_fec_block_path`), исключая ложные рассылки по медленным релеям на холодном старте (`Gate 29` на `50 МБ`, `TBF 100 Мбит/с`, `burst 64 КБ`, `limit 1 МБ`: **`95.8 Мбит/с` и `0` сбросов TBF** при перекосе `30 / 60 мс`), а `FlowBalanced` закрепляет живые потоки в `pinned_streams` (**`0 / 16` переключений** при плавном дрейфе RTT и мгновенная миграция при аварии пути в `Gate 31`).
   - **Изоляция остановленных загрузок на любой фазе передачи (`Gates 26, 30`)**: потоковый грант `Frame::StreamWindow` жёстко ограничен свободным остатком сессионного буфера без раздувания до `8 МиБ` и защищён периодическим переобъявлением при потере управляющих кадров. При остановке чтения после `5 МБ` (или одновременной заморозке **трёх** потоков после `20 МиБ` на `12 с`) параллельная страница `128 КиБ` загружается за **`41–59 мс`**.
   - **Тихий простой `1.00 пакет/с` (`RFC 9000 §13.2` + `Tail-Loss PTO`), безаллокационный `RX_ARENA` и ядерный `nftables TPROXY`**: чистые `ACK` не порождают ответных подтверждений и не занимают `cwnd`, все демоны принимают UDP-пачки через `BatchUdpSocket::recv_batch_in_place` без кучных аллокаций, а `KernelTcpProxy` обеспечивает изолированный `backpressure` и двунаправленный TCP half-close (`shutdown(SHUT_WR)`), проверенный на живом стенде из **6 процессов ОС** (`Gate 32`).

## Совместимость протокольных версий (`v0.4.x` / `v0.5.0` / `v0.5.1`)

| Участок сети | Совместимость `v0.5.1` с `v0.5.0` / `v0.4.x` | Рекомендация по выкатке |
| :--- | :--- | :--- |
| **`volok-client` <-> `volok-relay` с `relay_token_hex`** | **Требует `v0.5.1` на обеих сторонах** (`20 Б RelayEnvelope v2` против `12 Б` в `v0.5.0` / `v0.4.x`) | Обновляйте `volok-relay` и `volok-client` синхронно |
| **`volok-relay` <-> `volok-relay` (многохоповый токен)** | **Требует `v0.5.1` на обоих транзитных узлах** | Обновляйте релеи цепочки совместно |
| **`volok-client` <-> `volok-server` (прямой режим либо релей без токена)** | Сквозной протокол `Noise_IK`, `9B ShortHeader` и фреймы `0x00..0x0E` совместимы с `v0.5.0` | Обновите `volok-server` до `v0.5.1` первым для активации исправлений мультипути, окон и TCP half-close |

## Сравнение с Go-движком (`tsubasa v314.72`) и результаты бенчмарков

![Сравнение Волок v0.5.1 и Go-движка на стенде Google Colab Broadwell AVX2](docs/assets/volok_colab_xeon_v4_comparison.png)

![Производительность Волок v0.5.1 на выделенном сервере Intel Xeon 6985P-C и матрица полевых режимов](docs/assets/volok_xeon6_and_cascade_matrix.png)

| Параметр / Метрика | Волок (`volok v0.5.1`, Rust) | Go-аналог (`tsubasa v314.72`, Go) | Инженерный эффект |
| :--- | :--- | :--- | :--- |
| **Лицензия исходного кода** | **`Apache-2.0`** (свободная коммерческая и операторская эксплуатация) | `PolyForm-Noncommercial-1.0.0` (запрет коммерческого использования) | Юридическая чистота для продакшена и форков |
| **Каскадирование через разные IP** | Параллельный **Fan-In + цепочки** `volok-relay` (`RelayEnvelope v2`, `RFC 4543`), `SIGHUP` без обрыва | Склейка двух отдельных сессий в `middle` либо последовательный резерв после таймаута | Сложение полосы релеев и горячая ротация IP с `0` рехендшейков |
| **Игровой UDP и пробы `CS2 SDR` (`1328 Б`)** | **`0.00 мс` (`p50/p95`)**, Sticky RTT + `1+1` по разным релеям, `SafeMTU = 1380 Б` | До **`40.00 мс`** потолок буфера реордеринга, лимит `1250 Б` на клиенте | Ровный игровой пинг без джиттера между релеями разной длины |
| **Goodput (`100 Мбит/с`, `120 мс`, `0 / 5 / 10 / 20 / 30%`)** | **`93.6 / 88.4 / 83.2 / 83.2 / 83.2 Мбит/с`** (`tc netem`) · `93.6..57.2` (строгий физ. кабель) | `89.8 / 87.8 / 86.8 / 84.7 / 82.4 Мбит/с` (`lossbench.sh`, `streams`) | Выше КПД на чистой линии (`93.6` vs `89.8`), честный учёт физ. среды |
| **Затраты 1 ядра (`Broadwell AVX2`: `0% / 5% / 12.5–20%`)** | **`1.40 / 1.36 / 11.05 сек/ГБ`** (`Xeon @ 2.20 GHz`, Colab) | `6.20 / 13.90 / 34.10 сек/ГБ` (`Xeon E5-2690 v4 AVX2`) | **В `3.1× – 10.2×` меньше затрат CPU** на каждый гигабайт |
| **Затраты 1 ядра (`Server Xeon`: `0% / 5% / 12.5–20%`)** | **`0.77 / 0.79 / 5.26 сек/ГБ`** (`Xeon 6985P-C`, до **`10.44 Гбит/с`** на ядро) | `2.30 / 5.70 / 10.90 сек/ГБ` (`Xeon Platinum 8457C`) | **В `2.1× – 7.2×` экономичнее** на современных серверных ядрах |
| **Размер бинарника клиента (`ARM64` / `x86_64`, stripped)** | **`1.76 МиБ`** (`aarch64-musl`) / **`1.96 МиБ`** (`x86_64`, профиль `openwrt`) | `15.20 МиБ` (`tsubasa-tun`, архив релиза `22.47 МиБ`) | **В `8.2× – 9.1×` компактнее** — помещается во `flash` домашних роутеров |
| **Фоновый поток в простое и пиковый `RSS` ОЗУ** | **`1.00 пакет/с`** в простое · **`189.8 МБ RSS`** (`3 200` активных потоков, `100` сессий) | `265.0 МБ` (`96` одновременных загрузок, `6` клиентов) | Предсказуемый потолок памяти без пауз сборщика мусора |

## Описание тестовых окружений и методики замеров

Чтобы исключить расхождения между синтетикой и реальной эксплуатацией, все измерения `Волок v0.5.1` проведены на воспроизводимом раннере `benches-and-tests/soak-runner` (`volok-soak-runner --all --json-out report.json`), включающем как дискретно-событийные модели ограничителей `TBF` и радиоканалов, так и реальный запуск **6 процессов ОС Linux** (`volok-server` + `4 × volok-relay` + `volok-client`).

### 1. Аппаратные стенды

- **Стенд А — Облачный контейнер Google Colab (общедоступный эталон воспроизводимости)**:
  - **Процессор**: `2 vCPU Intel(R) Xeon(R) CPU @ 2.20 GHz` (семейство `Broadwell`, наборы инструкций `AVX2`, `AES-NI`, `PCLMULQDQ`), `13 ГБ ОЗУ`, окружение Linux `x86_64`.
  - **Профиль компиляции для скоростных тестов**: `cargo build --release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`).
  - **Профиль компиляции для роутеров**: `cargo build --profile openwrt --bins` (`opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`).
- **Стенд Б — Выделенный сервер нового поколения**:
  - **Процессор**: `Intel(R) Xeon(R) 6985P-C` (поколение `Granite Rapids`), Linux `x86_64`, компиляция с аппаратной векторизацией `-C target-cpu=native`.

### 2. Две сетевые топологии в тестах потерь: `Linux tc netem` против физического предела кабеля

В сетевых бенчмарках поверх Linux `veth` + `tc qdisc add ... netem rate 100mbit delay 60ms loss X%` (именно так устроен `lossbench.sh`) существует важная особенность ядра Linux (`net/sched/sch_netem.c`):
- Модуль `sch_netem` разыгрывает случайный сброс пакетов **до** постановки выживших датаграмм в скоростной ограничитель `rate 100mbit`. В этой топологии `Волок v0.5.1` выдаёт **`93.6 / 88.4 / 83.2 / 83.2 / 83.2 Мбит/с`**, сопоставимо с `89.8 / 87.8 / 86.8 / 84.7 / 82.4 Мбит/с` у `lossbench.sh`.
- На реальном физическом радиоканале или Ethernet-линии `100 Мбит/с` ремонтные шарды занимают пропускную способность канала **до** того, как среда потеряет пакеты ($\text{Goodput} \times \text{WireMultiplier} \le C_{\text{link}}$). Для инженерной честности `Gate 18` измеряет обе величины (`tc netem` и строгий физический потолок линии **`93.6 / 83.2 / 78.0 / 67.6 / 57.2 Мбит/с`**), а `Gate 29` дополнительно моделирует жёсткий хвост-дроп ограничителя `tc tbf rate 100mbit burst 64kb limit 1000kb` с ненулевой стартовой оценкой потерь FEC (`5%`).

### Полная матрица 32 сертификационных испытаний (`volok-soak-runner v0.5.1`)

| Гейт | Проверяемый режим и граничные условия | Замер на стенде (`v0.5.1`) | Статус |
| :--- | :--- | :--- | :---: |
| **G1** | `15%` пачечных потерь Гилберта — Эллиота (`100 Мбит/с`, `RTT 120 мс`) | **71.68 Мбит/с** строгий физ. goodput, множитель линии `1.365x` | `PASS` |
| **G2** | Отсев средних UDP-датаграмм `950..1400 Б` на транзитном узле | Калибровка за **1165 мс**, `SafeMTU = 928 Б`, `0` оборванных потоков | `PASS` |
| **G3** | Асимметричная деградация одного из путей (`2%` против `35%` потерь) | Перевод трафика за **390 мс**, доля здорового пути **`100% / 100.0%`** | `PASS` |
| **G4** | Голосовой поток `VoIP 64 Кбит/с` поверх `10%` потерь | Доставка **100.00%**, добавленное удержание **`p50/p99 = 0.00 / 0.00 мс`** | `PASS` |
| **G5** | Нагрузочная стена `3 200` потоков (`100` сессий) + `101-й` SSH-поток | Пиковый `RSS` **189.77 МБ** (`<= 230 МБ`), `101-й` SSH `p50/p99 = 0.01 / 0.03 мс` | `PASS` |
| **G6** | Заморозка процесса `3 × 350 мс SIGSTOP` на живом UDP-сокете | `0` ложных сбросов MTU (`1380 Б`), восстановление `BBRv3` за **< 0.1 мс** | `PASS` |
| **G7** | `7` смен крипто-эпох + `6` миграций UDP-портов под `0..35%` потерь | `320 / 320 КБ` доставлено, прирост памяти **`+0.00 МБ`**, `0` утечек пула | `PASS` |
| **G8** | Одноядерный конвейер `AES-256-GCM + 9B-HP` (`Xeon 6985P-C`) | **10.44 Гбит/с** (`0.77 с/ГБ`), `SIMD-XOR` **10.19 Гбит/с** (`0.79 с/ГБ`) | `PASS` |
| **G9** | Мобильный `4G/LTE` (`45/15 Мбит/с`) + `3 × 220 мс` хэндовера базовых станций | **27.60 Мбит/с**, ребинд CGNAT без разрыва TCP, доставка голоса **99.4%** | `PASS` |
| **G10** | Перегон метро: `35%` радиозамираний + операторский лимит `GTP 1260 Б` | Сходимость к `SafeMTU = 1248 Б`, `384 / 384 КБ`, спад FEC `35% -> 3%` | `PASS` |
| **G11** | Эталонная линия `100 Мбит/с @ 5%` потерь (потоковый и пакетный режимы) | Потоковый **88.13 Мбит/с** (`1.148x`), L3-пакетный **84.32 Мбит/с** (`100%`) | `PASS` |
| **G12** | Двухстековый `IPv4 + IPv6 Split-TCP PEP` при `12%` пачечных потерь | `32 КБ IPv4 + 32 КБ IPv6` без единого разрыва потока | `PASS` |
| **G13** | Жёсткий операторский полисер `50 Мбит/с` с буфером `24 КБ` | **40.32 Мбит/с** полезной скорости, множитель `1.215x`, `1` сброс | `PASS` |
| **G14** | Переход `Wi-Fi -> LTE` на лету + упреждающая смена портов | Переключение за **102.0 мс**, `5` ротаций портов, `256 / 256 КБ` | `PASS` |
| **G15** | Валидация `RFC 9001`, `STUN CRC-32`, `TLV CPS`, `TCP/443`, фаззинг и DDoS | `0 / 100 000` ответов сканерам, `9 951 / 10 000` спуф-пакетов отсечено за **1.9 мс** | `PASS` |
| **G16** | Ротация портов при квоте `16 КБ / 24 пакета` + 3 недоступных SNI на старте | **399 / 399 ответов (`100%`)**, автовыбор `ftp.iana.org`, `41` переключение по `8` портам | `PASS` |
| **G17** | `Valorant 128Hz` + `CS2 1328B` + `Discord 50Hz` на фоне `32` TCP-загрузок (`12%` потерь) | **100.00% (`CS2 64/64`)**, удержание **`0.00 / 0.00 мс`**, `0` дублей | `PASS` |
| **G18** | Сравнительная сетка `lossbench` (`0..30%` двусторонних потерь + `40M @ 7.5%`) | `tc netem`: **`93.6 / 88.4 / 83.2 / 83.2 / 83.2 Мбит/с`**; `40M @ 7.5%`: **`31.20 Мбит/с`** | `PASS` |
| **G19** | Каскад из `6` релеев: отказ узла, 2-хоповая цепочка, `SIGHUP` и `10k` чужих зондов | **`0` рехендшейков**, `256 / 256 КБ` TCP, игры **100% (`CS2 32/32`)**, `10k/10k` отсечено | `PASS` |
| **G20** | Ключ `256-bit PQ-PSK` + изоляция односторонне глухого релея | **`+0 Б`** удлинения пакета, неверный `PSK` отклонён, глухой даунлинк выведен из пула | `PASS` |
| **G21** | Роутер с UDP-буфером `192 КиБ` (`40 Мбит/с`, 4 релея `38..74 мс`) + авто-разгон | **`37.55 Мбит/с`** (`Drops = 0`, пик очереди `152 КБ`) -> разгон **`365.7 Мбит/с`** | `PASS` |
| **G22** | Залп `4 МиБ` при мини-истории FEC (`8` блоков), `4 × 26` блэкхолов и ранний `FIN` | `4096 / 4096 КБ` (`SHA-256`), **`0` ошибок `ReplayWindow8192`** | `PASS` |
| **G23** | Перекос `20..75 мс` (`0‰` ложных потерь) + `Split-TCP 64-seg` + `RX_ARENA` | `0` лишних `RS`, 1 поток **`234.6 Мбит/с`**, `4000` опросов **`1.20 мс`**, 1 ядро **`2.58 Гбит/с`** | `PASS` |
| **G24** | Многоядерный `volok-server` (`3` шарда по `path_cid`) + двусторонний `backpressure` | Изоляция медленного/быстрого (`1078.6 Мбит/с`) и игрового (`256/256`) клиентов | `PASS` |
| **G25** | Скачивание `50 МиБ` через релеи `30 / 60 мс` (`100 Мбит/с` шейпер, `0%` потерь) | **`97.1 Мбит/с` (`Adaptive ETT`)**, множитель **`1.026x`**, **`0` ложных ремонтных шардов** | `PASS` |
| **G26** | Прогрев **`5 МБ`** потока `32 МиБ` -> пауза чтения **`12 с`** + страница `128 КиБ` | Буфер клиента **`1.99 МиБ` (`<= 2.4`)**, страница **`59.0 мс`**, докачка всех `32 МиБ` | `PASS` |
| **G27** | Прямой `STREAM` + `RFC 9002 AckRanges` (`1%` потерь) + `RelayEnvelope v2 GMAC` | **`0` FEC-блоков**, `33` точечных SACK-повтора; `GMAC` **`15.12 Гбит/с`** (`2.81×` к `BLAKE2s`) | `PASS` |
| **G28** | Прямой ядерный TCP-прокси Linux / OpenWrt (`KernelTcpProxy` / `nftables TPROXY`) | **`2 908.5 Мбит/с`**, параллельная страница `128 КиБ` за **`1.1 мс`**, `100% SHA-256` | `PASS` |
| **G29** | Холодный старт `5% FEC` + жёсткий `TBF 100 Мбит/с` (`burst 64 КБ / limit 1 МБ`) + `30/60 мс` | `AsymAdapt` **`95.8 Мбит/с` (`0` дропов)**, `FlowBal` **`92.3 Мбит/с` (`0` дропов)**, `Sym` **`96.2 Мбит/с`** | `PASS` |
| **G30** | **3 одновременно замороженных потока** (`20 МиБ` прогрев -> `12 с`) + потеря `3 × StreamWindow` | Пик 3 потоков **`5.87 МиБ`**, 4-я страница `128 КиБ` за **`41.0 мс`**, авто-выход из `0`-окна | `PASS` |
| **G31** | `RelayEnvelope v2` (`96` контекстов, отражение, `7` ротаций подключа) + дрейф `FlowBalanced` | `96/96` уникальных `context_id`, `192` отражения отбиты, **`0 / 16` переключений** при дрейфе RTT | `PASS` |
| **G32** | Простой `10 с` (`<= 4 pkt/s`) + `16 МиБ` с потерей хвоста + `24` запуска `OsRng` + **6 процессов ОС** | Простой **`1.00 pkt/s`**, `414.9 Мбит/с`, `24/24 CID`, живой 6-проц. каскад `8 МБ` + `128 КиБ` за **`48.7 мс`** | `PASS` |

## Инструкция по развёртыванию

Ниже приведена полная схема запуска: от сборки бинарников до поднятия выходного сервера `volok-server`, промежуточных каскадных узлов `volok-relay` и клиентского роутера `volok-client` (Linux / OpenWrt).

### Сборка из исходников

Требуется компилятор Rust `1.81+` (`rustup`). Внешние C-библиотеки или `OpenSSL` не нужны — вся криптография и системные вызовы написаны на чистом Rust.

```bash
git clone https://github.com/Routuber/volok.git
cd volok

# 1. Серверная сборка с максимальной векторизацией под текущий CPU:
RUSTFLAGS="-C target-cpu=native" cargo build --release --bins
# Готовые файлы: target/release/{volok-server,volok-relay,volok-client}

# 2. Ультракомпактная сборка для роутеров OpenWrt x86_64 и легковесных VPS:
cargo build --profile openwrt --bins
# Готовые файлы: target/openwrt/{volok-server,volok-relay,volok-client}

# 3. Статическая кросс-сборка для роутеров OpenWrt ARMv8 (MediaTek MT7981 / Cortex-A53, 1.39 – 1.76 МиБ)
#    с аппаратными инструкциями AESE + PMULL:
rustup target add aarch64-unknown-linux-musl
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc \
  cargo build --profile openwrt --target aarch64-unknown-linux-musl --bins
```

Готовые предсобранные архивы для Linux `x86_64` и `aarch64-unknown-linux-musl` также доступны на вкладке **[Releases](https://github.com/Routuber/volok/releases)**.

### Шаг 1. Поднятие финального сервера (`volok-server`)

1. Скопируйте бинарник и сгенерируйте статическую пару ключей `X25519` (а при необходимости — общий 256-битный постквантовый ключ `PQ-PSK`):

```bash
sudo install -m 0755 target/release/volok-server /usr/local/bin/volok-server
sudo mkdir -p /etc/volok

volok-server keygen
# Сохраните private_key_hex для server.toml, а public_key_hex — для клиентов!

# Опционально: сгенерируйте 32-байтный PQ-PSK (64 hex-символа):
openssl rand -hex 32
```

2. Создайте `/etc/volok/server.toml`:

```toml
listen_addrs = []
# Диапазон UDP-портов для бесшовной Make-Before-Break миграции потоков:
listen_port_range = [4430, 4437]
listen_range_ip = "0.0.0.0"

# Опциональный приёмник TCP/443 TLS 1.3 ApplicationData для сетей без пропуска UDP:
tcp_fallback_listen = "0.0.0.0:443"
metrics_listen = "127.0.0.1:9108"

tun_name = "tun-volok-srv0"
tunnel_subnet_base = "10.240.0.0"
tunnel_subnet_prefix = 16

private_key_hex = "<ВАШ_SERVER_PRIVATE_KEY_HEX>"
# Если задан, тот же ключ указывается на клиентах (на релеях он НЕ нужен):
# pq_preshared_key_hex = "<ВАШ_64_СИМВОЛЬНЫЙ_PQ_PSK_HEX>"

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

3. Включите IP-форвардинг, поднимите адрес на `TUN`-интерфейсе и настройте `NAT` + подрезку `TCP MSS` (замените `eth0` на имя внешнего сетевого интерфейса сервера):

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo sysctl -w net.ipv6.conf.all.forwarding=1
sudo sysctl -w net.core.rmem_max=16777216
sudo sysctl -w net.core.wmem_max=16777216

sudo cp deploy/systemd/volok-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now volok-server

sudo ip addr add 10.240.0.1/16 dev tun-volok-srv0
sudo ip link set tun-volok-srv0 mtu 1380 up
sudo iptables -t nat -A POSTROUTING -s 10.240.0.0/16 -o eth0 -j MASQUERADE
sudo iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
```

Откройте на межсетевом экране сервера порты `UDP 4430:4437` и (если включён `tcp_fallback_listen`) `TCP 443`.

### Шаг 2. Поднятие промежуточных каскадных узлов (`volok-relay`, опционально)

Промежуточные узлы позволяют гнать одну клиентскую сессию одновременно через несколько недорогих VPS в разных дата-центрах и автономных системах в один финальный `volok-server`. На релеях нет ключей шифрования трафика; достаточно `1 vCPU` и `128 МБ ОЗУ`.

1. Установите `volok-relay` (`v0.5.1`) на каждый промежуточный VPS и выпустите индивидуальный токен приёма:

```bash
sudo install -m 0755 target/openwrt/volok-relay /usr/local/bin/volok-relay
sudo mkdir -p /etc/volok

volok-relay keygen-token
# Скопируйте полученный relay_token_hex в downstream_relay_token_hex этого узла и в client.toml
```

2. Создайте `/etc/volok/relay.toml` (замените `203.0.113.10` на IP вашего финального `volok-server` либо следующего транзитного `volok-relay` при построении 2–3 хоповой цепочки):

```toml
listen_addrs = []
listen_port_range = [4430, 4437]
listen_range_ip = "0.0.0.0"

# Опционально: принимать от клиентов TCP/443 и перекладывать дальше в чистый UDP до сервера:
tcp_ingress_listen = "0.0.0.0:443"

# Один финальный сервер или список резервных транзитных релеев (обновляется на лету по SIGHUP):
next_hops = ["203.0.113.10:4430"]
upstream_port_range_span = 8

# Токен этого релея: любые пакеты без валидного 20-байтного RelayEnvelope v2 (AES-128-GMAC-64) отбрасываются молча:
downstream_relay_token_hex = "<ТОКЕН_ЭТОГО_РЕЛЕЯ_64_HEX>"

# Заполняется только для многохоповой цепочки Релей-1 -> Релей-2 -> Сервер:
# upstream_relay_token_hex = "<ТОКЕН_СЛЕДУЮЩЕГО_РЕЛЕЯ_64_HEX>"

# Автоматическая ротация исходящих UDP-портов релея по квоте 16 КБ / 24 пакета:
upstream_flow_quota_hop = true
max_flows = 8192
```

3. Запустите сервис:

```bash
sudo cp deploy/systemd/volok-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now volok-relay
```

### Шаг 3. Поднятие клиента (`volok-client`) на Linux или роутере OpenWrt

1. Сгенерируйте ключи клиента:

```bash
volok-client keygen
```

2. Создайте `/etc/volok/client.toml` (если каскад не используется, оставьте `cascade_relays = []` — клиент подключится напрямую к `server_addr`):

```toml
server_addr = "203.0.113.10:4430"
server_port_range_span = 8
tcp_fallback_addr = "203.0.113.10:443"

server_public_key_hex = "<PUBLIC_KEY_HEX_ВАШЕГО_VOLOK_SERVER>"
client_private_key_hex = "<CLIENT_PRIVATE_KEY_HEX>"
client_public_key_hex = "<CLIENT_PUBLIC_KEY_HEX>"
# pq_preshared_key_hex = "<ТОТ_ЖЕ_64_HEX_КЛЮЧ_ЧТО_НА_СЕРВЕРЕ>"

# Профиль проводного заголовка: "quic_v1_rfc9001" | "web_rtc_stun_dtls" | "uniform_entropy"
wire_profile = "quic_v1_rfc9001"
quic_sni_pool = []
cps_pre_flight_templates = []
calibration_preamble_packets = 2

avoid_mod16_lengths = true
flow_quota_port_rotation = false
proactive_port_hop_mb = 16
enable_gaming_fast_lane = true
multipath_mode = "adaptive_striping"
active_paths = 3

tun_name = "tun-volok0"
# Опционально для OpenWrt / Linux: прямой ядерный TCP-прокси через nftables TPROXY без оверхеда smoltcp:
# transparent_tcp_listen = "0.0.0.0:12345"
metrics_listen = "127.0.0.1:9109"

# Для стационарного ПК / сервера: 4096 / 2048 / 256.
# Для домашнего роутера OpenWrt (128 МБ ОЗУ) укажите 1536 / 768 / 128 (~6–9 МБ RSS):
pool_slots = 4096
session_quota_slots = 2048
max_tcp_flows = 256
fec_max_k = 32
fec_flush_deadline_us = 2500

# Параллельный пул промежуточных узлов volok-relay (v0.5.1), работающих в одну серверную сессию.
# Список можно редактировать на живом клиенте — изменения подхватываются без обрыва!
[[cascade_relays]]
label = "msk-dc1"
addr = "198.51.100.11:4430"
port_range_span = 8
wire_profile = "quic_v1_rfc9001"
relay_token_hex = "<ТОКЕН_РЕЛЕЯ_1>"

[[cascade_relays]]
label = "spb-ix2"
addr = "198.51.100.22:4430"
port_range_span = 8
wire_profile = "web_rtc_stun_dtls"
relay_token_hex = "<ТОКЕН_РЕЛЕЯ_2>"
```

3. **Запуск на рабочей станции или сервере Linux** (с защитой таблицы маршрутизации от перехвата `DHCP Option 121` / `CVE-2024-3661`):

```bash
sudo volok-client run --config /etc/volok/client.toml &

sudo ip addr add 10.240.0.2/16 dev tun-volok0
sudo ip link set tun-volok0 mtu 1380 up

sudo ip route add 198.51.100.11/32 via <ШЛЮЗ_ВАШЕГО_ПРОВАЙДЕРА>
sudo ip route add 198.51.100.22/32 via <ШЛЮЗ_ВАШЕГО_ПРОВАЙДЕРА>
volok-client print-tunnel-vision-rules --tun tun-volok0 --server-ip 203.0.113.10 | sudo sh
```

4. **Запуск на маршрутизаторе OpenWrt (включая `nftables TPROXY`)**:

```sh
opkg update && opkg install kmod-tun kmod-nft-tproxy ip-full
scp target/aarch64-unknown-linux-musl/openwrt/volok-client root@192.168.1.1:/usr/bin/volok-client
scp deploy/openwrt/volok.init root@192.168.1.1:/etc/init.d/volok

ssh root@192.168.1.1 "chmod +x /usr/bin/volok-client /etc/init.d/volok && \
  /etc/init.d/volok enable && /etc/init.d/volok start && \
  volok-client print-tproxy-rules --port 12345 --lan-if br-lan | sh"
```

5. **Горячее переключение промежуточных узлов без разрыва соединений**:
   Отредактируйте массив `[[cascade_relays]]` в `/etc/volok/client.toml` (или `next_hops` в `/etc/volok/relay.toml`) и сохраните файл: демон отслеживает `mtime` раз в секунду либо мгновенно реагирует на `kill -HUP $(pidof volok-client)`, переводя субпотоки на новые адреса без пересоздания `TUN` и без паузы в активных загрузках и голосовых/игровых UDP-потоках.

### Шаг 4. Мониторинг и локальная самопроверка

```bash
# Срез метрик Prometheus (SRTT по путям, доля FEC, переключения портов, использование пула):
curl -s http://127.0.0.1:9108/metrics
curl -s http://127.0.0.1:9109/metrics

# Полный прогон линтеров, тестов и всех 32 сертификационных гейтов на вашей машине:
sh scripts/check.sh
```

## Структура воркспейса (14 модулей)

- `crates/vlk-wire` — фрейминг `RFC 9001 QUIC v1 Initial` (с генерацией `DCID/SCID` и длин через `OsRng`), `RFC 5389 STUN/DTLS`, `TLV CPS`, `RelayEnvelope v2` (`20 Б`: `CSPRNG context_id` + `RFC 4543 AES-128-GMAC-64` с авторотацией и `RelayRxCache`), `TcpRecordFramer` и `9B ShortHeader`.
- `crates/vlk-crypto` — рукопожатие `1-RTT Noise_IK` (`X25519`), `256-bit PQ-PSK` (`+0 Б`), `AES-256-GCM` / `ChaCha20-Poly1305`, маскировка заголовков `AES-128-ECB`, `ReplayWindow8192`, `StatelessCookieGuard` и путевые `path_cid` на три эпохи.
- `crates/vlk-fec` — адаптивный FEC (`M=0`, `32B SIMD-XOR`, `reed-solomon-simd` `GF(2^8)`), `Tail-PTO` и игровой кодек `GamingFecTx` / `GamingFecRx` со скользящим микро-паритетом.
- `crates/vlk-multipath` — умный планировщик `MultipathScheduler` (`AdaptiveStriping` ETT, `FlowBalanced` с постоянной привязкой `pinned_streams`, `SingleBestPath`, `WeightedRoundRobin`), `CascadeEndpointPool`, `Make-Before-Break` миграция портов и `PLPMTUD` (`SafeMTU <= 1380 Б`).
- `crates/vlk-pep` — двухстековый `IPv4 + IPv6 Split-TCP Performance Enhancing Proxy` (`64`-сегментный дренаж) с локальным буфером `backpressure`.
- `crates/vlk-transport` — мультиплексор потоков, трёхконтурное управление окном `Frame::StreamWindow`, `QUIC RFC 9002 Frame::AckRanges`, дисциплина подтверждений `RFC 9000 §13.2` (`1.00 pkt/s` в простое + `Tail-Loss PTO`) и `GamingFastLane`.
- `crates/vlk-buf` — предвыделенный `PacketPool` фиксированного размера с квотами `SessionQuota` на клиента.
- `crates/vlk-io-linux` — безаллокационный пакетный приём `BatchUdpSocket::recv_batch_in_place` на `RX_ARENA`, `sendmmsg`, `KernelTcpProxy` (`nftables TPROXY` с изолированным `backpressure` и двунаправленным TCP half-close), `LinuxTunDevice`, `LiveCascadeRelay`, `TenantIsolator`, `TunnelVisionGuard` и экспортёр `Prometheus`.
- `crates/vlk-ffi` — `C ABI` заголовок и обёртки для интеграции клиентского ядра в мобильные и десктопные оболочки (`Android` / `iOS` / `macOS` / `Windows`).
- `crates/vlk-sim` — детерминированный дискретно-событийный симулятор радиоканалов, марковских потерь, шейперов и транзитных таблиц NAT.
- `bins/volok-server`, `bins/volok-relay`, `bins/volok-client` — исполняемые сетевые демоны.
- `benches-and-tests/soak-runner` — автоматический сертификационный стенд из **32 нагрузочных, криптографических и межпроцессных гейтов**.

## Лицензия

Проект распространяется на условиях чистой открытой лицензии **[Apache License, Version 2.0](LICENSE)**. Авторские права © 2026–2027 **[Routuber.org](https://routuber.org)**.
