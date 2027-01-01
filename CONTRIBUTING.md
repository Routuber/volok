# Правила участия в разработке (`CONTRIBUTING.md`)

Благодарим за интерес к развитию **Волок (`volok`)** — открытого сетевого движка сообщества **[Routuber.org](https://routuber.org)**!

## Инженерные стандарты кодовой базы

1. **Чистота лицензии (`Clean-Room Apache-2.0`)**: весь принимаемый код должен быть написан самостоятельно под лицензией `Apache-2.0`. Запрещено копирование кода из проектов под `GPL`, `AGPL`, `SSPL` или `PolyForm-Noncommercial`. Все зависимости проверяются через `deny.toml`.
2. **Нулевая терпимость к паникам и предупреждениям линтера**:
   - Во всех боевых крейтах действует запрет `#![cfg_attr(not(test), deny(clippy::unwrap_used))]`, а также `clippy::all = "deny"` и `clippy::pedantic = "deny"`.
   - Крейты протокола, криптографии, FEC, мультипути и PEP используют `#![forbid(unsafe_code)]`. Системные вызовы в `vlk-io-linux` и `vlk-ffi` обязаны сопровождаться комментарием `// SAFETY:`.
3. **Обязательный прогон перед Pull Request**:
   ```sh
   sh scripts/check.sh
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
   cargo build --profile openwrt --bins
   ```
   Все 20 сертификационных гейтов `volok-soak-runner` должны завершаться со статусом `[PASS]` и `0` утечек слотов `PacketPool`.
