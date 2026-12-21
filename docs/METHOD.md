# Как мы это нашли: от Citadel-исследований к разблокировке Pixel 6 Pro на Titan M2 / Dauntless

Это журнал исследований и техническое объяснение метода из [`../README.md`](../README.md).
Всё проверялось на одном устройстве: Google Pixel 6 Pro `raven` (`G8V0U`, Verizon), Android 17
`CP3A.261005.002.A1`, загрузчик `slider-17.0-15681480`, GSC `Google Dauntless D2 (evt)`.

---

## 1. Отправная точка: готовые методы для Pixel 3 XL и Pixel 4

Пользователь дал две ссылки на уже проверенные методы разблокировки carrier-залоченных
Pixel на **Citadel (Titan M)**:

1. [Ad019El/pixel3xl-verizon-bootloader-unlock](https://github.com/Ad019El/pixel3xl-verizon-bootloader-unlock)
2. [wryzzew/pixel4-carrier-oem-unlock](https://github.com/wryzzew/pixel4-carrier-oem-unlock)

Оба метода использовали одну и ту же цепочку:

- временный root (на Pixel 3 XL — GhostLock/CVE-2026-43499, на Pixel 4 — CVE-2023-33107);
- команда Nugget `NUKE_FROM_ORBIT` (`cmd 5`, magic `0xC05FEFEE`) через
  `citadel_updater --erase=0xc05fefee` стирает SFS слота A и user secrets;
- модифицированный `.rec` с нулевыми кадрами поверх **слота B AVB-state** в SFS
  (на Pixel 4 это `0x70800..0x71b38`), отправленный через
  `fastboot stage ...` + `fastboot oem citadel rescue`;
- при следующей инициализации AVB-миграция видит пустой слот A и занулённый слот B
  и пересоздаёт состояние из нулей: `carrier=0`, `device=0`, `boot=0`, `production=0`;
- `fastboot flashing unlock` становится разрешён.

Ключевая деталь: в Citadel-методе ломается не подпись, а **логика rescue-загрузчика**
(он пишет кадры по произвольным flash-адресам, не ограничиваясь областью RW_A) и
**миграция AVB-state**.

---

## 2. Что оказалось на Pixel 6 Pro

### 2.1. Это не Citadel, а GSC Dauntless (Titan M2)

Первичная разведка на подключённом `raven` (Android + fastboot, только чтение):

```text
ro.product.device = raven
ro.strongbox.model = Titan-M2
ro.boot.flash.locked = 1
ro.boot.verifiedbootstate = green

/dev/gsc0                       (а не /dev/citadel*)
/vendor/bin/hw/android.hardware.oemlock-service.citadel
/vendor/bin/hw/citadeld
/vendor/firmware/dauntless/{d3m2,evt,proto11}.ec.bin   (по 1 MiB)
vendor.nos.citadel.version = 0.1.114/b83a1ea7 0.3.2/nugget_v0.0.ab15203921-02e2916-r evt
```

Строки из раздела `abl_a` (загрузчик) показали, что fastboot-команды тоже другие,
«gsc», а не «citadel»:

```text
INFO oem gsc rescue
INFO oem gsc avb state
INFO oem gsc avb lock <index> [val]
INFO oem gsc avb rb <slot> [val]
INFO oem gsc header [sec]
INFO oem gsc version
GSC rescue %zu bytes
failed to rescue GSC %d
Error: Rescue image size %zu is not multiple of frame size %zu
```

Сервис `oemlock` на устройстве использует `android.hardware.oemlock.IOemLock/default`
(реализация `android.hardware.oemlock-impl.nos.so`, `nos_app_avb.so`, общение с GSC через
`SetDeviceLockRequest`/`CarrierUnlockRequest`). Чтение состояния через binder от root:

```text
isOemUnlockAllowedByCarrier = false
isOemUnlockAllowedByDevice  = false
isOemUnlockAllowed          = false
getLockName                 = "10.0.1"
```

То есть Android-фреймворк и HAL наследуют политику carrier-замка из GSC, а не из
`persist`/`frp`. Это совпадает с известными исследованиями Titan M.

### 2.2. Состояние в fastboot до вмешательства

```text
unlocked: no
current-slot: b
get_unlock_ability: 0

GSC AVB state:
  Version:        1
  Bootloader state: 1
  Production state: 1
  Number of locks: 4
    Lock[0]: 1
    Lock[1]: 1
    Lock[2]: 1
    Lock[3]: 0
```

Здесь `Lock[0]` — carrier, `Lock[1]` — device/OEM unlocking, `Lock[2]` — bootloader,
`Lock[3]` — owner/custom key. `Production state: 1` означает production-режим.

### 2.3. Первая (неудачная) попытка — снять замок из fastboot

Логичное желание: раз есть команда `oem gsc avb lock <index> [val]`, почему бы не
записать `Lock[0] = 0`?

```bash
fastboot oem gsc avb lock 0 0
# FAILED (remote: 'command (lock) write is not allowed in prod mode')
```

Загрузчик/GSC запрещает менять замки в production-режиме. Тупик, но полезное
подтверждение: нужен именно сброс AVB-состояния, как в Citadel-методах.

---

## 3. Изучение Dauntless-протокола

### 3.1. Источники

- [Recovering a Titan — helluvaOS Red Winter Hunt Unit](https://rwhu.helluvaos.com/posts/perlica)
  — описание Dauntless `.rec` и `oem gsc`-флоу:
  - кадр 1056 байт (`0x420`):
    - `0x000..0x01f`: `SHA256(sequence_le32 || offset_le32 || payload[984])`
    - `0x020..0x023`: `sequence` (LE, bit 31 = последний кадр)
    - `0x024..0x027`: `flash_offset` (LE)
    - `0x028..0x3ff`: payload 984 байта
    - `0x400..0x41f`: `SHA256(frame_hash || sequence || offset || payload)`
      с заменой каждого `0x00` на `0x01`;
  - `flash_offset` задаёт смещение прямо во flash (кадры не обязаны быть
    непрерывными);
  - `make-rec` для Dauntless собирает кадры из полного `.ec.bin`.
- [hack-different/pixel-restore](https://github.com/hack-different/pixel-restore)
  (`docs/titan-flash-layout.md`, `docs/titan-gsc-firmware-stages.md`):
  - Dauntless flash — 1 MiB, раскладка A/B:
    `RO_A 0x00000`, `RW_A 0x20000`, `RO_B 0x80000`, `RW_B 0xA0000`;
  - `d3m2.ec.bin` — retail, `evt.ec.bin` — EVT (RO major 1, RW 0.3.2),
    `proto11.ec.bin` — proto;
  - образ `ec.bin` содержит все четыре образа.
- AOSP `platform/external/nos/host/generic`:
  - `nugget/include/flash_layout.h` — `DAUNTLESS_FLASH_SIZE = 1 MiB`,
    `DAUNTLESS_FLASH_BASE = 0x80000`;
  - `nugget/include/app_nugget.h` — `NUGGET_PARAM_NUKE_FROM_ORBIT = 0x0005`,
    `ERASE_CONFIRMATION = 0xc05fefee`;
  - `nugget/include/hals/avb.h` — команды AVB-приложения GSC.
- XDA-список oem-команд загрузчика Pixel — подтвердил `oem gsc avb state/lock/rb`,
  `oem gsc rescue`, `oem gsc version`, `oem gsc header`.
- [Quarkslab/titanm](https://github.com/quarkslab/titanm) — `bin2rec` для Citadel,
  показавший, что формат кадров у Dauntless тот же (0x420/0x3d8) и как считаются хеши.

### 3.2. Какая прошивка реально работает

```bash
fastboot oem gsc version
```

```text
(bootloader) 0.3.2/nugget_v0.0.ab15203921-02e2916-r 2026-04-14 19:57:17 ...
(bootloader) Chip:    Google Dauntless D2 (evt)
(bootloader) RO_A:  * 0.1.114/b83a1ea7 ok
(bootloader) RO_B:    0.1.112/5b1bcd3a ok
(bootloader) RW_A:  * 0.3.2/nugget_v0.0.ab15203921-02e2916-r ok
(bootloader) RW_B:    0.3.2/nugget_v0.0.ab14866175-df247c2-r ok
```

В `/vendor/firmware/dauntless/` лежат три образа. Сравнение через
`scripts/inspect_ec.py`:

```text
evt.ec.bin:
  RO_A @ 0x00000: version=1.114 timestamp=0x6787e46b
  RW_A @ 0x20000: version=3.2   timestamp=0x69df21fe rw_length=0x40000 hash=nugget_v0.0.ab15203921-02e2916-r
  RO_B @ 0x80000: version=1.114
  RW_B @ 0xa0000: version=3.2

d3m2.ec.bin:
  RO_A @ 0x00000: version=2.114 timestamp=0x6787e476
  RW_A @ 0x20000: version=2.2   timestamp=0x69df21ff rw_length=0x40000 hash=nugget_v0.0.ab15203921-02e2916-r
```

Наш чип работает на **EVT**-прошивке (`RO 0.1.114`, `RW 0.3.2`), поэтому rescue надо
строить из **`evt.ec.bin`**. `d3m2.ec.bin` — retail-вариант, на EVT-чип его лить нельзя.

### 3.3. Карта flash Dauntless

По заголовкам и `rw_length`:

```text
0x00000..0x17000  RO_A     (0x17000 байт)
0x20000..0x60000  RW_A     (rw_length=0x40000; полезные данные до ~0x5fd28, дальше 0xFF)
0x60000..0x80000  SFS A    (persistent-состояние, 128 KiB)
0x80000..0x97000  RO_B
0xA0000..0xE0000  RW_B
0xE0000..0x100000 SFS B    (резервная копия persistent-состояния, 128 KiB)
```

Официальный rescue пишет только `RW_A`: кадры начинаются с `0x20000`, длина
`rw_length` (`0x40000`), последний кадр добивается `0xFF`. Для `evt.ec.bin` это
**267 кадров**, последний начинается с `0x5fe70`.

---

## 4. Сборка `.rec` и эксперименты

### 4.1. Инструменты

Написали два скрипта:

- `scripts/build_dauntless_rec.py` — собирает официальный `.rec` и добавляет
  дополнительные кадры с заданным диапазоном (в нашем случае нулевые);
- `scripts/verify_dauntless_rec.py` — проверяет хеши, последовательность и
  печатает диапазоны нулевых payload-ов.

Формула кадра повторяет `bin2rec.py` из Quarkslab и описание Perlica:

```text
fh = SHA256(seq_le32 + offset_le32 + payload984)
frame = fh + seq_le32 + offset_le32 + payload984 + ack
ack = SHA256(frame_without_ack).replace(0x00, 0x01)
seq последнего кадра |= 0x80000000
```

### 4.2. Первая попытка: занулить только предполагаемую AVB-запись слота B

По аналогии с Citadel (Pixel 4: `0x70800..0x71b38`) предположили, что на Dauntless
AVB-запись лежит в SFS слота B со смещением `+0x800` от начала SFS:
`0xe0000 + 0x800 = 0xe0800`, длина `0x1338`.

Собрали:

```bash
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_zero.rec --zero 0xe0800:0x1338
```

Затем:

1. В Android под root: `citadel_updater --erase=0xc05fefee` →
   `Citadel erase and reboot requested`.
2. `adb reboot bootloader` (adb ещё успел) → fastboot.
3. `fastboot stage evt_zero.rec` (280 KB) → OK.
4. `fastboot oem gsc rescue` → OK (~5 с), `RW_A ok`, `RW_B Error`.
5. Проверка состояния: **`Production state: 1`, `Lock[0..3] = 1,1,1,0`** —
   AVB-состояние не сбросилось! При этом rescue принял лишние кадры и завершился
   успешно (значит, запись по `0xe0800` не была отвергнута).

Вывод: либо AVB-запись в SFS слота B лежит не по `0xe0800`, либо нулевого диапазона
не хватило. Точный адрес AVB-записи в Dauntless-прошивке мы не искали (это отдельный
реверс RISC-V кода), а пошли по более надёжному пути: затереть **всю SFS слота B**.

### 4.3. Вторая попытка: затереть всю SFS слота B

Диапазон `0xe0000..0xff800` (`0xe0000:0x1f800`) — вся SFS слота B, кроме последних
`0x800` байт до `0x100000` (последний кадр при этом заканчивается на `0xffb60`, не выходя за границу flash):

```bash
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_zero_sfsb.rec --zero 0xe0000:0x1f800
python3 scripts/verify_dauntless_rec.py evt_zero_sfsb.rec
```

```text
frames=399 size=421344 first=(0x0, 0x20000) last=(0x8000018e, 0xff788)
zero-payload range: 0xe0000..0xff800
OK
```

В fastboot:

```bash
fastboot stage evt_zero_sfsb.rec          # 411 KB
fastboot oem gsc rescue                   # OK ~6.6s
```

Результат:

```text
GSC AVB state:
  Version:        1
  Bootloader state: 0
  Production state: 0
  Lock[0]: 0
  Lock[1]: 0
  Lock[2]: 0
  Lock[3]: 0

RO_A: * 0.1.114/b83a1ea7 ok
RO_B:   0.1.112/5b1bcd3a ok
RW_A: * 0.3.2/nugget_v0.0.ab15203921-02e2916-r ok
RW_B:   Error

get_unlock_ability: 1
unlocked: yes
```

`fastboot flashing unlock` уже не требовался — загрузчик сообщил `device already unlocked`.
Дополнительно `fastboot oem gsc avb state` после перезагрузки показал
`Bootloader state: 1`, но `Production state: 0` и `Lock[0..3] = 0` сохранились,
`unlocked: yes`.

Затем `fastboot -w` (стёр `userdata`/`metadata`; предупреждения `File system type raw
not supported` не помешали) и `fastboot reboot` — телефон загрузился в первичную
настройку Android. ADB после сброса показал `unauthorized`, т.к. старые ключи были
в стёртых данных.

---

## 5. Почему это сработало

1. `NUKE_FROM_ORBIT` (команда Nugget 5, magic `0xC05FEFEE`) стирает persistent SFS
   слота A и user secrets. Это оставляет слот A AVB пустым.
2. Обычный официальный rescue стирает `RW_B` (он и стал `Error`), но **не трогает**
   SFS слота B. Поэтому без дополнительных нулевых кадров миграция AVB при загрузке
   просто копирует старое состояние из слота B в слот A — замки сохраняются.
3. Rescue-загрузчик GSC разрешает кадрам указывать произвольные `flash_offset` в
   пределах flash (проверка грубая; не ограничивается только `RW_A`). Нулевые кадры
   с `offset` в `0xe0000..0xff800` затирают SFS слота B.
4. При загрузке AVB-приложение GSC видит, что и слот A (стёрт), и слот B (занулён)
   не содержат валидного AVB-state. Миграция пересоздаёт состояние по умолчанию:
   `Version 1`, `Bootloader state` временно 0, `Production state 0`,
   `Lock[0..3] = 0`.
5. В `production=0` и со снятыми замками загрузчик считает устройство разблокируемым:
   `get_unlock_ability: 1`, `unlocked: yes`.

Криптография GSC (подписи RO/RW, проверка Google-токена carrier unlock) не ломается:
используется логическая ошибка в обработке адресов rescue-кадров и в миграции
AVB-состояния.

---

## 6. Ограничения и что осталось непроверенным

- Проверено на **одном** экземпляре `raven` (`G8V0U`, Verizon) с **EVT** GSC-прошивкой
  `0.1.114/0.3.2`. Для retail (`d3m2.ec.bin`) и других версий GSC метод не проверялся;
  вероятно, работает так же, но нужно сверять `evt`/`d3m2`/`proto11` и быть готовым
  к кирпичу.
- Точный адрес AVB-записи в SFS слота B на Dauntless не найден; мы затираем всю SFS
  слота B. Это уничтожает и другие persistent-данные слота B (keymaster/weaver и т.п.),
  но после стирания слота A и `fastboot -w` телефон успешно загрузился.
- `RW_B` остаётся `Error`. На работу это не влияет; восстановление слота B не
  требовалось и не проверялось.
- Повторная блокировка (`fastboot flashing lock`) при `Production state: 0` опасна и
  не проверялась; **не делать**.
- Данные стираются безвозвратно на нескольких этапах.

---

## 7. Хронология ключевых команд

```text
# 1. Разведка
adb shell getprop ... ; adb shell 'su -c id'
adb reboot bootloader
fastboot getvar unlocked            -> no
fastboot oem gsc version            -> Dauntless D2 (evt), RO 0.1.114, RW 0.3.2
fastboot oem gsc avb state          -> Production 1, locks 1,1,1,0
fastboot oem gsc avb lock 0 0       -> FAILED: write not allowed in prod mode
fastboot reboot

# 2. Подготовка
adb exec-out 'su -c "cat /vendor/firmware/dauntless/evt.ec.bin"' > evt.ec.bin
python3 scripts/inspect_ec.py evt.ec.bin
python3 scripts/build_dauntless_rec.py evt.ec.bin evt.rec
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_zero_sfsb.rec --zero 0xe0000:0x1f800

# 3. Стирание слота A (root)
adb shell 'su -c "/vendor/bin/hw/citadel_updater --erase=0xc05fefee"'
# -> Citadel erase and reboot requested

# 4. Rescue
adb reboot bootloader
fastboot stage evt_zero_sfsb.rec
fastboot oem gsc rescue             -> OK, WARNING: wipe userdata by fastboot -w
fastboot oem gsc avb state          -> Production 0, Locks 0,0,0,0
fastboot flashing get_unlock_ability -> 1
fastboot getvar unlocked            -> yes

# 5. Финиш
fastboot -w
fastboot reboot
```

---

## 8. Ссылки

- [Ad019El/pixel3xl-verizon-bootloader-unlock](https://github.com/Ad019El/pixel3xl-verizon-bootloader-unlock)
- [wryzzew/pixel4-carrier-oem-unlock](https://github.com/wryzzew/pixel4-carrier-oem-unlock)
- [Recovering a Titan — rwhu.helluvaos.com](https://rwhu.helluvaos.com/posts/perlica)
- [hack-different/pixel-restore](https://github.com/hack-different/pixel-restore)
- [quarkslab/titanm](https://github.com/quarkslab/titanm)
- [AOSP external/nos/host/generic](https://android.googlesource.com/platform/external/nos/host/generic)
- [XDA: fastboot oem commands (Pixel)](https://xdaforums.com/t/fastboot-oem-commands.4714256/)
