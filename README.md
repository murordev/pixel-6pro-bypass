# Разблокировка загрузчика Google Pixel 6 Pro (Verizon / carrier-locked) через GSC Dauntless rescue

**Статус: метод проверен на живом устройстве 21 декабря 2026.**

Устройство после процедуры:

- **Google Pixel 6 Pro (`raven`), `G8V0U`** (US mmWave / Verizon)
- Android 17, сборка `CP3A.261005.002.A1`
- Загрузчик `slider-17.0-15681480`
- GSC (Titan M2): `Google Dauntless D2 (evt)`, RO `0.1.114/b83a1ea7`, RW `0.3.2/nugget_v0.0.ab15203921-02e2916-r` (2026-04-14)
- Исходное состояние: `unlocked: no`, `get_unlock_ability: 0`, `GSC AVB: Bootloader state 1, Production state 1, Lock[0..3] = 1, 1, 1, 0`
- Результат: `unlocked: yes`, `get_unlock_ability: 1`, `GSC AVB: Production state 0, Lock[0..3] = 0, 0, 0, 0`, `RW_A: ok`, `RW_B: Error`

> ⚠️ **ВНИМАНИЕ. ЭТО НЕОБРАТИМАЯ ПРОЦЕДУРА.**
>
> - **Все данные стираются**: сначала `NUKE_FROM_ORBIT` уничтожает user secrets в GSC и persistent-область слота A, затем rescue затирает persistent-область слота B, затем `fastboot -w` стирает `userdata`/`metadata`. Восстановить данные нельзя.
> - **НЕ ВЫПОЛНЯЙ `fastboot flashing lock` ПОСЛЕ ЭТОГО.** При `Production state: 0` и сброшенном AVB-состоянии повторная блокировка может превратить телефон в кирпич. Обратной дороги нет.
> - `RW_B` после процедуры остаётся в состоянии `Error` (слот B затёрт). Это нормально: телефон грузится с `RW_A`.
> - Метод ломает не криптографию, а логику: rescue-загрузчик GSC разрешает писать по произвольным flash-адресам, а миграция AVB при пустых/затёртых слотах SFS пересоздаёт состояние с нулями (`carrier=0`, `device=0`, `boot=0`, `production=0`).
> - Используй только на своём устройстве. Метод проверен на одном юните с **EVT**-прошивкой GSC. Для retail-прошивки (`d3m2.ec.bin`) он должен работать аналогично, но это не проверялось.

---

## Как это работает (кратко)

На Pixel 6 Pro за carrier-блокировку и OEM unlock отвечает не Android, а **GSC (Titan M2 / Dauntless)**. Состояние AVB хранится в GSC в области **SFS** (persistent flash):

```text
GSC flash, 1 MiB (0x100000):
  0x00000 .. 0x17000   RO_A
  0x20000 .. 0x60000   RW_A   (заголовок в 0x20000, rw_length в 0x20328)
  0x60000 .. 0x80000   SFS слота A  (persistent-состояние)
  0x80000 .. 0x97000   RO_B
  0xa0000 .. 0xe0000   RW_B
  0xe0000 .. 0x100000  SFS слота B  (резервная копия persistent-состояния)
```

В GSC AVB-состоянии четыре замка: `Lock[0]` — carrier, `Lock[1]` — device/OEM unlocking, `Lock[2]` — bootloader, `Lock[3]` — owner. Пока `Production state = 1`, bootloader не разрешает менять замки в production-режиме (`oem gsc avb lock ...` отвечает `command (lock) write is not allowed in prod mode`).

Схема обхода (та же идея, что в исследованиях Pixel 3 XL / Pixel 4 для Citadel, но адаптированная под Dauntless):

1. **Временный root** через CVE-2026-98260 (MuraByte / timer exploit).
2. **`citadel_updater --erase=0xc05fefee`** — команда `NUKE_FROM_ORBIT` (app Nugget, cmd 5, magic `0xC05FEFEE`) стирает SFS слота A и user secrets.
3. **`fastboot stage` + `fastboot oem gsc rescue`** с модифицированным `.rec`:
   - официальные кадры записывают валидный `RW_A` из родного `evt.ec.bin`;
   - дополнительные нулевые кадры затирают SFS слота B (`0xe0000..0xff800`).
4. При следующей загрузке/чтении состояния AVB-миграция не находит валидного состояния ни в слоте A, ни в слоте B и создаёт его заново из нулей: `Production state = 0`, `Lock[0..3] = 0`.
5. Bootloader разрешает разблокировку: `get_unlock_ability: 1`, `unlocked: yes`. В нашем случае `fastboot flashing unlock` уже ответил `device already unlocked`.

Подробный разбор и ход исследований — в [`docs/METHOD.md`](docs/METHOD.md).

---

## Требования

- Pixel 6 Pro `raven` (проверено на `G8V0U` с Verizon-локом). Теоретически подходит любой carrier-locked Pixel 6/6 Pro с GSC Dauntless, но проверено только на этом.
- USB-кабель, компьютер с `adb` и `fastboot` (platform-tools; нужна поддержка `fastboot stage`).
- Python 3 (скрипты используют только стандартную библиотеку).
- **Временный root на Android** (в нашем случае — приложение MuraByte, CVE-2026-98260; подойдёт любой другой временный root, дающий `su` uid 0).
- Свободное время ~10 минут и готовность потерять все данные.
- Официальный `evt.ec.bin` / `d3m2.ec.bin` / `proto11.ec.bin` из `/vendor/firmware/dauntless/` (можно вытащить с телефона под root или из factory-образа). **Прошивка должна соответствовать той, что реально работает на GSC.**

---

## Шаг 0. Проверка устройства и исходного состояния (только чтение)

```bash
adb devices
adb shell getprop ro.product.device       # raven
adb shell getprop ro.build.display.id     # CP3A.261005.002.A1 (пример)
adb shell getprop ro.boot.flash.locked    # 1 (заблокирован)
adb shell 'su -c id'                      # uid=0(root) ... context=u:r:ksu:s0

adb reboot bootloader
fastboot devices

fastboot getvar unlocked                  # unlocked: no
fastboot getvar current-slot              # b (у нас был b)
fastboot flashing get_unlock_ability      # get_unlock_ability: 0

fastboot oem gsc version
fastboot oem gsc avb state
fastboot oem gsc header RW_A
```

Пример вывода на нашем устройстве:

```text
(bootloader) 0.3.2/nugget_v0.0.ab15203921-02e2916-r 2026-04-14 19:57:17 ...
(bootloader) Chip:    Google Dauntless D2 (evt)
(bootloader) RO_A:  * 0.1.114/b83a1ea7 ok
(bootloader) RO_B:    0.1.112/5b1bcd3a ok
(bootloader) RW_A:  * 0.3.2/nugget_v0.0.ab15203921-02e2916-r ok
(bootloader) RW_B:    0.3.2/nugget_v0.0.ab14866175-df247c2-r ok

(bootloader) GSC AVB state:
(bootloader) Version:        : 1
(bootloader) Bootloader state: 1
(bootloader) Production state: 1
(bootloader) Number of locks : 4
(bootloader)  Lock[0]: 1
(bootloader)  Lock[1]: 1
(bootloader)  Lock[2]: 1
(bootloader)  Lock[3]: 0
```

> Простая попытка снять лок из fastboot:
> ```bash
> fastboot oem gsc avb lock 0 0
> # FAILED (remote: 'command (lock) write is not allowed in prod mode')
> ```
> Это ожидаемо и не работает. Также не работает Android HAL `oem_lock` (`isOemUnlockAllowedByCarrier = false`) и байт в `frp` — carrier-замок хранится в GSC.

Вернись в Android: `fastboot reboot`.

---

## Шаг 1. Подготовка rescue-образа

### 1.1. Вытащить GSC-прошивку с телефона

```bash
adb exec-out 'su -c "cat /vendor/firmware/dauntless/evt.ec.bin"' > evt.ec.bin
# или d3m2.ec.bin / proto11.ec.bin — но только ту, что соответствует работающей!
```

Если `su` не читает файл из-за SELinux, переключи контекст shell перед запуском (как в Pixel 3 XL research):

```bash
adb shell 'su -c "echo u:r:hal_keymaster_citadel:s0 > /proc/self/attr/current; cat /vendor/firmware/dauntless/evt.ec.bin"' > evt.ec.bin
```

### 1.2. Определить вариант прошивки и проверить соответствие

```bash
python3 scripts/inspect_ec.py evt.ec.bin
```

Пример для нашего `evt.ec.bin`:

```text
RO_A @ 0x00000: magic=0xfffffffd version=1.114 timestamp=0x6787e46b rw_length=0x17000 flash_offset=0x80000
RW_A @ 0x20000: magic=0xfffffffd version=3.2 timestamp=0x69df21fe rw_length=0x40000 flash_offset=0xa0000 hash=nugget_v0.0.ab15203921-02e2916-r
RO_B @ 0x80000: magic=0xfffffffd version=1.114 timestamp=0x6787e46b rw_length=0x17000 flash_offset=0x100000
RW_B @ 0xa0000: magic=0xfffffffd version=3.2 timestamp=0x69df21fe rw_length=0x40000 flash_offset=0x120000 hash=nugget_v0.0.ab15203921-02e2916-r
```

Сравни с `fastboot oem gsc version`:

- `Chip: Google Dauntless D2 (evt)` и RW `0.3.2/nugget_v0.0.ab15203921-02e2916-r`, RO_A `0.1.114` → это **`evt.ec.bin`** (RO 1.114 / RW 3.2).
- Retail `d3m2.ec.bin` на нашем устройстве имеет RO `2.114` / RW `2.2` — **не использовать его на EVT-чипе**.
- Если у тебя retail-устройство, бери `d3m2.ec.bin` и сверяй версии так же.

### 1.3. Собрать модифицированный `.rec`

```bash
# официальный rescue (только RW_A, 267 кадров для evt.ec.bin)
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_official.rec

# рабочий exploit-rescue: RW_A + нулевые кадры на всю SFS слота B
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_zero_sfsb.rec --zero 0xe0000:0x1f800

# проверка кадров и хешей
python3 scripts/verify_dauntless_rec.py evt_zero_sfsb.rec
```

Ожидаемый вывод:

```text
frames=399 size=421344 first=(0x0, 0x20000) last=(0x8000018e, 0xff788)
zero-payload range: 0xe0000..0xff800
OK
```

Что делает скрипт:

- читает `rw_length` из заголовка `RW_A` (файл `0x20000`, поле `+0x328`; для `evt.ec.bin` это `0x40000`);
- нарезает `RW_A` на кадры по 984 байта (`0x3d8`), последний кадр добивает `0xFF`;
- добавляет нулевые кадры на `0xe0000..0xff800` (132 кадра: 131 полный по 984 байта и последний кадр с 120 нулевыми байтами и добивкой `0xFF`; конец последнего кадра `0xffb60 < 0x100000`);
- формирует кадры Dauntless `.rec` (1056 байт: `SHA256(seq||offset||payload)` + `seq` + `offset` + `payload` + `ack_hash` с заменой `0x00`→`0x01`).

> Почему вся SFS слота B, а не только запись AVB? В первой попытке мы занулили `0xe0800..0xe1b38` (по аналогии с `0x70800..0x71b38` у Citadel) — rescue прошёл, но `Production state` остался `1`. Помогло только затирание всей SFS слота B. Подробности — в `docs/METHOD.md`.

---

## Шаг 2. Стереть persistent-состояние слота A (нужен временный root)

Телефон должен быть загружен в Android, с работающим `su`.

```bash
adb shell 'su -c "/vendor/bin/hw/citadel_updater --erase=0xc05fefee"'
```

Ожидаемый вывод:

```text
Citadel erase and reboot requested
```

Это отправляет GSC команду `NUGGET_PARAM_NUKE_FROM_ORBIT (5)` с подтверждением `0xC05FEFEE`. Она стирает SFS слота A и user secrets. **После этого данные и ключи шифрования потеряны.**

Если adb ещё жив — сразу переходим в fastboot:

```bash
adb reboot bootloader
```

Если adb отвалился или Android не загружается — зажми **Power + Volume Down**, чтобы войти в fastboot.

---

## Шаг 3. Rescue GSC с нулевыми кадрами

В fastboot:

```bash
fastboot devices

fastboot oem gsc version
fastboot oem gsc avb state

fastboot stage evt_zero_sfsb.rec
fastboot oem gsc rescue
```

Ожидаемый вывод rescue:

```text
(bootloader) WARNING: Recommend to wipe userdata by fastboot -w after GSC rescue complete!
OKAY [ ~5-7s]
Finished.
```

Сразу проверяем состояние:

```bash
fastboot oem gsc avb state
fastboot oem gsc version
fastboot flashing get_unlock_ability
fastboot getvar unlocked
```

Ключевой успешный вывод у нас:

```text
(bootloader) GSC AVB state:
(bootloader) Version:        : 1
(bootloader) Bootloader state: 0
(bootloader) Production state: 0
(bootloader) Number of locks : 4
(bootloader)  Lock[0]: 0
(bootloader)  Lock[1]: 0
(bootloader)  Lock[2]: 0
(bootloader)  Lock[3]: 0

(bootloader) RO_A:  * 0.1.114/b83a1ea7 ok
(bootloader) RO_B:    0.1.112/5b1bcd3a ok
(bootloader) RW_A:  * 0.3.2/nugget_v0.0.ab15203921-02e2916-r ok
(bootloader) RW_B:    Error

(bootloader) get_unlock_ability: 1
unlocked: yes
```

У нас `fastboot flashing unlock` уже ответил:

```text
(bootloader) device already unlocked
OKAY
```

Если вдруг `unlocked: no`, но `get_unlock_ability: 1` — выполни `fastboot flashing unlock` и подтверди на экране кнопками (Volume + Power). Это тоже сотрёт данные.

`Bootloader state: 0` после rescue — временное; после перезагрузки он станет `1`, но `Production state: 0` и `Lock[0..3]: 0` сохранятся, и `unlocked` останется `yes`.

---

## Шаг 4. Стереть userdata и загрузиться

```bash
fastboot -w
fastboot reboot
```

В нашем запуске `fastboot -w` напечатал предупреждения `File system type raw not supported` для `userdata`/`metadata`, но стёр их; телефон загрузился в первичную настройку Android.

После загрузки:

- `adb` покажет `unauthorized`, потому что старые ADB-ключи были в стёртых данных. Включи «Для разработчиков» → «Отладка по USB» и подтверди ключ заново.
- Проверь, что загрузчик разблокирован:
  - в fastboot: `fastboot getvar unlocked` → `unlocked: yes`;
  - в Android (после разрешения adb): `getprop ro.boot.flash.locked` → `0`, `getprop ro.boot.verifiedbootstate` → `orange` (ожидаемые значения для разблокированного загрузчика).
- `RW_B: Error` остаётся; это не мешает загрузке. Если хочется восстановить слот B, делай это только официальной прошивкой/полным GSC-образом, подходящим для твоего чипа, и не трогай `fastboot flashing lock`.

---

## Восстановление / если что-то пошло не так

- **Официальный rescue** (восстанавливает `RW_A`, но не возвращает блокировку и не восстанавливает `Production state=1`):
  ```bash
  fastboot stage evt_official.rec
  fastboot oem gsc rescue
  ```
- **Если после `NUKE_FROM_ORBIT` Android не грузится**: зажми Power + Volume Down → fastboot; продолжай с шага 3.
- **Если после rescue состояние AVB всё ещё `Production state: 1`**: значит, нулевые кадры не попали в AVB-запись слота B. Собери `.rec` с затиранием всей SFS слота B (`--zero 0xe0000:0x1f800`) и повтори rescue.
- **Если телефон не грузится после `fastboot -w`**: загрузчик уже разблокирован (`unlocked: yes`), поэтому можно прошить официальный factory-образ для `raven` через `flash-all.sh` (из соответствующего factory zip). **Никогда не запускай `flash-all` с `--lock`/`fastboot flashing lock`.**
- **Не используй `d3m2.ec.bin` на EVT-чипе и наоборот** — сверяй версии через `fastboot oem gsc version` и `scripts/inspect_ec.py`.

---

## Состав репозитория

```text
README.md                          эта инструкция
docs/METHOD.md                     как мы это нашли: источники, реверс, эксперименты
scripts/build_dauntless_rec.py     сборка Dauntless .rec (официальный или с zero-кадрами)
scripts/inspect_ec.py              разбор заголовков RO/RW в <flavor>.ec.bin
scripts/verify_dauntless_rec.py    проверка кадров/хешей .rec и вывод zero-диапазонов
```

В `recon/` и `out/` лежат локальные рабочие дампы и собранные `.rec` — они исключены из git (`.gitignore`), т.к. содержат прошивки/дампы устройства.

---

## Благодарности и источники

- [Ad019El/pixel3xl-verizon-bootloader-unlock](https://github.com/Ad019El/pixel3xl-verizon-bootloader-unlock) — Pixel 3 XL Verizon: Citadel AVB-state rescue + GhostLock (та же идея для Citadel).
- [wryzzew/pixel4-carrier-oem-unlock](https://github.com/wryzzew/pixel4-carrier-oem-unlock) — Pixel 4 Verizon: `NUKE_FROM_ORBIT` + zero-кадры в слот B AVB-state.
- [Recovering a Titan — helluvaOS Red Winter Hunt Unit](https://rwhu.helluvaos.com/posts/perlica) — формат кадров Dauntless `.rec`, `oem gsc` flow, `make-rec`.
- [hack-different/pixel-restore](https://github.com/hack-different/pixel-restore) — документация по layout Titan M2/Dauntless и GSC-прошивкам.
- AOSP `platform/external/nos/host/generic` — `flash_layout.h`, `app_nugget.h` (`NUKE_FROM_ORBIT`, `ERASE_CONFIRMATION`), `hals/avb.h`.
- [Quarkslab Titan M research](https://github.com/quarkslab/titanm) — `bin2rec`, протокол rescue Citadel.
- XDA: список `oem gsc` команд загрузчика Pixel.

## Лицензия

MIT (скрипты и документация). Используй на своём устройстве; авторы не несут ответственности за кирпичи и потерянные данные.
