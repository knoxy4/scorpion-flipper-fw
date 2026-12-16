# 🦂 SCORPION FIRMWARE v3.1 by KNX (Flipper Zero Custom Firmware)

Custom Flipper Zero (`Target F7` · `API 88.2`) firmware fork built directly on Official `flipperdevices/flipperzero-firmware` (`release`), engineered for **authorized physical-access card/reader auditing**, **100% passive RX-only Sub-GHz RF counter-surveillance**, **movie-hacker Scorpion HUD/QoL**, and a **local WebSerial PC Companion Dashboard**.

> **Compliance & Hardware Safety:** Official Flipper Zero regional Sub-GHz TX limits, `targets/f7/` HAL, Core2 BLE stack (`0x080D7000`), and `scripts/ob.data` Option Bytes remain **100% untouched**. All RF hunting apps (`M314 Tracker` & `Bug Hunter`) are strictly **passive RX-only (ZERO TX)**. Use exclusively on your own authorized equipment.

---

## 🔥 What's Inside Scorpion v3.1 (15 Bundled Apps in `Apps → Scorpion`)

### Access Card, Badge & Reader Auditing
| App | Description |
| :--- | :--- |
| **`badge_auditor`** | Dual-band `125 kHz` (24-protocol + H10301 FC/ID + `[UP]` replay self-test) & `13.56 MHz` NFC + **Gen1A Magic Blank Detector** (`HLTA` CRC + 7-bit `0x40`/`0x43`), A–F grade, CSV export (`/ext/scorpion_logs/badge_audit.csv`), Stealth Dark-HUD. |
| **`reader_audit`** | Passive dual-band wall-reader vulnerability assessor safely time-multiplexing LF & HF (`Iso14443_3aListener`), detecting `0xE0` RATS / Crypto-1 / Plain / UID-Only posture, A–F grade, CSV export. |
| **`badge_deck`** | Saved `.rfid` / `.nfc` emulation deck with live hot-swap playback. |
| **`scorpion_wedge`** | Dual-band RFID/NFC tag-to-USB HID keyboard wedge. |
| **`tag_emv_view`** | Read-only NFC NDEF URI/Text/MIME inspector (with extended 3-byte TLV support) + EMV public PPSE AID/Label viewer. |
| **`picopass`** | HID iCLASS / PicoPass reader app (upstream credit: `bettse/picopass`, GPL-3.0). |
| **`wiegand_sniff`** | GPIO Wiegand D0/D1 (`A4`/`A7`, `5Vmax` digital input) W26/W34/W35/W37 decoder & parity verifier. |

### Passive RX-Only Sub-GHz RF Hunting (ZERO TX)
| App | Description |
| :--- | :--- |
| **`tx_locator`** (**M314 Tracker**) | **Aliens M314 Motion-Tracker Geiger Homing Radar** + **28-Band Active TX Frequency Scanner (`300–925 MHz`)** ranked Strongest → Weakest with `58 kHz` narrowband peak lock, dual-tone rising sonar ping, 96px RSSI sparkline & CSV export (`active_tx_list.csv`). |
| **`bug_hunter`** | 16-channel passive baseline-subtracting RF anomaly & TSCM sweeper (`300–925 MHz`) with room noise-floor zeroing, Geiger proximity clicks, and `bug_hunter.csv` export. |

### Hardware, IR, Telemetry & Scorpion Control
| App | Description |
| :--- | :--- |
| **`ir_decoder`** | Built-in IR receiver live protocol/address/command HUD & pulse bar. |
| **`power_telemetry`** | Live `bq27220` / `bq25896` fuel-gauge mV / mA / °C / Health / mAh / VBUS telemetry. |
| **`scorpion_settings`** | On-device `/ext/scorpion_settings.conf` editor (Stealth Dark-HUD, Vibro, customizable 1-click Desktop shortcuts). |
| **`hw_bus_recon`** | External I2C bus scanner (`C0/C1`) + 8-pin GPIO input/pull monitor. |
| **`uart_baud_probe`** | Passive USART1 RX (`PB7`) baud-rate auto-prober (`9600..230400`). |
| **`crypto_bench`** | STM32 hardware TRNG generator + monobit entropy test + USB-HID output. |

---

## 🎨 Firmware QoL & Scorpion Visual Pack
* **Compact Status Bar Battery % + Native Live Clock** (zero overlap).
* **3× Configurable 1-Click Desktop Shortcuts** (`[LEFT]`, `[HOLD LEFT]`, `[HOLD RIGHT]`) via `Scorpion Settings`.
* **4-Scene Custom Scorpion Desktop Animation Pack** (`L1_Scorpion_KNX`, `Radar`, `Matrix`, `Stealth`) + custom `128×64` boot splash.
* **Custom `KNX // SCORP` Passport, Lockscreen & Page-0 About Screen**.
* **Local PC Companion Dashboard ([pc_dashboard/index.html](pc_dashboard/index.html)):** Drag-and-drop CSV viewer + direct **WebSerial Flipper USB bridge** to pull `badge_audit.csv`, `reader_audit.csv`, `bug_hunter.csv`, and `active_tx_list.csv` and export Markdown reports.

---

## 🛠️ Building & Flashing (Windows PowerShell)

```powershell
# Build full firmware + all 15 Scorpion FAP apps + updater .tgz bundle
.\build_scorpion.ps1 -Action build

# Direct USB flash to a connected Flipper Zero (close qFlipper first)
.\build_scorpion.ps1 -Action flash

# Fast-rebuild only the 15 custom Scorpion FAP apps
.\build_scorpion.ps1 -Action faps
```

Built updater directory: `dist/f7-C/f7-update-scorpion-knx/` (copy to `/ext/update/` on SD card or flash directly via USB).

## Hardware Verification Summary
* **Target:** Flipper Zero `F7` (`STM32WB55RG`, `API 88.2`, `269.93 KB` free flash).
* **Stack Safety:** All 14 custom C apps verified via `arm-none-eabi-objdump` (< 12% stack budget used), 14/14 alloc/free balanced, all GPIO/USART ISRs verified ISR-safe.
* **CC1101 Compliance:** All 28 (`tx_locator`) and 16 (`bug_hunter`) scan frequencies verified strictly inside Flipper F7 hardware VCO bands (`300–348`, `387–464`, `779–928 MHz`), with `FuriHalSubGhzPathIsolate` + sleep on exit.
