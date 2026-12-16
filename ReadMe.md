<p align="center">
  <img src="docs/scorpion_fw_banner.jpg" alt="SCORPION FIRMWARE v3.1 by KNX — Flipper Zero F7" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-v3.1-ff8c1a?style=for-the-badge" alt="Version v3.1" />
  <img src="https://img.shields.io/badge/Target-Flipper%20Zero%20F7-0f172a?style=for-the-badge&logo=stmicroelectronics&logoColor=ff8c1a" alt="Target F7" />
  <img src="https://img.shields.io/badge/API-88.2-22d3ee?style=for-the-badge" alt="API 88.2" />
  <img src="https://img.shields.io/badge/Custom%20Apps-15%20Bundled-10b981?style=for-the-badge" alt="15 Custom Apps" />
  <img src="https://img.shields.io/badge/RF%20Hunters-100%25%20Passive%20RX-22d3ee?style=for-the-badge" alt="100% Passive RX" />
</p>

<p align="center">
  <strong>Custom Flipper Zero firmware fork engineered by KNX</strong> — built cleanly on Official <code>flipperdevices/flipperzero-firmware</code> (<code>release</code>, API <code>88.2</code>), packing <strong>15 custom apps</strong> for authorized access-card &amp; wall-reader auditing, <strong>passive RX-only Sub-GHz RF hunting</strong> (including an <em>Aliens</em> M314 Motion-Tracker Homing Radar), a <strong>4-scene Scorpion HUD animation pack</strong>, core QoL patches, and a <strong>local WebSerial PC Companion Dashboard</strong>.
</p>

> **Hardware & Legal Safety First:** Official Flipper Zero regional Sub-GHz TX limits, `targets/f7/` HAL, Core2 BLE stack (`0x080D7000`), and `scripts/ob.data` Option Bytes remain **100% untouched**. Both RF hunters (`M314 Tracker` & `Bug Hunter`) are strictly **passive receive-only (ZERO TX)**. Use exclusively on your own authorized devices and access systems.

---

## 🦂 Custom Scorpion Visuals & HUD Pack (128×64 OLED)

Built-in 4-scene Scorpion desktop animation pack (`Idle/Strike`, `360° Radar`, `Matrix Rain`, `Stealth Dark-HUD`) plus a custom boot/update splash, `KNX // SCORP` Passport, branded Lockscreen, and global **Stealth Dark-HUD** mode:

| Boot Splash | Idle / Strike | 360° Radar | Digital Rain | Stealth Dark-HUD |
| :---: | :---: | :---: | :---: | :---: |
| ![Splash](docs/previews/scorpion_splash_preview.png) | ![Idle](docs/previews/scorpion_hud_idle_preview.png) | ![Radar](docs/previews/scorpion_radar_preview.png) | ![Matrix](docs/previews/scorpion_matrix_preview.png) | ![Stealth](docs/previews/scorpion_stealth_preview.png) |

---

## 🔥 Complete App Suite (`Apps → Scorpion` — 15 Bundled `.fap` Apps)

### 📡 Passive RX-Only Sub-GHz RF Hunting (ZERO TX)
| App | ID | What It Does |
| :--- | :--- | :--- |
| **M314 Tracker** | `tx_locator` | **Aliens M314 Motion-Tracker Geiger Homing Radar** + **28-Band Active TX Frequency Scanner (`300–925 MHz`)** ranked Strongest → Weakest with `58 kHz` narrowband peak lock (`20 kHz` step), dual-tone rising sonar ping, 96-px scrolling RSSI sparkline & CSV export (`/ext/scorpion_logs/active_tx_list.csv`). |
| **Bug Hunter** | `bug_hunter` | **16-Channel Passive Baseline-Subtracting TSCM Sweeper (`300–925 MHz`)**: `[OK]` zeros your room RF noise floor, highlights any new/spiking emitter (`+8 dB` above baseline) with solid bars & Geiger clicks, and `[DOWN]` logs anomalies to `/ext/scorpion_logs/bug_hunter.csv`. |

### 🪪 Access Card, Badge & Wall-Reader Auditing
| App | ID | What It Does |
| :--- | :--- | :--- |
| **Badge Auditor** | `badge_auditor` | Dual-band `125 kHz` (24-protocol + H10301 FC/ID + `[UP]` replay self-test) & `13.56 MHz` NFC + **Gen1A Magic Blank Detector** (`50 00 57 CD` HLTA + 7-bit `0x40`/`0x43`), instant **A–F Security Grade**, 2-page spec, Stealth Dark-HUD & `[HOLD OK]` CSV export. |
| **Reader Audit** | `reader_audit` | Passive dual-band wall-reader vulnerability assessor safely time-multiplexing `125 kHz` LF & `13.56 MHz` HF (`Iso14443_3aListener`), classifying `0xE0` RATS / Crypto-1 / Plain / UID-Only posture, A–F grade & CSV export. |
| **Badge Deck** | `badge_deck` | Saved `.rfid` / `.nfc` emulation playlist with live hot-swap playback. |
| **USB Wedge** | `scorpion_wedge` | Dual-band RFID/NFC tag-to-USB HID keyboard wedge (types UID straight into any PC field). |
| **Tag & EMV View** | `tag_emv_view` | Strictly read-only NFC **NDEF Smart-Tag decoder** (URI/Text/MIME + 3-byte extended TLV) & **EMV public PPSE** AID / Scheme / Label viewer. |
| **PicoPass** | `picopass` | HID iCLASS / PicoPass reader app (upstream credit: [`bettse/picopass`](https://github.com/bettse/picopass), GPL-3.0). |
| **Wiegand Sniff** | `wiegand_sniff` | Passive GPIO Wiegand D0/D1 (`PA4`/`PA7`, `5Vmax` digital input) W26/W34/W35/W37 decoder & parity checker. |

### 🔧 IR, Hardware Bus, Telemetry & Scorpion Control
| App | ID | What It Does |
| :--- | :--- | :--- |
| **Scorpion Settings** | `scorpion_settings` | On-device `/ext/scorpion_settings.conf` editor: toggle global **Stealth Dark-HUD**, **Vibro**, and remap all 3 one-click desktop shortcuts (`[LEFT]`, `[HOLD LEFT]`, `[HOLD RIGHT]`). |
| **IR Decoder** | `ir_decoder` | Built-in TSOP infrared receiver live protocol, hex address/command HUD & RX pulse bar. |
| **Power Lab** | `power_telemetry` | Live `bq27220` / `bq25896` battery telemetry (`mV`, `mA`, `°C`, Battery Health %, `mAh`, `VBUS`). |
| **HW Bus Recon** | `hw_bus_recon` | External I2C bus scanner (`PC0`/`PC1`) + 8-pin GPIO input/pull monitor. |
| **UART Baud Probe** | `uart_baud_probe` | Passive `USART1 RX` (`PB7`) baud-rate auto-prober (`9600..230400`). |
| **Crypto Bench** | `crypto_bench` | STM32 hardware TRNG entropy generator, monobit test & USB-HID output. |

---

## ⚡ Core Firmware QoL Upgrades (6 Surgical Upstream Patches)
* **Compact Status Bar Battery % + Native Live Clock:** Zero status-bar overlap (`48 px` battery block + native clock enabled by default).
* **3× Configurable 1-Click Desktop Shortcuts:** Instant launch from Desktop (`[LEFT]` → `Badge Auditor`, `[HOLD LEFT]` → `Reader Audit`, `[HOLD RIGHT]` → `Badge Deck` — all remappable via `Scorpion Settings`).
* **Custom `KNX // SCORP` Passport, Branded Lockscreen & Page-0 About Screen.**
* **Extended MIFARE Classic Audit Dictionary:** Bundled `mf_classic_dict_user.nfc` alongside Official's 2,758-key `mf_classic_dict.nfc`.

---

## 💻 Local PC Companion Dashboard (`pc_dashboard/index.html`)

Open [`pc_dashboard/index.html`](pc_dashboard/index.html) directly in Chrome or Edge (zero server install needed):
* **Drag & Drop** `badge_audit.csv`, `reader_audit.csv`, `bug_hunter.csv`, or `active_tx_list.csv` from `/ext/scorpion_logs/`.
* **Direct WebSerial Flipper USB Bridge:** Pull CSV logs straight off your Flipper Zero over USB (`device_info`, `power_info`, 1-click CSV sync).
* **Security Grade Distribution Chart**, interactive filters (`Badges`, `Readers`, `RF Hunt`, `High Risk D/F`), and **1-click Markdown Audit Report Export**.

---

## 🛡️ Hardware Compatibility & Embedded Audit Summary

Every custom binary is verified directly against Flipper Zero **Target `F7`** (`STM32WB55RG`, `API 88.2`):

| Check | Result |
| :--- | :--- |
| **Flash Budget & BLE Stack** | `firmware.bin` = `754.07 KB` (**`269.93 KB` free flash**, `105.93 KB` headroom below `0x080D7000` Core2 BLE stack). |
| **FAP ABI & API Parity** | All **15/15 `.fap`** binaries verified via `arm-none-eabi-readelf`: `target=F7`, `API=88.2`, ARM Thumb-2. |
| **ARM Thumb-2 Stack Frames** | All 14 custom C apps verified via `arm-none-eabi-objdump` — every max stack frame is **< 12%** of its `stack_size`. |
| **Memory & Peripheral Teardown** | **14/14** balanced `alloc`/`free`; `FuriHalSubGhzPathIsolate` + `furi_hal_subghz_sleep()` prevents standby battery drain. |
| **CC1101 VCO Band Compliance** | **28/28** (`tx_locator`) and **16/16** (`bug_hunter`) channels strictly inside hardware bands (`300–348`, `387–464`, `779–928 MHz`). |
| **LF/HF Shared `TIM1` Safety** | `reader_audit` strictly time-multiplexes LF and NFC so `TIM1` and `gpio_nfc_irq_rfid_pull` never collide. |
| **GPIO Electrical Safety** | Zero `5V OTG` enable calls, zero `GpioModeOutputPushPull` short risks. All external pin monitors are input-only (`5Vmax`). |

---

## 🛠️ Building & Flashing (Windows PowerShell)

```powershell
# 1. Clone recursively (submodules required for stm32wb_copro & libs)
git clone --recursive https://github.com/knoxy4/scorpion-flipper-fw.git
cd scorpion-flipper-fw

# 2. Build full firmware + all 15 Scorpion apps + updater .tgz bundle
.\build_scorpion.ps1 -Action build

# 3. Direct USB flash to a connected Flipper Zero (close qFlipper first)
.\build_scorpion.ps1 -Action flash

# Optional: Fast-rebuild only the 15 custom Scorpion FAP apps
.\build_scorpion.ps1 -Action faps
```

Manual SD update bundle is generated at `dist/f7-C/f7-update-scorpion-knx/` — copy that folder into `/ext/update/` on your Flipper SD card and run `update.fuf` from the Flipper File Browser.

---

## Credits & Upstream Base
* Built on Official [Flipper Zero Firmware](https://github.com/flipperdevices/flipperzero-firmware) (`release` branch, commit `9e810dc`, GPL-3.0).
* Includes [`bettse/picopass`](https://github.com/bettse/picopass) under `applications_user/picopass/` (GPL-3.0).
* Custom Scorpion applications, UI pack, QoL patches, M314 Tracker, Bug Hunter, and PC Companion Dashboard engineered by **KNX**.
