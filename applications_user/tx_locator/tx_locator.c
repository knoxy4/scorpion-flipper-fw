/**
 * @file tx_locator.c
 * @brief Scorpion Firmware v3.1 by KNX - Aliens M314 Motion-Tracker & Active TX Frequency Scanner.
 *
 * Strictly passive RX-only (ZERO TX) Sub-GHz frequency hunter & direction-finding radar:
 *  - Mode 1 (M314 RADAR): Classic Aliens M314 semicircular motion-tracker scope with sweeping
 *    scan beam, live pulsing contact blip closing in as RSSI strengthens, expanding ping rings,
 *    relative proximity distance readout, and dual-tone rising M314 Geiger audio + vibro alerts.
 *  - Mode 2 (ACTIVE TX LIST): Sweeps 28 Sub-GHz ISM/telemetry bands (300..928 MHz), fine-locks
 *    the hottest emitters in 58 kHz narrowband (20 kHz steps), and lists EVERY transmitting
 *    frequency ranked strongest -> weakest with live dBm strength bars. Highlight any emitter
 *    and press [OK] to lock onto it in M314 Homing Radar, or [HOLD UP] to export CSV!
 *  - Mode 3 (RSSI GRAPH): Live 96-pixel scrolling RSSI sparkline + Peak Hold for burst hunting.
 */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_subghz.h>
#include <furi_hal_speaker.h>
#include <furi_hal_rtc.h>
#include <datetime/datetime.h>
#include <lib/drivers/cc1101.h>
#include <gui/gui.h>
#include <input/input.h>
#include <storage/storage.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <stdio.h>
#include <string.h>

#define LOCATOR_HIST_LEN      96u
#define LOCATOR_STEP_HZ       50000u
#define LOCATOR_ACTIVE_THRESH -88.0f
#define LOCATOR_LOG_DIR       "/ext/scorpion_logs"
#define LOCATOR_LOG_FILE      "/ext/scorpion_logs/active_tx_list.csv"

/* 28 common Sub-GHz ISM, remote, pager, telemetry, LoRa & sensor frequencies (300..928 MHz) */
static const uint32_t kScanBands[] = {
    300000000u, 303875000u, 310000000u, 315000000u, 318000000u, 330000000u,
    345000000u, 390000000u, 418000000u, 433075000u, 433420000u, 433920000u,
    434420000u, 434775000u, 446006250u, 462562500u, 868100000u, 868350000u,
    868800000u, 868950000u, 869525000u, 902500000u, 906000000u, 910000000u,
    915000000u, 918000000u, 922000000u, 925000000u,
};
#define SCAN_BAND_CNT (sizeof(kScanBands) / sizeof(kScanBands[0]))
#define MAX_TX_HITS   SCAN_BAND_CNT

/* 17-point sweep lookup table (-56 deg .. +56 deg, radius=36) for integer M314 beam rendering */
static const int8_t kSweepDx[17] = {
    -30, -27, -23, -19, -15, -10, -5, 0, 5, 10, 15, 19, 23, 27, 30, 27, 23,
};
static const int8_t kSweepDy[17] = {
    -20, -24, -28, -31, -33, -35, -36, -36, -36, -35, -33, -31, -28, -24, -20, -24, -28,
};

typedef enum {
    LocatorViewRadar = 0,
    LocatorViewList = 1,
    LocatorViewGraph = 2,
} LocatorView;

typedef enum {
    AlertSoundVib = 0,
    AlertSoundOnly = 1,
    AlertVibOnly = 2,
    AlertMute = 3,
} AlertMode;

typedef struct {
    uint32_t freq_hz;
    float rssi_dbm;
    bool active;
} TxHit;

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;

    bool stealth_hud;
    LocatorView view;
    AlertMode alert_mode;
    bool scanning;
    uint8_t scan_progress;

    uint32_t locked_freq;
    float cur_rssi;
    float peak_rssi;
    int8_t history[LOCATOR_HIST_LEN];
    size_t hist_head;

    /* Ranked list of detected transmitting frequencies (strongest first) */
    TxHit hits[MAX_TX_HITS];
    size_t hit_count;
    size_t active_count;
    size_t list_cursor;

    /* M314 animation & Geiger timing state */
    uint8_t sweep_idx;
    int8_t sweep_dir;
    uint8_t ping_flash;
    uint32_t last_ping_tick;

    char status[32];
    bool running;
} TxLocatorApp;

/**
 * @brief Read Scorpion global Stealth Dark-HUD preference from SD card.
 */
static bool tx_locator_load_stealth(void) {
    bool stealth = false;
    Storage* storage = furi_record_open(RECORD_STORAGE);
    File* file = storage_file_alloc(storage);
    if(storage_file_open(file, "/ext/scorpion_settings.conf", FSAM_READ, FSOM_OPEN_EXISTING)) {
        char buf[128];
        size_t n = storage_file_read(file, buf, sizeof(buf) - 1u);
        buf[n] = '\0';
        storage_file_close(file);
        if(strstr(buf, "stealth_hud=1") != NULL) stealth = true;
    }
    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);
    return stealth;
}

/**
 * @brief Configure CC1101 receive channel bandwidth (58 kHz narrow vs 650 kHz wideband).
 */
static void tx_locator_set_bw(bool narrow_58khz) {
    furi_hal_subghz_idle();
    furi_hal_spi_acquire(&furi_hal_spi_bus_handle_subghz);
    cc1101_write_reg(
        &furi_hal_spi_bus_handle_subghz,
        CC1101_MDMCFG4,
        narrow_58khz ? 0b11110111 : 0b00010111);
    furi_hal_spi_release(&furi_hal_spi_bus_handle_subghz);
}

/**
 * @brief Initialize CC1101 strictly in passive receive-only RSSI monitoring mode.
 */
static void tx_locator_rf_init(void) {
    furi_hal_subghz_reset();
    furi_hal_spi_acquire(&furi_hal_spi_bus_handle_subghz);
    cc1101_flush_rx(&furi_hal_spi_bus_handle_subghz);
    cc1101_flush_tx(&furi_hal_spi_bus_handle_subghz);
    cc1101_write_reg(&furi_hal_spi_bus_handle_subghz, CC1101_MDMCFG3, 0b01111111);
    cc1101_write_reg(&furi_hal_spi_bus_handle_subghz, CC1101_AGCCTRL2, 0b00000111);
    cc1101_write_reg(&furi_hal_spi_bus_handle_subghz, CC1101_AGCCTRL1, 0b00001000);
    cc1101_write_reg(&furi_hal_spi_bus_handle_subghz, CC1101_AGCCTRL0, 0b00110000);
    furi_hal_spi_release(&furi_hal_spi_bus_handle_subghz);
    tx_locator_set_bw(true);
}

/**
 * @brief Tune CC1101 to a valid receive frequency in continuous RX mode.
 */
static void tx_locator_tune(uint32_t freq_hz) {
    if(!furi_hal_subghz_is_frequency_valid(freq_hz)) return;
    furi_hal_subghz_idle();
    furi_hal_subghz_set_frequency_and_path(freq_hz);
    furi_hal_subghz_rx();
}

/**
 * @brief Sample max RSSI across 2 quick reads to catch short intermittent RF bursts.
 */
static float tx_locator_sample_burst(uint32_t freq_hz) {
    if(!furi_hal_subghz_is_frequency_valid(freq_hz)) return -120.0f;
    furi_hal_subghz_idle();
    furi_hal_subghz_set_frequency_and_path(freq_hz);
    furi_hal_subghz_rx();
    furi_delay_ms(2u);
    float r1 = furi_hal_subghz_get_rssi();
    furi_delay_ms(2u);
    float r2 = furi_hal_subghz_get_rssi();
    return (r2 > r1) ? r2 : r1;
}

/**
 * @brief Full 28-band Active TX Scan + Fine 58 kHz peak lock on top 3 emitters.
 *
 * Populates app->hits[] sorted strongest -> weakest so the operator can inspect every
 * transmitting frequency & strength, then lock onto any emitter in M314 Homing Radar.
 */
static void tx_locator_scan_all(TxLocatorApp* app, bool jump_to_list) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->scanning = true;
    app->scan_progress = 0;
    app->status[0] = '\0';
    furi_mutex_release(app->mutex);
    view_port_update(app->view_port);

    /* Stage 1: Wideband 650 kHz sweep across all 28 Sub-GHz bands */
    tx_locator_set_bw(false);
    TxHit* tmp = calloc(MAX_TX_HITS, sizeof(TxHit));
    furi_check(tmp != NULL);

    size_t count = 0;
    for(size_t i = 0; i < SCAN_BAND_CNT; i++) {
        uint32_t f = kScanBands[i];
        float r = tx_locator_sample_burst(f);
        tmp[count].freq_hz = f;
        tmp[count].rssi_dbm = r;
        tmp[count].active = (r >= LOCATOR_ACTIVE_THRESH);
        count++;

        if((i & 3u) == 3u) {
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->scan_progress = (uint8_t)((i * 70u) / SCAN_BAND_CNT);
            furi_mutex_release(app->mutex);
            view_port_update(app->view_port);
        }
    }

    /* Sort strongest -> weakest (insertion sort, N=28 is ~400 ops) */
    for(size_t i = 1; i < count; i++) {
        TxHit key = tmp[i];
        size_t j = i;
        while(j > 0 && tmp[j - 1].rssi_dbm < key.rssi_dbm) {
            tmp[j] = tmp[j - 1];
            j--;
        }
        tmp[j] = key;
    }

    /* Stage 2: Fine 58 kHz narrowband peak lock (+/- 200 kHz, 20 kHz step) on top 3 bands */
    tx_locator_set_bw(true);
    size_t refine_n = (count < 3u) ? count : 3u;
    for(size_t k = 0; k < refine_n; k++) {
        if(!tmp[k].active && k > 0) break;
        uint32_t base_f = tmp[k].freq_hz;
        uint32_t best_f = base_f;
        float best_r = -127.0f;
        for(int32_t off = -200000; off <= 200000; off += 20000) {
            uint32_t f = (uint32_t)((int32_t)base_f + off);
            if(!furi_hal_subghz_is_frequency_valid(f)) continue;
            furi_hal_subghz_idle();
            furi_hal_subghz_set_frequency_and_path(f);
            furi_hal_subghz_rx();
            furi_delay_ms(2u);
            float r = furi_hal_subghz_get_rssi();
            if(r > best_r) {
                best_r = r;
                best_f = f;
            }
        }
        tmp[k].freq_hz = best_f;
        tmp[k].rssi_dbm = best_r;
        tmp[k].active = (best_r >= LOCATOR_ACTIVE_THRESH);

        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->scan_progress = (uint8_t)(70u + ((k + 1u) * 30u) / refine_n);
        furi_mutex_release(app->mutex);
        view_port_update(app->view_port);
    }

    /* Re-sort top 3 in case narrowband peak swapped order */
    for(size_t i = 1; i < count; i++) {
        TxHit key = tmp[i];
        size_t j = i;
        while(j > 0 && tmp[j - 1].rssi_dbm < key.rssi_dbm) {
            tmp[j] = tmp[j - 1];
            j--;
        }
        tmp[j] = key;
    }

    size_t active_n = 0;
    for(size_t i = 0; i < count; i++) {
        if(tmp[i].active) active_n++;
    }

    /* Keep all active transmitters, or top 8 ambient channels if room is quiet */
    size_t keep_n = (active_n > 0) ? active_n : 8u;
    if(keep_n > count) keep_n = count;

    uint32_t lock_f = tmp[0].freq_hz;
    float lock_r = tmp[0].rssi_dbm;
    tx_locator_tune(lock_f);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    memcpy(app->hits, tmp, keep_n * sizeof(TxHit));
    app->hit_count = keep_n;
    app->active_count = active_n;
    app->list_cursor = 0;
    app->locked_freq = lock_f;
    app->cur_rssi = lock_r;
    app->peak_rssi = lock_r;
    memset(app->history, -105, sizeof(app->history));
    app->hist_head = 0;
    app->scanning = false;
    if(jump_to_list) app->view = LocatorViewList;
    furi_mutex_release(app->mutex);

    free(tmp);
    notification_message(app->notifications, &sequence_single_vibro);
}

/**
 * @brief Export the ranked Active TX List to /ext/scorpion_logs/active_tx_list.csv.
 */
static void tx_locator_export_csv(TxLocatorApp* app) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    size_t n_hits = app->hit_count;
    if(n_hits == 0) {
        furi_mutex_release(app->mutex);
        return;
    }
    TxHit* snap = malloc(n_hits * sizeof(TxHit));
    if(snap) memcpy(snap, app->hits, n_hits * sizeof(TxHit));
    furi_mutex_release(app->mutex);

    if(!snap) return;

    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    Storage* storage = furi_record_open(RECORD_STORAGE);
    storage_simply_mkdir(storage, LOCATOR_LOG_DIR);
    File* file = storage_file_alloc(storage);

    bool existed = storage_file_exists(storage, LOCATOR_LOG_FILE);
    bool ok = false;
    if(storage_file_open(file, LOCATOR_LOG_FILE, FSAM_WRITE, FSOM_OPEN_APPEND)) {
        if(!existed) {
            const char* hdr = "Timestamp,Rank,Freq_MHz,RSSI_dBm,Status\n";
            storage_file_write(file, hdr, strlen(hdr));
        }
        ok = true;
        char row[96];
        for(size_t i = 0; i < n_hits; i++) {
            int n = snprintf(
                row,
                sizeof(row),
                "%04u-%02u-%02u %02u:%02u:%02u,%u,%lu.%02lu,%ld,%s\n",
                (unsigned)dt.year,
                (unsigned)dt.month,
                (unsigned)dt.day,
                (unsigned)dt.hour,
                (unsigned)dt.minute,
                (unsigned)dt.second,
                (unsigned)(i + 1u),
                (unsigned long)(snap[i].freq_hz / 1000000u),
                (unsigned long)((snap[i].freq_hz % 1000000u) / 10000u),
                (long)snap[i].rssi_dbm,
                snap[i].active ? "ACTIVE_TX" : "NOISE_FLOOR");
            if(n <= 0 || storage_file_write(file, row, (size_t)n) != (size_t)n) {
                ok = false;
                break;
            }
        }
        storage_file_close(file);
    }

    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);
    free(snap);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    snprintf(app->status, sizeof(app->status), "%s", ok ? "Saved active_tx_list!" : "SD Save Err");
    furi_mutex_release(app->mutex);

    if(ok) notification_message(app->notifications, &sequence_success);
}

/**
 * @brief Aliens M314 Motion-Tracker dual-tone rising sonar ping + optional haptic pulse.
 */
static void tx_locator_m314_ping(TxLocatorApp* app) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    AlertMode mode = app->alert_mode;
    float rssi = app->cur_rssi;
    LocatorView view = app->view;
    furi_mutex_release(app->mutex);

    /* Keep audio quiet while browsing the TX List table so scrolling stays crisp */
    if(view == LocatorViewList || mode == AlertMute || rssi < -84.0f) return;

    /* Map -84..-30 dBm -> 680ms..88ms ping interval & 760Hz..2150Hz rising M314 chirp */
    float norm = (rssi + 84.0f) / 54.0f;
    if(norm < 0.0f) norm = 0.0f;
    if(norm > 1.0f) norm = 1.0f;

    uint32_t period_ms = (uint32_t)(680.0f - norm * 592.0f);
    uint32_t now = furi_get_tick();
    if((now - app->last_ping_tick) >= furi_ms_to_ticks(period_ms)) {
        app->last_ping_tick = now;

        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->ping_flash = 3u;
        furi_mutex_release(app->mutex);

        if(mode == AlertSoundVib || mode == AlertSoundOnly) {
            if(furi_hal_speaker_acquire(20u)) {
                float tone1 = 760.0f + norm * 1150.0f;
                float tone2 = tone1 * 1.26f;
                if(tone2 > 2600.0f) tone2 = 2600.0f;
                furi_hal_speaker_start(tone1, 0.55f);
                furi_delay_ms(10u);
                furi_hal_speaker_start(tone2, 0.65f);
                furi_delay_ms(12u);
                furi_hal_speaker_stop();
                furi_hal_speaker_release();
            }
        }

        if(mode == AlertVibOnly || (mode == AlertSoundVib && rssi >= -58.0f)) {
            notification_message(app->notifications, &sequence_single_vibro);
        }
    }
}

/**
 * @brief Draw an integer-only upper semicircular M314 range arc centered at (cx, cy).
 */
static void tx_draw_m314_arc(Canvas* canvas, int32_t cx, int32_t cy, int32_t r) {
    int32_t x = r;
    int32_t y = 0;
    int32_t err = 1 - x;

    while(x >= y) {
        /* Dotted upper semicircle inside x=4..80, y=13..52 */
        if(((x + y) & 1) == 0) {
            if(cy - y >= 13) {
                if(cx + x <= 80) canvas_draw_dot(canvas, cx + x, cy - y);
                if(cx - x >= 4) canvas_draw_dot(canvas, cx - x, cy - y);
            }
            if(cy - x >= 13) {
                if(cx + y <= 80) canvas_draw_dot(canvas, cx + y, cy - x);
                if(cx - y >= 4) canvas_draw_dot(canvas, cx - y, cy - x);
            }
        }
        y++;
        if(err < 0) {
            err += 2 * y + 1;
        } else {
            x--;
            err += 2 * (y - x) + 1;
        }
    }
}

static const char* tx_alert_tag(AlertMode m) {
    switch(m) {
    case AlertSoundVib:
        return "S+V";
    case AlertSoundOnly:
        return "SND";
    case AlertVibOnly:
        return "VIB";
    default:
        return "MUT";
    }
}

static void tx_locator_draw_cb(Canvas* canvas, void* ctx) {
    TxLocatorApp* app = (TxLocatorApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    Color fg = app->stealth_hud ? ColorWhite : ColorBlack;
    Color bg = app->stealth_hud ? ColorBlack : ColorWhite;

    canvas_set_color(canvas, bg);
    canvas_draw_box(canvas, 0, 0, 128, 64);

    /* Top tactical header bar */
    canvas_set_color(canvas, fg);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, bg);
    canvas_set_font(canvas, FontSecondary);

    char hdr[32];
    if(app->view == LocatorViewList) {
        if(app->active_count > 0) {
            snprintf(hdr, sizeof(hdr), "ACTIVE TX: %u FOUND", (unsigned)app->active_count);
        } else {
            snprintf(hdr, sizeof(hdr), "RF SCAN: TOP %u CH", (unsigned)app->hit_count);
        }
    } else if(app->view == LocatorViewGraph) {
        snprintf(hdr, sizeof(hdr), "M314 GRAPH [%s]", tx_alert_tag(app->alert_mode));
    } else {
        snprintf(hdr, sizeof(hdr), "M314 TRACKER [%s]", tx_alert_tag(app->alert_mode));
    }
    canvas_draw_str(canvas, 3, 9, hdr);

    canvas_set_color(canvas, fg);

    if(app->scanning) {
        canvas_draw_frame(canvas, 6, 17, 116, 33);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 14, 30, "SCANNING 28 CH");
        canvas_set_font(canvas, FontSecondary);
        canvas_draw_frame(canvas, 14, 36, 100, 8);
        size_t fill_w = (size_t)((app->scan_progress * 96u) / 100u);
        if(fill_w > 96u) fill_w = 96u;
        if(fill_w > 0) canvas_draw_box(canvas, 16, 38, fill_w, 4);
    } else if(app->view == LocatorViewRadar) {
        /* === ALIENS M314 SEMICIRCULAR MOTION TRACKER SCOPE (x=2..82, y=13..53) === */
        const int32_t cx = 42;
        const int32_t cy = 51;

        /* Outer scope frame & M314 120-degree cone lines */
        canvas_draw_frame(canvas, 2, 13, 80, 40);
        canvas_draw_line(canvas, cx, cy, cx - 30, cy - 20);
        canvas_draw_line(canvas, cx, cy, cx + 30, cy - 20);
        canvas_draw_line(canvas, cx, cy, cx, cy - 36);

        /* Concentric M314 range arcs */
        tx_draw_m314_arc(canvas, cx, cy, 12);
        tx_draw_m314_arc(canvas, cx, cy, 24);
        tx_draw_m314_arc(canvas, cx, cy, 35);

        /* Sweeping M314 radar beam */
        int32_t sx = cx + kSweepDx[app->sweep_idx];
        int32_t sy = cy + kSweepDy[app->sweep_idx];
        canvas_draw_line(canvas, cx, cy, sx, sy);

        /* Origin operator triangle */
        canvas_draw_disc(canvas, cx, cy - 1, 2);

        /* Target contact blip: closer to origin as RSSI climbs from -92 -> -30 dBm */
        if(app->cur_rssi >= -92.0f) {
            float norm = (app->cur_rssi + 92.0f) / 62.0f;
            if(norm < 0.0f) norm = 0.0f;
            if(norm > 1.0f) norm = 1.0f;
            int32_t dist_px = (int32_t)(34.0f - norm * 29.0f);
            if(dist_px < 4) dist_px = 4;

            /* Subtle lateral wobble when far; locks dead-center when close */
            int32_t wobble_max = (int32_t)((1.0f - norm) * 8.0f);
            int32_t wobble = ((int32_t)app->sweep_idx - 8) * wobble_max / 8;
            int32_t bx = cx + wobble;
            int32_t by = cy - dist_px;
            if(by < 16) by = 16;

            /* Solid contact blip + bezel-clamped expanding sonar shockwave ring */
            canvas_draw_disc(canvas, bx, by, (norm > 0.65f) ? 3 : 2);
            if(app->ping_flash > 0) {
                int32_t rr = 3 + (int32_t)(4u - app->ping_flash) * 2;
                int32_t max_top = by - 14;
                int32_t max_bot = 51 - by;
                if(rr > max_top) rr = max_top;
                if(rr > max_bot) rr = max_bot;
                if(rr >= 3) canvas_draw_circle(canvas, bx, by, rr);
            }
        }

        /* === RIGHT TACTICAL TELEMETRY COLUMN (x=85..126) === */
        char tbuf[16];
        snprintf(
            tbuf,
            sizeof(tbuf),
            "%lu.%02luM",
            (unsigned long)(app->locked_freq / 1000000u),
            (unsigned long)((app->locked_freq % 1000000u) / 10000u));
        canvas_draw_str(canvas, 85, 21, tbuf);

        snprintf(tbuf, sizeof(tbuf), "%ddBm", (int)app->cur_rssi);
        canvas_draw_str(canvas, 85, 30, tbuf);

        snprintf(tbuf, sizeof(tbuf), "PK:%d", (int)app->peak_rssi);
        canvas_draw_str(canvas, 85, 39, tbuf);

        /* Relative M314 distance index (0.2m .. 25.0m) */
        int32_t dm10 = 250;
        if(app->cur_rssi >= -92.0f) {
            float norm = (app->cur_rssi + 92.0f) / 62.0f;
            if(norm > 1.0f) norm = 1.0f;
            /* Exponential feel: far=20.0m, mid=4.0m, hot=0.3m */
            float m = 20.0f * (1.0f - norm) * (1.0f - norm) + 0.2f;
            dm10 = (int32_t)(m * 10.0f);
        }
        if(app->cur_rssi < -92.0f) {
            snprintf(tbuf, sizeof(tbuf), "NO SIG");
            canvas_draw_str(canvas, 85, 50, tbuf);
        } else if(dm10 <= 12) {
            canvas_draw_box(canvas, 84, 42, 43, 10);
            canvas_set_color(canvas, bg);
            snprintf(tbuf, sizeof(tbuf), "%ld.%ldm!", (long)(dm10 / 10), (long)(dm10 % 10));
            canvas_draw_str(canvas, 87, 50, tbuf);
            canvas_set_color(canvas, fg);
        } else {
            snprintf(tbuf, sizeof(tbuf), "%ld.%ldm", (long)(dm10 / 10), (long)(dm10 % 10));
            canvas_draw_str(canvas, 85, 50, tbuf);
        }
    } else if(app->view == LocatorViewList) {
        /* === RANKED ACTIVE TRANSMITTING FREQUENCIES LIST (4 visible rows) === */
        if(app->hit_count == 0) {
            canvas_draw_str(canvas, 10, 34, "Press [OK] to Scan RF");
        } else {
            size_t start = (app->list_cursor >= 4u) ? (app->list_cursor - 3u) : 0u;
            for(size_t r = 0; r < 4u && (start + r) < app->hit_count; r++) {
                size_t idx = start + r;
                int32_t y = (int32_t)(22 + r * 10);
                bool sel = (idx == app->list_cursor);
                if(sel) {
                    canvas_set_color(canvas, fg);
                    canvas_draw_box(canvas, 0, y - 8, 128, 10);
                    canvas_set_color(canvas, bg);
                } else {
                    canvas_set_color(canvas, fg);
                }

                const TxHit* h = &app->hits[idx];
                char row[24];
                snprintf(
                    row,
                    sizeof(row),
                    "%u %lu.%02luM %ddB",
                    (unsigned)(idx + 1u),
                    (unsigned long)(h->freq_hz / 1000000u),
                    (unsigned long)((h->freq_hz % 1000000u) / 10000u),
                    (int)h->rssi_dbm);
                canvas_draw_str(canvas, 2, y, row);

                /* Mini horizontal strength meter bar on right (x=94..125) */
                canvas_draw_frame(canvas, 94, y - 6, 32, 6);
                int32_t s = (int32_t)h->rssi_dbm + 100;
                if(s < 0) s = 0;
                if(s > 70) s = 70;
                size_t bw = (size_t)((s * 28) / 70);
                if(bw > 0) canvas_draw_box(canvas, 96, y - 4, bw, 2);
            }
            canvas_set_color(canvas, fg);
        }
    } else {
        /* === LIVE 96-PX SCROLLING RSSI SPARKLINE GRAPH === */
        char line[40];
        snprintf(
            line,
            sizeof(line),
            "%lu.%02luM %ddB P:%d",
            (unsigned long)(app->locked_freq / 1000000u),
            (unsigned long)((app->locked_freq % 1000000u) / 10000u),
            (int)app->cur_rssi,
            (int)app->peak_rssi);
        canvas_draw_str(canvas, 2, 21, line);

        canvas_draw_frame(canvas, 1, 23, 98, 29);
        for(size_t i = 0; i < LOCATOR_HIST_LEN; i++) {
            size_t idx = (app->hist_head + i) % LOCATOR_HIST_LEN;
            int32_t v = (int32_t)app->history[idx] + 105;
            if(v < 0) v = 0;
            if(v > 75) v = 75;
            int32_t h = (v * 25) / 75;
            if(h > 0) {
                canvas_draw_line(canvas, (int32_t)(2 + i), 50, (int32_t)(2 + i), 50 - h);
            }
        }

        canvas_draw_frame(canvas, 103, 23, 23, 29);
        int32_t prox = (int32_t)app->cur_rssi + 100;
        if(prox < 0) prox = 0;
        if(prox > 70) prox = 70;
        int32_t ph = (prox * 25) / 70;
        if(ph > 0) canvas_draw_box(canvas, 105, 50 - ph, 19, (size_t)ph);
    }

    /* Footer key hint bar */
    canvas_set_color(canvas, fg);
    canvas_draw_line(canvas, 0, 54, 128, 54);
    if(app->status[0]) {
        canvas_draw_str(canvas, 2, 63, app->status);
    } else if(app->view == LocatorViewList) {
        canvas_draw_str(canvas, 2, 63, "[OK]Lock [H-OK]Scn [L]");
    } else if(app->view == LocatorViewGraph) {
        canvas_draw_str(canvas, 2, 63, "[OK]Scan [D]Rdr [H-D]0");
    } else {
        canvas_draw_str(canvas, 2, 63, "[OK]Scan [U]Snd [D]Lst");
    }

    furi_mutex_release(app->mutex);
}

static void tx_locator_input_cb(InputEvent* ev, void* ctx) {
    TxLocatorApp* app = (TxLocatorApp*)ctx;
    furi_message_queue_put(app->queue, ev, FuriWaitForever);
}

int32_t tx_locator_app(void* p) {
    UNUSED(p);

    TxLocatorApp* app = malloc(sizeof(TxLocatorApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(TxLocatorApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->stealth_hud = tx_locator_load_stealth();
    app->view = LocatorViewRadar;
    app->alert_mode = AlertSoundVib;
    app->locked_freq = 433920000u;
    app->cur_rssi = -105.0f;
    app->peak_rssi = -105.0f;
    app->sweep_dir = 1;
    memset(app->history, -105, sizeof(app->history));
    app->running = true;

    tx_locator_rf_init();

    view_port_draw_callback_set(app->view_port, tx_locator_draw_cb, app);
    view_port_input_callback_set(app->view_port, tx_locator_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    /* Initial startup scan populates the Active TX list immediately & locks strongest emitter */
    tx_locator_scan_all(app, false);

    InputEvent ev;
    while(app->running) {
        if(furi_message_queue_get(app->queue, &ev, 55) == FuriStatusOk) {
            if(ev.type == InputTypeShort || ev.type == InputTypeRepeat || ev.type == InputTypeLong) {
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                LocatorView cur_view = app->view;
                app->status[0] = '\0';
                furi_mutex_release(app->mutex);

                if(ev.key == InputKeyBack && ev.type == InputTypeShort) {
                    app->running = false;
                } else if(cur_view == LocatorViewList) {
                    if(ev.key == InputKeyUp && (ev.type == InputTypeShort || ev.type == InputTypeRepeat)) {
                        furi_mutex_acquire(app->mutex, FuriWaitForever);
                        if(app->hit_count > 0) {
                            app->list_cursor =
                                (app->list_cursor + app->hit_count - 1u) % app->hit_count;
                        }
                        furi_mutex_release(app->mutex);
                    } else if(ev.key == InputKeyDown && (ev.type == InputTypeShort || ev.type == InputTypeRepeat)) {
                        furi_mutex_acquire(app->mutex, FuriWaitForever);
                        if(app->hit_count > 0) {
                            app->list_cursor = (app->list_cursor + 1u) % app->hit_count;
                        }
                        furi_mutex_release(app->mutex);
                    } else if(ev.key == InputKeyUp && ev.type == InputTypeLong) {
                        tx_locator_export_csv(app);
                    } else if(ev.key == InputKeyOk && ev.type == InputTypeShort) {
                        uint32_t chosen_f = 0;
                        furi_mutex_acquire(app->mutex, FuriWaitForever);
                        if(app->hit_count > 0 && app->list_cursor < app->hit_count) {
                            chosen_f = app->hits[app->list_cursor].freq_hz;
                        }
                        furi_mutex_release(app->mutex);
                        if(chosen_f > 0) {
                            tx_locator_set_bw(true);
                            tx_locator_tune(chosen_f);
                            furi_mutex_acquire(app->mutex, FuriWaitForever);
                            app->locked_freq = chosen_f;
                            app->peak_rssi = -105.0f;
                            memset(app->history, -105, sizeof(app->history));
                            app->hist_head = 0;
                            app->view = LocatorViewRadar;
                            furi_mutex_release(app->mutex);
                            notification_message(app->notifications, &sequence_single_vibro);
                        }
                    } else if(ev.key == InputKeyOk && ev.type == InputTypeLong) {
                        tx_locator_scan_all(app, true);
                    } else if(ev.key == InputKeyLeft && ev.type == InputTypeShort) {
                        furi_mutex_acquire(app->mutex, FuriWaitForever);
                        app->view = LocatorViewRadar;
                        furi_mutex_release(app->mutex);
                    } else if(ev.key == InputKeyRight && ev.type == InputTypeShort) {
                        furi_mutex_acquire(app->mutex, FuriWaitForever);
                        app->view = LocatorViewGraph;
                        furi_mutex_release(app->mutex);
                    }
                } else {
                    /* Radar & Graph controls */
                    if(ev.key == InputKeyOk && ev.type == InputTypeShort) {
                        tx_locator_scan_all(app, true);
                    } else if(ev.key == InputKeyUp && ev.type == InputTypeShort) {
                        furi_mutex_acquire(app->mutex, FuriWaitForever);
                        app->alert_mode = (AlertMode)((app->alert_mode + 1u) % 4u);
                        furi_mutex_release(app->mutex);
                    } else if(ev.key == InputKeyDown && ev.type == InputTypeShort) {
                        furi_mutex_acquire(app->mutex, FuriWaitForever);
                        app->view = (LocatorView)((app->view + 1u) % 3u);
                        furi_mutex_release(app->mutex);
                    } else if(ev.key == InputKeyDown && ev.type == InputTypeLong) {
                        furi_mutex_acquire(app->mutex, FuriWaitForever);
                        app->peak_rssi = app->cur_rssi;
                        snprintf(app->status, sizeof(app->status), "Peak Reset!");
                        furi_mutex_release(app->mutex);
                    } else if((ev.key == InputKeyLeft || ev.key == InputKeyRight) &&
                              (ev.type == InputTypeShort || ev.type == InputTypeRepeat)) {
                        uint32_t next_f = app->locked_freq;
                        if(ev.key == InputKeyRight) next_f += LOCATOR_STEP_HZ;
                        else if(next_f > LOCATOR_STEP_HZ) next_f -= LOCATOR_STEP_HZ;
                        if(furi_hal_subghz_is_frequency_valid(next_f)) {
                            tx_locator_tune(next_f);
                            furi_mutex_acquire(app->mutex, FuriWaitForever);
                            app->locked_freq = next_f;
                            app->peak_rssi = -105.0f;
                            furi_mutex_release(app->mutex);
                        }
                    }
                }
            }
        }

        if(app->running) {
            float r = furi_hal_subghz_get_rssi();
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->cur_rssi = r;
            if(r > app->peak_rssi) app->peak_rssi = r;
            int32_t ri = (int32_t)r;
            if(ri < -120) ri = -120;
            if(ri > 0) ri = 0;
            app->history[app->hist_head] = (int8_t)ri;
            app->hist_head = (app->hist_head + 1u) % LOCATOR_HIST_LEN;

            /* Advance M314 semicircular sweep beam smoothly back and forth */
            int32_t next_sw = (int32_t)app->sweep_idx + app->sweep_dir;
            if(next_sw >= 14) {
                next_sw = 14;
                app->sweep_dir = -1;
            } else if(next_sw <= 0) {
                next_sw = 0;
                app->sweep_dir = 1;
            }
            app->sweep_idx = (uint8_t)next_sw;
            if(app->ping_flash > 0) app->ping_flash--;
            furi_mutex_release(app->mutex);

            tx_locator_m314_ping(app);
            view_port_update(app->view_port);
        }
    }

    furi_hal_subghz_idle();
    furi_hal_subghz_set_path(FuriHalSubGhzPathIsolate);
    furi_hal_subghz_sleep();

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
