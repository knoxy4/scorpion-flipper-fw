/**
 * @file bug_hunter.c
 * @brief Scorpion Firmware v3.1 by KNX - Passive Baseline-Subtracting RF Bug Hunter (TSCM).
 *
 * Strictly receive-only (ZERO TX) counter-surveillance anomaly detector using CC1101:
 *  - Sweeps 16 key Sub-GHz ISM / telemetry channels across 300..928 MHz.
 *  - [OK] captures a fresh Room RF Baseline noise floor per channel so normal ambient noise
 *    is subtracted out.
 *  - Continuously highlights NEW / SPIKING emitters (+8 dB above baseline) on a 16-bar live
 *    spectrum display, pings an optional Geiger proximity tone as signal delta climbs, and
 *    exports anomalies to /ext/scorpion_logs/bug_hunter.csv via [DOWN].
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

#define BUG_HUNTER_CH_COUNT  16u
#define BUG_HUNTER_ALERT_DB  8.0f
#define BUG_HUNTER_LOG_DIR   "/ext/scorpion_logs"
#define BUG_HUNTER_LOG_FILE  "/ext/scorpion_logs/bug_hunter.csv"

static const uint32_t kHuntFreqs[BUG_HUNTER_CH_COUNT] = {
    300000000u,
    315000000u,
    318000000u,
    390000000u,
    418000000u,
    433420000u,
    433920000u,
    434420000u,
    434775000u,
    462562500u,
    868350000u,
    868800000u,
    902500000u,
    915000000u,
    920000000u,
    925000000u,
};

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;

    bool stealth_hud;
    bool audio_on;
    bool baseline_ready;

    float baseline_dbm[BUG_HUNTER_CH_COUNT];
    float live_dbm[BUG_HUNTER_CH_COUNT];

    size_t peak_idx;
    float peak_dbm;
    float peak_delta;
    uint32_t last_click_tick;

    char status[32];
    bool running;
} BugHunterApp;

static bool bug_hunter_load_stealth(void) {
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
 * @brief Initialize CC1101 in 650 kHz wideband receive-only mode for fast RSSI sweeping.
 */
static void bug_hunter_rf_init(void) {
    furi_hal_subghz_reset();
    furi_hal_spi_acquire(&furi_hal_spi_bus_handle_subghz);
    cc1101_flush_rx(&furi_hal_spi_bus_handle_subghz);
    cc1101_flush_tx(&furi_hal_spi_bus_handle_subghz);
    cc1101_write_reg(&furi_hal_spi_bus_handle_subghz, CC1101_MDMCFG4, 0b00010111); /* 650 kHz BW */
    cc1101_write_reg(&furi_hal_spi_bus_handle_subghz, CC1101_MDMCFG3, 0b01111111);
    cc1101_write_reg(&furi_hal_spi_bus_handle_subghz, CC1101_AGCCTRL2, 0b00000111);
    cc1101_write_reg(&furi_hal_spi_bus_handle_subghz, CC1101_AGCCTRL1, 0b00001000);
    cc1101_write_reg(&furi_hal_spi_bus_handle_subghz, CC1101_AGCCTRL0, 0b00110000);
    furi_hal_spi_release(&furi_hal_spi_bus_handle_subghz);
    furi_hal_subghz_set_path(FuriHalSubGhzPathIsolate);
}

/**
 * @brief Sample live CC1101 RSSI in dBm on a single frequency (100% passive RX).
 */
static float bug_hunter_sample_freq(uint32_t freq_hz) {
    if(!furi_hal_subghz_is_frequency_valid(freq_hz)) return -115.0f;

    furi_hal_subghz_set_frequency_and_path(freq_hz);
    furi_hal_subghz_rx();
    furi_delay_ms(2u);
    float rssi = furi_hal_subghz_get_rssi();
    furi_hal_subghz_idle();
    return rssi;
}

/**
 * @brief Sweep all 16 channels once, updating live_dbm and peak anomaly delta.
 */
static void bug_hunter_sweep(BugHunterApp* app, bool capture_baseline) {
    float sampled[BUG_HUNTER_CH_COUNT];
    for(size_t i = 0; i < BUG_HUNTER_CH_COUNT; i++) {
        sampled[i] = bug_hunter_sample_freq(kHuntFreqs[i]);
    }

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    if(capture_baseline || !app->baseline_ready) {
        memcpy(app->baseline_dbm, sampled, sizeof(sampled));
        app->baseline_ready = true;
    }
    memcpy(app->live_dbm, sampled, sizeof(sampled));

    size_t best_i = 0;
    float best_delta = -100.0f;
    for(size_t i = 0; i < BUG_HUNTER_CH_COUNT; i++) {
        float delta = app->live_dbm[i] - app->baseline_dbm[i];
        if(delta > best_delta) {
            best_delta = delta;
            best_i = i;
        }
    }
    app->peak_idx = best_i;
    app->peak_dbm = app->live_dbm[best_i];
    app->peak_delta = best_delta;
    if(capture_baseline) {
        snprintf(app->status, sizeof(app->status), "Room Baseline Locked!");
    }
    furi_mutex_release(app->mutex);
}

/**
 * @brief Emit a short Geiger proximity click scaled to anomaly strength above baseline.
 */
static void bug_hunter_geiger_ping(BugHunterApp* app) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    bool audio = app->audio_on;
    float delta = app->peak_delta;
    furi_mutex_release(app->mutex);

    if(!audio || delta < BUG_HUNTER_ALERT_DB) return;

    uint32_t interval_ms = 500u;
    if(delta > 30.0f) interval_ms = 90u;
    else if(delta > 20.0f) interval_ms = 170u;
    else if(delta > 12.0f) interval_ms = 300u;

    uint32_t now = furi_get_tick();
    if((now - app->last_click_tick) >= furi_ms_to_ticks(interval_ms)) {
        app->last_click_tick = now;
        if(furi_hal_speaker_acquire(20u)) {
            float tone = 800.0f + (delta * 35.0f);
            if(tone > 2400.0f) tone = 2400.0f;
            furi_hal_speaker_start(tone, 0.6f);
            furi_delay_ms(18u);
            furi_hal_speaker_stop();
            furi_hal_speaker_release();
        }
    }
}

/**
 * @brief Save the current top anomaly reading to /ext/scorpion_logs/bug_hunter.csv.
 */
static void bug_hunter_save_csv(BugHunterApp* app) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    uint32_t freq = kHuntFreqs[app->peak_idx];
    int32_t live_i = (int32_t)app->peak_dbm;
    int32_t delta_i = (int32_t)app->peak_delta;
    furi_mutex_release(app->mutex);

    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    Storage* storage = furi_record_open(RECORD_STORAGE);
    storage_simply_mkdir(storage, BUG_HUNTER_LOG_DIR);
    File* file = storage_file_alloc(storage);

    bool existed = storage_file_exists(storage, BUG_HUNTER_LOG_FILE);
    bool ok = false;
    if(storage_file_open(file, BUG_HUNTER_LOG_FILE, FSAM_WRITE, FSOM_OPEN_APPEND)) {
        if(!existed) {
            const char* hdr = "Timestamp,Freq_MHz,Live_dBm,Delta_dB,Status\n";
            storage_file_write(file, hdr, strlen(hdr));
        }
        char row[128];
        int n = snprintf(
            row,
            sizeof(row),
            "%04u-%02u-%02u %02u:%02u:%02u,%lu.%02lu,%ld,%+ld,%s\n",
            (unsigned)dt.year,
            (unsigned)dt.month,
            (unsigned)dt.day,
            (unsigned)dt.hour,
            (unsigned)dt.minute,
            (unsigned)dt.second,
            (unsigned long)(freq / 1000000u),
            (unsigned long)((freq % 1000000u) / 10000u),
            (long)live_i,
            (long)delta_i,
            (delta_i >= (int32_t)BUG_HUNTER_ALERT_DB) ? "ANOMALY" : "AMBIENT");
        if(n > 0) ok = (storage_file_write(file, row, (size_t)n) == (size_t)n);
        storage_file_close(file);
    }

    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    snprintf(app->status, sizeof(app->status), "%s", ok ? "Logged bug_hunter.csv!" : "SD Save Failed");
    furi_mutex_release(app->mutex);

    if(ok) notification_message(app->notifications, &sequence_success);
}

static void bug_hunter_draw_cb(Canvas* canvas, void* ctx) {
    BugHunterApp* app = (BugHunterApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    Color fg = app->stealth_hud ? ColorWhite : ColorBlack;
    Color bg = app->stealth_hud ? ColorBlack : ColorWhite;

    canvas_set_color(canvas, bg);
    canvas_draw_box(canvas, 0, 0, 128, 64);

    canvas_set_color(canvas, fg);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, bg);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(
        canvas,
        3,
        9,
        app->audio_on ? "SCORPION: BUG HUNT [SND]" : "SCORPION: BUG HUNT [MUT]");

    canvas_set_color(canvas, fg);

    uint32_t freq = kHuntFreqs[app->peak_idx];
    bool alert = (app->peak_delta >= BUG_HUNTER_ALERT_DB);

    char line[40];
    snprintf(
        line,
        sizeof(line),
        "%s %lu.%02luM %+ddB",
        alert ? "SPIKE!" : "Clear ",
        (unsigned long)(freq / 1000000u),
        (unsigned long)((freq % 1000000u) / 10000u),
        (int)app->peak_delta);
    canvas_draw_str(canvas, 2, 21, line);

    /* 16-Channel Live Anomaly Spectrum (y=24..51, height=27px) */
    canvas_draw_frame(canvas, 1, 23, 126, 29);
    for(size_t i = 0; i < BUG_HUNTER_CH_COUNT; i++) {
        float d = app->live_dbm[i] - app->baseline_dbm[i];
        int32_t h = 2;
        if(d > 0.0f) h = 2 + (int32_t)(d * 0.75f);
        if(h > 25) h = 25;
        int32_t x = (int32_t)(4 + i * 7 + (i / 4) * 2);
        if(d >= BUG_HUNTER_ALERT_DB) {
            canvas_draw_box(canvas, x, 50 - h, 5, (size_t)h);
        } else {
            canvas_draw_frame(canvas, x, 50 - h, 5, (size_t)h);
        }
    }

    canvas_draw_line(canvas, 0, 54, 128, 54);
    canvas_draw_str(
        canvas,
        2,
        63,
        app->status[0] ? app->status : "[OK]Zero [U]Snd [D]CSV");

    furi_mutex_release(app->mutex);
}

static void bug_hunter_input_cb(InputEvent* ev, void* ctx) {
    BugHunterApp* app = (BugHunterApp*)ctx;
    furi_message_queue_put(app->queue, ev, FuriWaitForever);
}

int32_t bug_hunter_app(void* p) {
    UNUSED(p);

    BugHunterApp* app = malloc(sizeof(BugHunterApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(BugHunterApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->stealth_hud = bug_hunter_load_stealth();
    app->audio_on = true;
    app->running = true;

    bug_hunter_rf_init();
    bug_hunter_sweep(app, true);

    view_port_draw_callback_set(app->view_port, bug_hunter_draw_cb, app);
    view_port_input_callback_set(app->view_port, bug_hunter_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent ev;
    while(app->running) {
        if(furi_message_queue_get(app->queue, &ev, 40) == FuriStatusOk) {
            if(ev.type == InputTypeShort) {
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->status[0] = '\0';
                furi_mutex_release(app->mutex);

                if(ev.key == InputKeyBack) {
                    app->running = false;
                } else if(ev.key == InputKeyOk) {
                    bug_hunter_sweep(app, true);
                } else if(ev.key == InputKeyUp) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->audio_on = !app->audio_on;
                    furi_mutex_release(app->mutex);
                } else if(ev.key == InputKeyDown) {
                    bug_hunter_save_csv(app);
                }
            }
        }

        if(app->running) {
            bug_hunter_sweep(app, false);
            bug_hunter_geiger_ping(app);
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
