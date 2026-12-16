/**
 * @file power_telemetry.c
 * @brief Scorpion Firmware v3.0 by KNX - Deep Battery & USB Power Telemetry Monitor.
 *
 * Displays live hardware fuel-gauge and charger IC metrics at 2 Hz:
 *  - Charge percentage with live bar gauge & charging state
 *  - Battery voltage (mV), instantaneous current (+/- mA), temperature (C)
 *  - Battery health (%), remaining / full capacity (mAh), and USB VBUS voltage (mV)
 *  - Supports Scorpion Stealth Dark-HUD (auto-loaded from /ext/scorpion_settings.conf or [OK])
 */

#include <furi.h>
#include <furi_hal_power.h>
#include <gui/gui.h>
#include <input/input.h>
#include <storage/storage.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* queue;
    ViewPort* view_port;
    Gui* gui;

    bool stealth_hud;
    uint8_t charge_pct;
    uint8_t health_pct;
    bool charging;
    int32_t batt_mv;
    int32_t batt_ma;
    int32_t temp_c10; /**< Temperature in tenths of a degree C */
    int32_t vbus_mv;
    uint32_t cap_rem;
    uint32_t cap_full;

    bool running;
} PowerTelemetryApp;

static bool power_load_stealth_pref(void) {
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

static void power_telemetry_sample(PowerTelemetryApp* app) {
    uint8_t pct = furi_hal_power_get_pct();
    uint8_t hp = furi_hal_power_get_bat_health_pct();
    bool chg = furi_hal_power_is_charging();
    int32_t mv = (int32_t)(furi_hal_power_get_battery_voltage(FuriHalPowerICFuelGauge) * 1000.0f);
    int32_t ma = (int32_t)(furi_hal_power_get_battery_current(FuriHalPowerICFuelGauge) * 1000.0f);
    int32_t tc10 =
        (int32_t)(furi_hal_power_get_battery_temperature(FuriHalPowerICFuelGauge) * 10.0f);
    int32_t vbus = (int32_t)(furi_hal_power_get_usb_voltage() * 1000.0f);
    uint32_t rem = furi_hal_power_get_battery_remaining_capacity();
    uint32_t full = furi_hal_power_get_battery_full_capacity();

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->charge_pct = pct;
    app->health_pct = hp;
    app->charging = chg;
    app->batt_mv = mv;
    app->batt_ma = ma;
    app->temp_c10 = tc10;
    app->vbus_mv = vbus;
    app->cap_rem = rem;
    app->cap_full = full;
    furi_mutex_release(app->mutex);
}

static void power_telemetry_draw_cb(Canvas* canvas, void* ctx) {
    PowerTelemetryApp* app = (PowerTelemetryApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    Color fg = app->stealth_hud ? ColorWhite : ColorBlack;
    Color bg = app->stealth_hud ? ColorBlack : ColorWhite;

    canvas_set_color(canvas, bg);
    canvas_draw_box(canvas, 0, 0, 128, 64);

    canvas_set_color(canvas, fg);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, bg);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 3, 9, "SCORPION: POWER LAB");

    canvas_set_color(canvas, fg);

    /* Charge bar + percentage */
    char line[40];
    snprintf(
        line,
        sizeof(line),
        "BAT:%u%% %s",
        (unsigned)app->charge_pct,
        app->charging ? "[CHG]" : "[BAT]");
    canvas_draw_str(canvas, 2, 22, line);

    canvas_draw_frame(canvas, 68, 15, 58, 7);
    int32_t fill_w = (int32_t)((app->charge_pct * 54u) / 100u);
    if(fill_w > 54) fill_w = 54;
    if(fill_w > 0) canvas_draw_box(canvas, 70, 17, (size_t)fill_w, 3);

    canvas_draw_line(canvas, 0, 24, 128, 24);

    snprintf(
        line,
        sizeof(line),
        "V:%ldmV  I:%+ldmA",
        (long)app->batt_mv,
        (long)app->batt_ma);
    canvas_draw_str(canvas, 2, 33, line);

    int32_t t_whole = app->temp_c10 / 10;
    int32_t t_frac = app->temp_c10 % 10;
    if(t_frac < 0) t_frac = -t_frac;
    snprintf(
        line,
        sizeof(line),
        "T:%ld.%ldC  HP:%u%%",
        (long)t_whole,
        (long)t_frac,
        (unsigned)app->health_pct);
    canvas_draw_str(canvas, 2, 42, line);

    snprintf(
        line,
        sizeof(line),
        "%lu/%lumAh USB:%ldmV",
        (unsigned long)app->cap_rem,
        (unsigned long)app->cap_full,
        (long)app->vbus_mv);
    canvas_draw_str(canvas, 2, 51, line);

    canvas_draw_line(canvas, 0, 54, 128, 54);
    canvas_draw_str(canvas, 2, 63, "[OK] Stealth HUD  [B]Exit");

    furi_mutex_release(app->mutex);
}

static void power_telemetry_input_cb(InputEvent* ev, void* ctx) {
    PowerTelemetryApp* app = (PowerTelemetryApp*)ctx;
    furi_message_queue_put(app->queue, ev, FuriWaitForever);
}

int32_t power_telemetry_app(void* p) {
    UNUSED(p);

    PowerTelemetryApp* app = malloc(sizeof(PowerTelemetryApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(PowerTelemetryApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->stealth_hud = power_load_stealth_pref();
    app->running = true;

    power_telemetry_sample(app);

    view_port_draw_callback_set(app->view_port, power_telemetry_draw_cb, app);
    view_port_input_callback_set(app->view_port, power_telemetry_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent ev;
    while(app->running) {
        if(furi_message_queue_get(app->queue, &ev, 500) == FuriStatusOk) {
            if(ev.type == InputTypeShort) {
                if(ev.key == InputKeyBack) {
                    app->running = false;
                } else if(ev.key == InputKeyOk) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->stealth_hud = !app->stealth_hud;
                    furi_mutex_release(app->mutex);
                }
            }
        }
        power_telemetry_sample(app);
        view_port_update(app->view_port);
    }

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
