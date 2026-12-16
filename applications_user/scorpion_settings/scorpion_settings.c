/**
 * @file scorpion_settings.c
 * @brief Scorpion Firmware v3.0 by KNX - On-Device Scorpion Control & Settings App.
 *
 * Persists user preferences cleanly to /ext/scorpion_settings.conf:
 *  - Stealth Dark-HUD Theme (inverted high-contrast black background / orange foreground)
 *  - Tactile Vibro Feedback (ON / OFF)
 *  - Desktop [LEFT] Quick-Launch App
 *  - Desktop [HOLD LEFT] Quick-Launch App
 *  - Desktop [HOLD RIGHT] Quick-Launch App
 */

#include <furi.h>
#include <gui/gui.h>
#include <input/input.h>
#include <storage/storage.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <stdio.h>
#include <string.h>

#define SCORPION_CFG_PATH "/ext/scorpion_settings.conf"
#define SETTINGS_ROWS     5u

typedef struct {
    const char* appid;
    const char* label;
} ShortcutChoice;

static const ShortcutChoice kShortcuts[] = {
    {"badge_auditor", "BadgeAud"},
    {"reader_audit", "ReaderAud"},
    {"tx_locator", "M314 Hunt"},
    {"bug_hunter", "Bug Hunt"},
    {"badge_deck", "BadgeDeck"},
    {"tag_emv_view", "Tag & EMV"},
    {"ir_decoder", "IR Decode"},
    {"power_telemetry", "PowerLab"},
    {"scorpion_wedge", "USB Wedge"},
    {"scorpion_settings", "Settings"},
};
#define SHORTCUT_COUNT (sizeof(kShortcuts) / sizeof(kShortcuts[0]))

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;

    bool stealth_hud;
    bool vibro;
    size_t left_idx;
    size_t long_left_idx;
    size_t long_right_idx;

    size_t cursor;
    char status[32];
    bool running;
} ScorpionSettingsApp;

/**
 * @brief Lookup a shortcut index by appid, returning fallback if not found.
 */
static size_t settings_find_shortcut(const char* appid, size_t fallback) {
    for(size_t i = 0; i < SHORTCUT_COUNT; i++) {
        if(strcmp(kShortcuts[i].appid, appid) == 0) return i;
    }
    return fallback;
}

/**
 * @brief Load /ext/scorpion_settings.conf cleanly with safe defaults if missing.
 */
static void settings_load(ScorpionSettingsApp* app) {
    app->stealth_hud = false;
    app->vibro = true;
    app->left_idx = 0; /* badge_auditor */
    app->long_left_idx = 1; /* reader_audit */
    app->long_right_idx = 4; /* badge_deck */

    Storage* storage = furi_record_open(RECORD_STORAGE);
    File* file = storage_file_alloc(storage);
    if(storage_file_open(file, SCORPION_CFG_PATH, FSAM_READ, FSOM_OPEN_EXISTING)) {
        char buf[256];
        size_t n = storage_file_read(file, buf, sizeof(buf) - 1u);
        buf[n] = '\0';
        storage_file_close(file);

        char* line = buf;
        while(line && *line) {
            char* nl = strchr(line, '\n');
            if(nl) *nl = '\0';
            char* cr = strchr(line, '\r');
            if(cr) *cr = '\0';

            if(strncmp(line, "stealth_hud=", 12) == 0) {
                app->stealth_hud = (line[12] == '1');
            } else if(strncmp(line, "vibro=", 6) == 0) {
                app->vibro = (line[6] != '0');
            } else if(strncmp(line, "left_app=", 9) == 0) {
                app->left_idx = settings_find_shortcut(line + 9, 0);
            } else if(strncmp(line, "long_left_app=", 14) == 0) {
                app->long_left_idx = settings_find_shortcut(line + 14, 1);
            } else if(strncmp(line, "long_right_app=", 15) == 0) {
                app->long_right_idx = settings_find_shortcut(line + 15, 4);
            }

            line = nl ? (nl + 1) : NULL;
        }
    }
    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);
}

/**
 * @brief Save settings cleanly to /ext/scorpion_settings.conf on SD card.
 */
static void settings_save(ScorpionSettingsApp* app) {
    char out[220];
    int n = snprintf(
        out,
        sizeof(out),
        "stealth_hud=%u\nvibro=%u\nleft_app=%s\nlong_left_app=%s\nlong_right_app=%s\n",
        app->stealth_hud ? 1u : 0u,
        app->vibro ? 1u : 0u,
        kShortcuts[app->left_idx].appid,
        kShortcuts[app->long_left_idx].appid,
        kShortcuts[app->long_right_idx].appid);

    bool ok = false;
    Storage* storage = furi_record_open(RECORD_STORAGE);
    File* file = storage_file_alloc(storage);
    if(n > 0 && storage_file_open(file, SCORPION_CFG_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        ok = (storage_file_write(file, out, (size_t)n) == (size_t)n);
        storage_file_close(file);
    }
    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);

    snprintf(
        app->status,
        sizeof(app->status),
        "%s",
        ok ? "Saved scorpion_settings!" : "SD Save Failed");
    if(ok && app->vibro) {
        notification_message(app->notifications, &sequence_single_vibro);
    }
}

static void settings_draw_cb(Canvas* canvas, void* ctx) {
    ScorpionSettingsApp* app = (ScorpionSettingsApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    Color fg = app->stealth_hud ? ColorWhite : ColorBlack;
    Color bg = app->stealth_hud ? ColorBlack : ColorWhite;

    canvas_set_color(canvas, bg);
    canvas_draw_box(canvas, 0, 0, 128, 64);

    /* Header bar */
    canvas_set_color(canvas, fg);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, bg);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 3, 9, "SCORPION v3.1 SETTINGS");

    canvas_set_color(canvas, fg);

    const char* labels[SETTINGS_ROWS] = {
        "Stealth HUD",
        "Scan Vibro",
        "[LEFT] App",
        "[H-L]  App",
        "[H-R]  App",
    };
    const char* vals[SETTINGS_ROWS] = {
        app->stealth_hud ? "DARK ON" : "CLASSIC",
        app->vibro ? "ON" : "OFF",
        kShortcuts[app->left_idx].label,
        kShortcuts[app->long_left_idx].label,
        kShortcuts[app->long_right_idx].label,
    };

    /* Show 4 scrolling rows neatly between y=14..52 */
    size_t start = (app->cursor >= 4u) ? (app->cursor - 3u) : 0u;
    for(size_t r = 0; r < 4u && (start + r) < SETTINGS_ROWS; r++) {
        size_t idx = start + r;
        int32_t y = (int32_t)(22 + r * 10);
        if(idx == app->cursor) {
            canvas_set_color(canvas, fg);
            canvas_draw_box(canvas, 0, y - 8, 128, 10);
            canvas_set_color(canvas, bg);
        } else {
            canvas_set_color(canvas, fg);
        }
        canvas_draw_str(canvas, 3, y, labels[idx]);
        char vbuf[20];
        snprintf(vbuf, sizeof(vbuf), "<%s>", vals[idx]);
        canvas_draw_str(canvas, 60, y, vbuf);
    }

    canvas_set_color(canvas, fg);
    canvas_draw_line(canvas, 0, 54, 128, 54);
    canvas_draw_str(
        canvas,
        2,
        63,
        app->status[0] ? app->status : "[L/R]Edit [OK]Save");

    furi_mutex_release(app->mutex);
}

static void settings_input_cb(InputEvent* ev, void* ctx) {
    ScorpionSettingsApp* app = (ScorpionSettingsApp*)ctx;
    furi_message_queue_put(app->queue, ev, FuriWaitForever);
}

int32_t scorpion_settings_app(void* p) {
    UNUSED(p);

    ScorpionSettingsApp* app = malloc(sizeof(ScorpionSettingsApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(ScorpionSettingsApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->running = true;

    settings_load(app);

    view_port_draw_callback_set(app->view_port, settings_draw_cb, app);
    view_port_input_callback_set(app->view_port, settings_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent ev;
    while(app->running) {
        if(furi_message_queue_get(app->queue, &ev, 200) != FuriStatusOk) continue;
        if(ev.type != InputTypeShort && ev.type != InputTypeRepeat) continue;

        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->status[0] = '\0';

        if(ev.key == InputKeyBack) {
            app->running = false;
        } else if(ev.key == InputKeyUp) {
            app->cursor = (app->cursor + SETTINGS_ROWS - 1u) % SETTINGS_ROWS;
        } else if(ev.key == InputKeyDown) {
            app->cursor = (app->cursor + 1u) % SETTINGS_ROWS;
        } else if(ev.key == InputKeyLeft || ev.key == InputKeyRight) {
            int dir = (ev.key == InputKeyRight) ? 1 : -1;
            if(app->cursor == 0) {
                app->stealth_hud = !app->stealth_hud;
            } else if(app->cursor == 1) {
                app->vibro = !app->vibro;
            } else if(app->cursor == 2) {
                app->left_idx = (app->left_idx + SHORTCUT_COUNT + (size_t)dir) % SHORTCUT_COUNT;
            } else if(app->cursor == 3) {
                app->long_left_idx =
                    (app->long_left_idx + SHORTCUT_COUNT + (size_t)dir) % SHORTCUT_COUNT;
            } else if(app->cursor == 4) {
                app->long_right_idx =
                    (app->long_right_idx + SHORTCUT_COUNT + (size_t)dir) % SHORTCUT_COUNT;
            }
        } else if(ev.key == InputKeyOk) {
            settings_save(app);
        }
        furi_mutex_release(app->mutex);
        view_port_update(app->view_port);
    }

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
