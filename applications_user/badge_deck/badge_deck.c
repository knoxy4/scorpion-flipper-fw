/**
 * @file badge_deck.c
 * @brief Scorpion Firmware by KNX - Saved Access Badge Emulation Deck & Cycler.
 *
 * Scans your Flipper Zero SD card (/ext/lfrfid for .rfid fobs and /ext/nfc for .nfc cards)
 * into a rapid-access Scorpion emulation deck. Step through your own saved test badges with
 * [UP]/[DOWN] and press [OK] to emulate immediately (supports hot-swapping active credentials
 * on the fly while testing your own multi-badge readers).
 */

#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <input/input.h>
#include <storage/storage.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <lfrfid/lfrfid_worker.h>
#include <lfrfid/lfrfid_dict_file.h>
#include <lfrfid/protocols/lfrfid_protocols.h>
#include <toolbox/protocols/protocol_dict.h>
#include <nfc/nfc.h>
#include <nfc/nfc_device.h>
#include <nfc/nfc_listener.h>
#include <stdio.h>
#include <string.h>

#define DECK_MAX_ITEMS 32u
#define DECK_NAME_LEN  40u
#define DECK_PATH_LEN  80u

typedef enum {
    DeckKindRfid = 0,
    DeckKindNfc = 1,
} DeckKind;

typedef struct {
    char name[DECK_NAME_LEN];
    char path[DECK_PATH_LEN];
} DeckEntry;

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* input_queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;

    /* Emulation backends */
    ProtocolDict* lf_dict;
    LFRFIDWorker* lf_worker;
    bool lf_active;

    Nfc* nfc;
    NfcDevice* nfc_dev;
    NfcListener* nfc_listener;

    DeckKind kind;
    DeckEntry items[DECK_MAX_ITEMS];
    size_t count;
    size_t selected;

    bool emulating;
    uint8_t anim_tick;
    char active_proto[28];
    char status[34];
    bool running;
} BadgeDeckApp;

/**
 * @brief Check if filename ends with a target extension (case-sensitive).
 */
static bool deck_has_ext(const char* name, const char* ext) {
    size_t nlen = strlen(name);
    size_t elen = strlen(ext);
    if(nlen <= elen) return false;
    return strcmp(name + nlen - elen, ext) == 0;
}

/**
 * @brief Stop any active LF-RFID or HF-NFC emulation cleanly.
 */
static void deck_stop_emulation(BadgeDeckApp* app) {
    if(app->lf_active) {
        lfrfid_worker_stop(app->lf_worker);
        lfrfid_worker_stop_thread(app->lf_worker);
        app->lf_active = false;
    }

    if(app->nfc_listener) {
        nfc_listener_stop(app->nfc_listener);
        nfc_listener_free(app->nfc_listener);
        app->nfc_listener = NULL;
    }

    if(app->nfc) {
        nfc_free(app->nfc);
        app->nfc = NULL;
    }

    app->emulating = false;
    notification_message(app->notifications, &sequence_blink_stop);
}

/**
 * @brief Scan /ext/lfrfid or /ext/nfc on SD card and populate the badge deck list.
 */
static void deck_load_directory(BadgeDeckApp* app, DeckKind kind) {
    deck_stop_emulation(app);

    const char* dir_path = (kind == DeckKindRfid) ? "/ext/lfrfid" : "/ext/nfc";
    const char* ext = (kind == DeckKindRfid) ? ".rfid" : ".nfc";

    Storage* storage = furi_record_open(RECORD_STORAGE);
    File* dir = storage_file_alloc(storage);

    size_t found = 0;
    DeckEntry* temp = calloc(DECK_MAX_ITEMS, sizeof(DeckEntry));
    furi_check(temp != NULL);

    if(storage_dir_open(dir, dir_path)) {
        FileInfo info;
        char fname[DECK_NAME_LEN];
        while(found < DECK_MAX_ITEMS && storage_dir_read(dir, &info, fname, sizeof(fname))) {
            if(file_info_is_dir(&info)) continue;
            if(fname[0] == '.') continue;
            if(!deck_has_ext(fname, ext)) continue;

            /* Strip extension for crisp display name */
            size_t copy_len = strlen(fname) - strlen(ext);
            if(copy_len >= DECK_NAME_LEN) copy_len = DECK_NAME_LEN - 1u;
            memcpy(temp[found].name, fname, copy_len);
            temp[found].name[copy_len] = '\0';

            snprintf(temp[found].path, sizeof(temp[found].path), "%s/%s", dir_path, fname);
            found++;
        }
        storage_dir_close(dir);
    }

    storage_file_free(dir);
    furi_record_close(RECORD_STORAGE);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->kind = kind;
    app->count = found;
    app->selected = 0;
    if(found > 0) {
        memcpy(app->items, temp, sizeof(DeckEntry) * found);
    }
    app->active_proto[0] = '\0';
    if(found == 0) {
        snprintf(app->status, sizeof(app->status), "No %s files on SD", ext);
    } else {
        snprintf(app->status, sizeof(app->status), "Loaded %u badges", (unsigned)found);
    }
    furi_mutex_release(app->mutex);

    free(temp);
}

static NfcCommand deck_nfc_listener_cb(NfcGenericEvent event, void* ctx) {
    UNUSED(event);
    UNUSED(ctx);
    return NfcCommandContinue;
}

/**
 * @brief Start emulating the currently selected saved .rfid or .nfc badge.
 */
static void deck_start_selected(BadgeDeckApp* app) {
    deck_stop_emulation(app);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    if(app->count == 0) {
        furi_mutex_release(app->mutex);
        return;
    }
    DeckKind kind = app->kind;
    char path[DECK_PATH_LEN];
    snprintf(path, sizeof(path), "%s", app->items[app->selected].path);
    furi_mutex_release(app->mutex);

    if(kind == DeckKindRfid) {
        ProtocolId proto = lfrfid_dict_file_load(app->lf_dict, path);
        if(proto == PROTOCOL_NO) {
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            snprintf(app->status, sizeof(app->status), "Err: Invalid .rfid file");
            furi_mutex_release(app->mutex);
            return;
        }
        lfrfid_worker_start_thread(app->lf_worker);
        app->lf_active = true;
        lfrfid_worker_emulate_start(app->lf_worker, (LFRFIDProtocol)proto);

        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->emulating = true;
        snprintf(
            app->active_proto,
            sizeof(app->active_proto),
            "125k %s",
            protocol_dict_get_name(app->lf_dict, (size_t)proto));
        snprintf(app->status, sizeof(app->status), "TX LIVE! [U/D] Hot-Swap");
        furi_mutex_release(app->mutex);
        notification_message(app->notifications, &sequence_blink_start_magenta);
    } else {
        if(!nfc_device_load(app->nfc_dev, path)) {
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            snprintf(app->status, sizeof(app->status), "Err: Invalid .nfc file");
            furi_mutex_release(app->mutex);
            return;
        }
        NfcProtocol proto = nfc_device_get_protocol(app->nfc_dev);
        const NfcDeviceData* data = nfc_device_get_data(app->nfc_dev, proto);
        if(proto == NfcProtocolInvalid || data == NULL) {
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            snprintf(app->status, sizeof(app->status), "Err: Unsupported NFC");
            furi_mutex_release(app->mutex);
            return;
        }

        app->nfc = nfc_alloc();
        app->nfc_listener = nfc_listener_alloc(app->nfc, proto, data);
        if(app->nfc_listener == NULL) {
            nfc_free(app->nfc);
            app->nfc = NULL;
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            snprintf(app->status, sizeof(app->status), "Proto not emulatable");
            furi_mutex_release(app->mutex);
            return;
        }
        nfc_listener_start(app->nfc_listener, deck_nfc_listener_cb, app);

        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->emulating = true;
        snprintf(
            app->active_proto,
            sizeof(app->active_proto),
            "NFC %s",
            nfc_device_get_protocol_name(proto));
        snprintf(app->status, sizeof(app->status), "TX LIVE! [U/D] Hot-Swap");
        furi_mutex_release(app->mutex);
        notification_message(app->notifications, &sequence_blink_start_magenta);
    }
}

static void deck_draw_cb(Canvas* canvas, void* ctx) {
    BadgeDeckApp* app = (BadgeDeckApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    canvas_clear(canvas);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, ColorWhite);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(
        canvas,
        3,
        9,
        (app->kind == DeckKindRfid) ? "SCORPION: RFID DECK [L/R]" : "SCORPION: NFC DECK  [L/R]");
    canvas_set_color(canvas, ColorBlack);

    char line[48];
    if(app->count == 0) {
        canvas_draw_frame(canvas, 4, 16, 120, 34);
        canvas_draw_str(canvas, 12, 30, app->status);
        canvas_draw_str(canvas, 10, 42, "Save badges in RFID/NFC");
    } else {
        snprintf(
            line,
            sizeof(line),
            "Slot %u/%u %s",
            (unsigned)(app->selected + 1u),
            (unsigned)app->count,
            app->emulating ? ((app->anim_tick % 2) ? "[TX*]" : "[TX ]") : "[IDLE]");
        canvas_draw_str(canvas, 2, 21, line);
        canvas_draw_line(canvas, 0, 23, 128, 23);

        canvas_draw_frame(canvas, 2, 25, 124, 17);
        canvas_set_font(canvas, FontPrimary);
        snprintf(line, sizeof(line), "> %.16s", app->items[app->selected].name);
        canvas_draw_str(canvas, 5, 37, line);

        canvas_set_font(canvas, FontSecondary);
        canvas_draw_str(
            canvas, 2, 51, app->active_proto[0] ? app->active_proto : app->status);
    }

    canvas_draw_line(canvas, 0, 54, 128, 54);
    canvas_draw_str(
        canvas,
        2,
        63,
        app->emulating ? "[OK]Stop [U/D]Swap [L/R]" : "[OK]Emulate [U/D]Select");

    furi_mutex_release(app->mutex);
}

static void deck_input_cb(InputEvent* input_event, void* ctx) {
    BadgeDeckApp* app = (BadgeDeckApp*)ctx;
    furi_message_queue_put(app->input_queue, input_event, FuriWaitForever);
}

/**
 * @brief Main entry point for Scorpion: Badge Deck FAP application.
 */
int32_t badge_deck_app(void* p) {
    UNUSED(p);

    BadgeDeckApp* app = malloc(sizeof(BadgeDeckApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(BadgeDeckApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->input_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);

    app->lf_dict = protocol_dict_alloc(lfrfid_protocols, LFRFIDProtocolMax);
    app->lf_worker = lfrfid_worker_alloc(app->lf_dict);
    app->nfc_dev = nfc_device_alloc();
    app->running = true;

    deck_load_directory(app, DeckKindRfid);

    view_port_draw_callback_set(app->view_port, deck_draw_cb, app);
    view_port_input_callback_set(app->view_port, deck_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent ev;
    while(app->running) {
        if(furi_message_queue_get(app->input_queue, &ev, 160) != FuriStatusOk) {
            if(app->emulating) {
                app->anim_tick++;
                view_port_update(app->view_port);
            }
            continue;
        }

        if(ev.type != InputTypeShort && ev.type != InputTypeRepeat) continue;

        if(ev.key == InputKeyBack) {
            if(app->emulating) {
                deck_stop_emulation(app);
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->active_proto[0] = '\0';
                snprintf(app->status, sizeof(app->status), "Emulation stopped");
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            } else {
                app->running = false;
            }
        } else if(ev.key == InputKeyLeft || ev.key == InputKeyRight) {
            DeckKind next = (app->kind == DeckKindRfid) ? DeckKindNfc : DeckKindRfid;
            deck_load_directory(app, next);
            view_port_update(app->view_port);
        } else if(ev.key == InputKeyUp && app->count > 0) {
            bool was_emu = app->emulating;
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->selected = (app->selected + app->count - 1u) % app->count;
            furi_mutex_release(app->mutex);
            if(was_emu) deck_start_selected(app);
            view_port_update(app->view_port);
        } else if(ev.key == InputKeyDown && app->count > 0) {
            bool was_emu = app->emulating;
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->selected = (app->selected + 1u) % app->count;
            furi_mutex_release(app->mutex);
            if(was_emu) deck_start_selected(app);
            view_port_update(app->view_port);
        } else if(ev.key == InputKeyOk && app->count > 0) {
            if(app->emulating) {
                deck_stop_emulation(app);
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->active_proto[0] = '\0';
                snprintf(app->status, sizeof(app->status), "Emulation stopped");
                furi_mutex_release(app->mutex);
            } else {
                deck_start_selected(app);
            }
            view_port_update(app->view_port);
        }
    }

    deck_stop_emulation(app);
    nfc_device_free(app->nfc_dev);
    lfrfid_worker_free(app->lf_worker);
    protocol_dict_free(app->lf_dict);

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->input_queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
