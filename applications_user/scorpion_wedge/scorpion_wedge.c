/**
 * @file scorpion_wedge.c
 * @brief Scorpion Firmware by KNX - Dual-Band RFID/NFC Tag-to-USB Keyboard Wedge.
 *
 * Tap any 125 kHz RFID fob or 13.56 MHz ISO14443-3A NFC badge to the back of your Flipper Zero
 * while connected to your PC via USB, and Scorpion Wedge instantly decodes and types the badge
 * UID directly as keyboard strokes (plus optional trailing Enter) — ideal for fast lab card
 * inventorying and spreadsheet logging.
 */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_usb.h>
#include <furi_hal_usb_hid.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <lfrfid/lfrfid_worker.h>
#include <lfrfid/protocols/lfrfid_protocols.h>
#include <toolbox/protocols/protocol_dict.h>
#include <nfc/nfc.h>
#include <nfc/nfc_poller.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a_poller.h>
#include <stdio.h>
#include <string.h>

typedef enum {
    WedgeBandLf = 0,
    WedgeBandNfc = 1,
} WedgeBand;

typedef enum {
    WedgeEvtInput = 0,
    WedgeEvtLfRead = 1,
    WedgeEvtNfcRead = 2,
} WedgeEvtType;

typedef struct {
    WedgeEvtType type;
    uint32_t gen;
    InputEvent input;
    ProtocolId lf_proto;
    uint8_t nfc_uid[ISO14443_3A_MAX_UID_SIZE];
    uint8_t nfc_uid_len;
} WedgeEvent;

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;

    ProtocolDict* lf_dict;
    LFRFIDWorker* lf_worker;
    bool lf_running;

    Nfc* nfc;
    NfcPoller* nfc_poller;

    FuriHalUsbInterface* prev_usb;
    bool usb_hid_ok;

    WedgeBand band;
    volatile uint32_t scan_gen;
    bool armed;
    bool colon_fmt;
    bool send_enter;
    uint32_t typed_count;

    char last_proto[24];
    char last_uid[36];
    char status[32];
    bool running;
} ScorpionWedgeApp;

/**
 * @brief Type an ASCII string over Flipper's USB HID keyboard profile.
 *
 * @param text Null-terminated ASCII string
 * @param append_enter Whether to press Enter after typing
 * @return true if USB HID was connected and typed
 */
static bool wedge_type_string(const char* text, bool append_enter) {
    if(!furi_hal_hid_is_connected()) return false;

    size_t len = strlen(text);
    for(size_t i = 0; i < len; i++) {
        uint8_t ch = (uint8_t)text[i];
        if(ch < (sizeof(hid_asciimap) / sizeof(hid_asciimap[0]))) {
            uint16_t kc = hid_asciimap[ch];
            if(kc != HID_KEYBOARD_NONE) {
                furi_hal_hid_kb_press(kc);
                furi_delay_ms(10u);
                furi_hal_hid_kb_release(kc);
                furi_delay_ms(8u);
            }
        }
    }
    if(append_enter) {
        furi_hal_hid_kb_press(HID_KEYBOARD_RETURN);
        furi_delay_ms(12u);
        furi_hal_hid_kb_release(HID_KEYBOARD_RETURN);
    }
    furi_hal_hid_kb_release_all();
    return true;
}

static void wedge_stop_rf(ScorpionWedgeApp* app) {
    app->scan_gen++;
    if(app->lf_running) {
        lfrfid_worker_stop(app->lf_worker);
        lfrfid_worker_stop_thread(app->lf_worker);
        app->lf_running = false;
    }
    if(app->nfc_poller) {
        nfc_poller_stop(app->nfc_poller);
        nfc_poller_free(app->nfc_poller);
        app->nfc_poller = NULL;
    }
    if(app->nfc) {
        nfc_free(app->nfc);
        app->nfc = NULL;
    }
    notification_message(app->notifications, &sequence_blink_stop);
}

static void wedge_lf_cb(LFRFIDWorkerReadResult result, ProtocolId protocol, void* ctx) {
    ScorpionWedgeApp* app = (ScorpionWedgeApp*)ctx;
    if(result == LFRFIDWorkerReadDone) {
        WedgeEvent e;
        memset(&e, 0, sizeof(e));
        e.type = WedgeEvtLfRead;
        e.gen = app->scan_gen;
        e.lf_proto = protocol;
        furi_message_queue_put(app->queue, &e, 0);
    }
}

static NfcCommand wedge_nfc_cb(NfcGenericEvent event, void* ctx) {
    ScorpionWedgeApp* app = (ScorpionWedgeApp*)ctx;
    const Iso14443_3aPollerEvent* iso_evt = (const Iso14443_3aPollerEvent*)event.event_data;
    if(iso_evt->type == Iso14443_3aPollerEventTypeReady) {
        const Iso14443_3aData* data = (const Iso14443_3aData*)nfc_poller_get_data(app->nfc_poller);
        if(data && data->uid_len > 0) {
            WedgeEvent e;
            memset(&e, 0, sizeof(e));
            e.type = WedgeEvtNfcRead;
            e.gen = app->scan_gen;
            e.nfc_uid_len = (data->uid_len <= ISO14443_3A_MAX_UID_SIZE) ?
                                data->uid_len :
                                ISO14443_3A_MAX_UID_SIZE;
            memcpy(e.nfc_uid, data->uid, e.nfc_uid_len);
            furi_message_queue_put(app->queue, &e, 0);
            return NfcCommandStop;
        }
    }
    return NfcCommandContinue;
}

static void wedge_start_rf(ScorpionWedgeApp* app) {
    wedge_stop_rf(app);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    WedgeBand band = app->band;
    app->armed = true;
    snprintf(app->status, sizeof(app->status), "ARMED: Tap badge to type");
    furi_mutex_release(app->mutex);

    notification_message(app->notifications, &sequence_blink_start_cyan);
    if(band == WedgeBandLf) {
        lfrfid_worker_start_thread(app->lf_worker);
        app->lf_running = true;
        lfrfid_worker_read_start(app->lf_worker, LFRFIDWorkerReadTypeAuto, wedge_lf_cb, app);
    } else {
        app->nfc = nfc_alloc();
        app->nfc_poller = nfc_poller_alloc(app->nfc, NfcProtocolIso14443_3a);
        nfc_poller_start(app->nfc_poller, wedge_nfc_cb, app);
    }
    view_port_update(app->view_port);
}

static void wedge_draw_cb(Canvas* canvas, void* ctx) {
    ScorpionWedgeApp* app = (ScorpionWedgeApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    canvas_clear(canvas);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, ColorWhite);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(
        canvas,
        3,
        9,
        (app->band == WedgeBandLf) ? "SCORPION: WEDGE 125k [L/R]" : "SCORPION: WEDGE NFC  [L/R]");
    canvas_set_color(canvas, ColorBlack);

    char line[44];
    snprintf(
        line,
        sizeof(line),
        "USB:%s | Fmt:%s | CR:%s",
        furi_hal_hid_is_connected() ? "OK" : "NO",
        app->colon_fmt ? "XX:YY" : "XXYY",
        app->send_enter ? "ON" : "OFF");
    canvas_draw_str(canvas, 2, 21, line);
    canvas_draw_line(canvas, 0, 23, 128, 23);

    if(app->last_uid[0] != '\0') {
        snprintf(line, sizeof(line), "Last: %s (#%lu)", app->last_proto, (unsigned long)app->typed_count);
        canvas_draw_str(canvas, 2, 33, line);
        canvas_draw_str(canvas, 2, 43, app->last_uid);
    } else {
        canvas_draw_str(canvas, 6, 36, "Connect USB & tap badge");
    }

    canvas_draw_str(canvas, 2, 52, app->status);
    canvas_draw_line(canvas, 0, 54, 128, 54);
    canvas_draw_str(canvas, 2, 63, "[OK]Arm [U]Fmt [D]Enter");

    furi_mutex_release(app->mutex);
}

static void wedge_input_cb(InputEvent* input_event, void* ctx) {
    ScorpionWedgeApp* app = (ScorpionWedgeApp*)ctx;
    WedgeEvent e;
    memset(&e, 0, sizeof(e));
    e.type = WedgeEvtInput;
    e.input = *input_event;
    furi_message_queue_put(app->queue, &e, FuriWaitForever);
}

static void wedge_format_bytes(
    const uint8_t* bytes,
    size_t len,
    bool colons,
    char* out,
    size_t out_sz) {
    size_t pos = 0;
    for(size_t i = 0; i < len && pos + 3 < out_sz; i++) {
        pos += (size_t)snprintf(
            out + pos,
            out_sz - pos,
            (colons && i + 1 < len) ? "%02X:" : "%02X",
            bytes[i]);
    }
}

/**
 * @brief Main entry point for Scorpion: USB Wedge FAP application.
 */
int32_t scorpion_wedge_app(void* p) {
    UNUSED(p);

    ScorpionWedgeApp* app = malloc(sizeof(ScorpionWedgeApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(ScorpionWedgeApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->queue = furi_message_queue_alloc(10, sizeof(WedgeEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);

    app->lf_dict = protocol_dict_alloc(lfrfid_protocols, LFRFIDProtocolMax);
    app->lf_worker = lfrfid_worker_alloc(app->lf_dict);
    app->band = WedgeBandLf;
    app->send_enter = true;
    app->running = true;
    snprintf(app->status, sizeof(app->status), "Press [OK] to Arm Wedge");

    /* Switch USB interface to HID Keyboard cleanly (restored on exit) */
    if(!furi_hal_usb_is_locked()) {
        app->prev_usb = furi_hal_usb_get_config();
        furi_hal_usb_set_config(&usb_hid, NULL);
        app->usb_hid_ok = true;
    } else {
        snprintf(app->status, sizeof(app->status), "USB Locked (Close qFlip)");
    }

    view_port_draw_callback_set(app->view_port, wedge_draw_cb, app);
    view_port_input_callback_set(app->view_port, wedge_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    WedgeEvent evt;
    while(app->running) {
        if(furi_message_queue_get(app->queue, &evt, 250) != FuriStatusOk) {
            view_port_update(app->view_port);
            continue;
        }

        if(evt.type == WedgeEvtInput) {
            if(evt.input.type != InputTypeShort) continue;
            if(evt.input.key == InputKeyBack) {
                app->running = false;
            } else if(evt.input.key == InputKeyLeft || evt.input.key == InputKeyRight) {
                wedge_stop_rf(app);
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->band = (app->band == WedgeBandLf) ? WedgeBandNfc : WedgeBandLf;
                app->armed = false;
                snprintf(app->status, sizeof(app->status), "Press [OK] to Arm Wedge");
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            } else if(evt.input.key == InputKeyOk) {
                if(app->armed) {
                    wedge_stop_rf(app);
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->armed = false;
                    snprintf(app->status, sizeof(app->status), "Disarmed");
                    furi_mutex_release(app->mutex);
                    view_port_update(app->view_port);
                } else {
                    wedge_start_rf(app);
                }
            } else if(evt.input.key == InputKeyUp) {
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->colon_fmt = !app->colon_fmt;
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            } else if(evt.input.key == InputKeyDown) {
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->send_enter = !app->send_enter;
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            }
        } else if(evt.gen != app->scan_gen) {
            continue;
        } else if(evt.type == WedgeEvtLfRead) {
            wedge_stop_rf(app);
            size_t pid = (size_t)evt.lf_proto;
            size_t dsz = protocol_dict_get_data_size(app->lf_dict, pid);
            uint8_t raw[16] = {0};
            if(dsz > sizeof(raw)) dsz = sizeof(raw);
            protocol_dict_get_data(app->lf_dict, pid, raw, dsz);

            char uid_str[36] = {0};
            wedge_format_bytes(raw, dsz, app->colon_fmt, uid_str, sizeof(uid_str));
            bool typed = wedge_type_string(uid_str, app->send_enter);
            notification_message(app->notifications, &sequence_success);

            furi_mutex_acquire(app->mutex, FuriWaitForever);
            snprintf(
                app->last_proto,
                sizeof(app->last_proto),
                "%s",
                protocol_dict_get_name(app->lf_dict, pid));
            snprintf(app->last_uid, sizeof(app->last_uid), "%s", uid_str);
            app->typed_count++;
            app->armed = false;
            snprintf(
                app->status,
                sizeof(app->status),
                "%s",
                typed ? "Typed to PC! [OK] Next" : "Read OK (No USB Host)");
            furi_mutex_release(app->mutex);
            view_port_update(app->view_port);
        } else if(evt.type == WedgeEvtNfcRead) {
            wedge_stop_rf(app);
            char uid_str[36] = {0};
            wedge_format_bytes(
                evt.nfc_uid, evt.nfc_uid_len, app->colon_fmt, uid_str, sizeof(uid_str));
            bool typed = wedge_type_string(uid_str, app->send_enter);
            notification_message(app->notifications, &sequence_success);

            furi_mutex_acquire(app->mutex, FuriWaitForever);
            snprintf(app->last_proto, sizeof(app->last_proto), "ISO14443-3A");
            snprintf(app->last_uid, sizeof(app->last_uid), "%s", uid_str);
            app->typed_count++;
            app->armed = false;
            snprintf(
                app->status,
                sizeof(app->status),
                "%s",
                typed ? "Typed to PC! [OK] Next" : "Read OK (No USB Host)");
            furi_mutex_release(app->mutex);
            view_port_update(app->view_port);
        }
    }

    wedge_stop_rf(app);
    if(app->usb_hid_ok && app->prev_usb != NULL) {
        furi_hal_hid_kb_release_all();
        furi_hal_usb_set_config(app->prev_usb, NULL);
    }

    lfrfid_worker_free(app->lf_worker);
    protocol_dict_free(app->lf_dict);
    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
