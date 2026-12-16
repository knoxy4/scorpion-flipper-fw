/**
 * @file ir_decoder.c
 * @brief Scorpion Firmware v3.0 by KNX - Live Infrared Remote Protocol Decoder HUD.
 *
 * Uses Flipper Zero's built-in IR receiver (no external GPIO needed) via InfraredWorker to
 * capture and decode remote control protocols in real time (NEC, Samsung32, RC5, RC6, SIRC,
 * Kaseikyo, Pioneer, RCA, or raw timing bursts), displaying protocol, address, command, repeat
 * flag, and RX pulse bar with Stealth Dark-HUD support.
 */

#include <furi.h>
#include <gui/gui.h>
#include <input/input.h>
#include <storage/storage.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <infrared.h>
#include <infrared_worker.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;
    InfraredWorker* worker;

    bool stealth_hud;
    bool has_signal;
    bool is_decoded;
    bool repeat;
    uint32_t rx_count;
    uint32_t address;
    uint32_t command;
    size_t raw_samples;
    char proto_name[24];
    uint8_t pulse_bar;

    bool running;
} IrDecoderApp;

static bool ir_load_stealth_pref(void) {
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
 * @brief InfraredWorker RX callback (runs in InfraredWorker thread, safe to lock mutex).
 */
static void ir_rx_callback(void* ctx, InfraredWorkerSignal* signal) {
    IrDecoderApp* app = (IrDecoderApp*)ctx;
    furi_check(signal != NULL);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->has_signal = true;
    app->rx_count++;
    app->pulse_bar = 10u;

    if(infrared_worker_signal_is_decoded(signal)) {
        const InfraredMessage* msg = infrared_worker_get_decoded_signal(signal);
        app->is_decoded = true;
        app->address = msg->address;
        app->command = msg->command;
        app->repeat = msg->repeat;
        const char* pname = infrared_get_protocol_name(msg->protocol);
        snprintf(app->proto_name, sizeof(app->proto_name), "%s", pname ? pname : "Unknown");
    } else {
        const uint32_t* timings = NULL;
        size_t count = 0;
        infrared_worker_get_raw_signal(signal, &timings, &count);
        app->is_decoded = false;
        app->raw_samples = count;
        app->repeat = false;
        snprintf(app->proto_name, sizeof(app->proto_name), "RAW IR BURST");
    }
    furi_mutex_release(app->mutex);

    view_port_update(app->view_port);
}

static void ir_draw_cb(Canvas* canvas, void* ctx) {
    IrDecoderApp* app = (IrDecoderApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    Color fg = app->stealth_hud ? ColorWhite : ColorBlack;
    Color bg = app->stealth_hud ? ColorBlack : ColorWhite;

    canvas_set_color(canvas, bg);
    canvas_draw_box(canvas, 0, 0, 128, 64);

    canvas_set_color(canvas, fg);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, bg);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 3, 9, "SCORPION: IR DECODER");

    canvas_set_color(canvas, fg);

    if(!app->has_signal) {
        canvas_draw_frame(canvas, 4, 15, 120, 36);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 16, 29, "IR RX LISTENING");
        canvas_set_font(canvas, FontSecondary);
        canvas_draw_str(canvas, 10, 42, "Aim remote at Flipper");
    } else {
        char line[40];
        snprintf(
            line,
            sizeof(line),
            "Proto: %s %s",
            app->proto_name,
            app->repeat ? "[R]" : "");
        canvas_draw_str(canvas, 2, 22, line);

        canvas_draw_line(canvas, 0, 24, 128, 24);
        if(app->is_decoded) {
            snprintf(line, sizeof(line), "ADDR: 0x%04lX", (unsigned long)app->address);
            canvas_set_font(canvas, FontPrimary);
            canvas_draw_str(canvas, 4, 35, line);
            snprintf(line, sizeof(line), "CMD : 0x%04lX", (unsigned long)app->command);
            canvas_draw_str(canvas, 4, 46, line);
            canvas_set_font(canvas, FontSecondary);
        } else {
            snprintf(line, sizeof(line), "Raw edges: %u", (unsigned)app->raw_samples);
            canvas_draw_str(canvas, 4, 36, line);
            canvas_draw_str(canvas, 4, 46, "Unrecognized IR coding");
        }

        /* Animated live RX signal meter on right */
        canvas_draw_frame(canvas, 114, 27, 10, 22);
        if(app->pulse_bar > 0) {
            int32_t h = (int32_t)(app->pulse_bar * 2u);
            if(h > 18) h = 18;
            canvas_draw_box(canvas, 116, 47 - h, 6, (size_t)h);
        }
    }

    canvas_draw_line(canvas, 0, 54, 128, 54);
    char foot[32];
    snprintf(foot, sizeof(foot), "[OK]Clr [U]Dark #%lu", (unsigned long)app->rx_count);
    canvas_draw_str(canvas, 2, 63, foot);

    furi_mutex_release(app->mutex);
}

static void ir_input_cb(InputEvent* ev, void* ctx) {
    IrDecoderApp* app = (IrDecoderApp*)ctx;
    furi_message_queue_put(app->queue, ev, FuriWaitForever);
}

int32_t ir_decoder_app(void* p) {
    UNUSED(p);

    IrDecoderApp* app = malloc(sizeof(IrDecoderApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(IrDecoderApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->stealth_hud = ir_load_stealth_pref();
    app->running = true;

    app->worker = infrared_worker_alloc();
    infrared_worker_rx_enable_signal_decoding(app->worker, true);
    infrared_worker_rx_enable_blink_on_receiving(app->worker, true);
    infrared_worker_rx_set_received_signal_callback(app->worker, ir_rx_callback, app);
    infrared_worker_rx_start(app->worker);

    view_port_draw_callback_set(app->view_port, ir_draw_cb, app);
    view_port_input_callback_set(app->view_port, ir_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent ev;
    while(app->running) {
        if(furi_message_queue_get(app->queue, &ev, 100) == FuriStatusOk) {
            if(ev.type == InputTypeShort) {
                if(ev.key == InputKeyBack) {
                    app->running = false;
                } else if(ev.key == InputKeyOk) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->has_signal = false;
                    app->pulse_bar = 0;
                    furi_mutex_release(app->mutex);
                    view_port_update(app->view_port);
                } else if(ev.key == InputKeyUp) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->stealth_hud = !app->stealth_hud;
                    furi_mutex_release(app->mutex);
                    view_port_update(app->view_port);
                }
            }
        } else {
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            bool decay = (app->pulse_bar > 0);
            if(decay) app->pulse_bar--;
            furi_mutex_release(app->mutex);
            if(decay) view_port_update(app->view_port);
        }
    }

    infrared_worker_rx_stop(app->worker);
    infrared_worker_free(app->worker);

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
