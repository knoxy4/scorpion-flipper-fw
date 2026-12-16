/**
 * @file uart_baud_probe.c
 * @brief Scorpion Firmware by KNX - Embedded UART Baud-Rate Prober & RX Console Preview.
 *
 * Connects to Flipper Zero's external USART RX (Pin 14) to inspect unknown serial debug headers
 * on authorized routers, SBCs, and IoT boards. Supports manual baud stepping (9600..230400),
 * automatic baud-sweep locking on high printable-ASCII confidence, error counters, and
 * live ASCII/HEX preview.
 */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_serial.h>
#include <furi_hal_serial_control.h>
#include <gui/gui.h>
#include <input/input.h>
#include <stdio.h>
#include <string.h>

#define UART_PROBE_STREAM_SIZE   512u
#define UART_PROBE_PREVIEW_LEN   40u
#define UART_PROBE_AUTO_DWELL_MS 2200u

static const uint32_t kBaudRates[] = {
    9600u,
    19200u,
    38400u,
    57600u,
    115200u,
    230400u,
};
#define UART_PROBE_BAUD_COUNT (sizeof(kBaudRates) / sizeof(kBaudRates[0]))

/** Application state for UART Baud Probe */
typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* input_queue;
    FuriStreamBuffer* rx_stream;
    FuriHalSerialHandle* serial;
    ViewPort* view_port;
    Gui* gui;

    size_t baud_index;
    bool serial_busy;
    bool auto_sweep;
    bool hex_mode;
    bool locked;
    uint32_t last_switch_tick;

    uint32_t rx_total;
    uint32_t rx_printable;
    volatile uint32_t rx_errors;

    uint8_t preview[UART_PROBE_PREVIEW_LEN];
    size_t preview_len;

    bool running;
} UartBaudProbeApp;

/**
 * @brief Check if a received byte is readable ASCII or standard terminal whitespace.
 *
 * @param b Incoming UART byte
 * @return true if byte is printable ASCII / CR / LF / TAB
 */
static inline bool uart_probe_is_printable(uint8_t b) {
    return (b >= 0x20u && b <= 0x7Eu) || b == '\r' || b == '\n' || b == '\t';
}

/**
 * @brief Interrupt-context async RX callback feeding incoming UART bytes to stream buffer.
 *
 * @param handle Active serial handle
 * @param event Bitmask of FuriHalSerialRxEvent flags
 * @param ctx Pointer to UartBaudProbeApp instance
 */
static void uart_probe_rx_irq_cb(
    FuriHalSerialHandle* handle,
    FuriHalSerialRxEvent event,
    void* ctx) {
    UartBaudProbeApp* app = (UartBaudProbeApp*)ctx;

    if(event & (FuriHalSerialRxEventFrameError | FuriHalSerialRxEventNoiseError |
                FuriHalSerialRxEventOverrunError | FuriHalSerialRxEventParityError)) {
        app->rx_errors++;
    }

    if(event & FuriHalSerialRxEventData) {
        while(furi_hal_serial_async_rx_available(handle)) {
            uint8_t byte = furi_hal_serial_async_rx(handle);
            furi_stream_buffer_send(app->rx_stream, &byte, 1, 0);
        }
    }
}

/**
 * @brief Reset captured byte counters and preview window.
 *
 * @param app Pointer to application state (must NOT hold app->mutex on call)
 */
static void uart_probe_clear_stats(UartBaudProbeApp* app) {
    furi_stream_buffer_reset(app->rx_stream);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->rx_total = 0;
    app->rx_printable = 0;
    app->rx_errors = 0;
    app->preview_len = 0;
    app->locked = false;
    memset(app->preview, 0, sizeof(app->preview));
    furi_mutex_release(app->mutex);
}

/**
 * @brief Reconfigure the active USART baud rate and clear rolling metrics.
 *
 * @param app Pointer to application state
 * @param new_index Index into kBaudRates[]
 */
static void uart_probe_set_baud_index(UartBaudProbeApp* app, size_t new_index) {
    new_index %= UART_PROBE_BAUD_COUNT;
    uint32_t baud = kBaudRates[new_index];

    if(app->serial) {
        furi_hal_serial_async_rx_stop(app->serial);
        furi_hal_serial_set_br(app->serial, baud);
        uart_probe_clear_stats(app);
        furi_hal_serial_async_rx_start(app->serial, uart_probe_rx_irq_cb, app, true);
    } else {
        uart_probe_clear_stats(app);
    }

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->baud_index = new_index;
    app->last_switch_tick = furi_get_tick();
    furi_mutex_release(app->mutex);
}

/**
 * @brief Drain pending UART bytes from stream buffer into preview & ASCII confidence stats.
 *
 * @param app Pointer to application state
 * @return true if any new bytes were processed
 */
static bool uart_probe_drain_rx(UartBaudProbeApp* app) {
    uint8_t chunk[64];
    size_t received = furi_stream_buffer_receive(app->rx_stream, chunk, sizeof(chunk), 0);
    if(received == 0) return false;

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    for(size_t i = 0; i < received; i++) {
        uint8_t b = chunk[i];
        app->rx_total++;
        if(uart_probe_is_printable(b)) {
            app->rx_printable++;
        }

        if(app->preview_len < UART_PROBE_PREVIEW_LEN) {
            app->preview[app->preview_len++] = b;
        } else {
            memmove(app->preview, app->preview + 1, UART_PROBE_PREVIEW_LEN - 1);
            app->preview[UART_PROBE_PREVIEW_LEN - 1] = b;
        }
    }

    /* Auto-lock when auto-sweep finds strong readable console traffic */
    if(app->auto_sweep && app->rx_total >= 12u) {
        uint32_t pct = (app->rx_printable * 100u) / app->rx_total;
        if(pct >= 80u && app->rx_errors <= (app->rx_total / 8u)) {
            app->auto_sweep = false;
            app->locked = true;
        }
    }
    furi_mutex_release(app->mutex);
    return true;
}

/**
 * @brief Draw callback rendering live baud telemetry and RX preview.
 *
 * @param canvas Flipper 128x64 canvas
 * @param ctx Pointer to UartBaudProbeApp instance
 */
static void uart_probe_draw_callback(Canvas* canvas, void* ctx) {
    UartBaudProbeApp* app = (UartBaudProbeApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    canvas_clear(canvas);

    /* Scorpion header bar */
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, ColorWhite);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 3, 9, "SCORPION: UART PROBE");
    canvas_set_color(canvas, ColorBlack);

    char line[48];

    if(app->serial_busy) {
        canvas_draw_str(canvas, 6, 28, "USART (Pin 13/14) Busy!");
        canvas_draw_str(canvas, 6, 40, "Disable Expansion Module");
        canvas_draw_str(canvas, 6, 50, "in Settings -> System.");
        furi_mutex_release(app->mutex);
        return;
    }

    uint32_t baud = kBaudRates[app->baud_index];
    uint32_t ascii_pct = (app->rx_total > 0u) ? ((app->rx_printable * 100u) / app->rx_total) : 0u;
    const char* state_tag = app->locked ? "LOCK!" : (app->auto_sweep ? "AUTO" : "MAN");

    snprintf(line, sizeof(line), "Baud: %lu  [%s]", (unsigned long)baud, state_tag);
    canvas_draw_str(canvas, 2, 21, line);

    snprintf(
        line,
        sizeof(line),
        "RX:%lu  ASC:%lu%%  ERR:%lu",
        (unsigned long)app->rx_total,
        (unsigned long)ascii_pct,
        (unsigned long)app->rx_errors);
    canvas_draw_str(canvas, 2, 30, line);
    canvas_draw_line(canvas, 0, 32, 128, 32);

    /* Render 2 lines of ASCII or HEX console preview */
    if(app->preview_len == 0) {
        canvas_draw_str(canvas, 4, 44, "Pin14(RX)+GND Waiting..");
    } else if(app->hex_mode) {
        char hex1[28] = {0};
        char hex2[28] = {0};
        size_t pos1 = 0, pos2 = 0;
        size_t start = (app->preview_len > 14u) ? (app->preview_len - 14u) : 0u;
        for(size_t i = start; i < app->preview_len; i++) {
            size_t rel = i - start;
            if(rel < 7u) {
                pos1 += (size_t)snprintf(hex1 + pos1, sizeof(hex1) - pos1, "%02X ", app->preview[i]);
            } else {
                pos2 += (size_t)snprintf(hex2 + pos2, sizeof(hex2) - pos2, "%02X ", app->preview[i]);
            }
        }
        canvas_draw_str(canvas, 2, 42, hex1);
        canvas_draw_str(canvas, 2, 51, hex2);
    } else {
        char row1[21] = {0};
        char row2[21] = {0};
        for(size_t i = 0; i < app->preview_len && i < 40u; i++) {
            uint8_t b = app->preview[i];
            char ch = (b >= 0x20u && b <= 0x7Eu) ? (char)b : '.';
            if(i < 20u) {
                row1[i] = ch;
            } else {
                row2[i - 20u] = ch;
            }
        }
        canvas_draw_str(canvas, 2, 42, row1);
        canvas_draw_str(canvas, 2, 51, row2);
    }

    canvas_draw_line(canvas, 0, 54, 128, 54);
    canvas_draw_str(canvas, 2, 63, "[OK]Auto [L/R]Baud [D]Hex");

    furi_mutex_release(app->mutex);
}

/**
 * @brief ViewPort input callback enqueuing key events.
 *
 * @param input_event Incoming button event
 * @param ctx Pointer to UartBaudProbeApp instance
 */
static void uart_probe_input_callback(InputEvent* input_event, void* ctx) {
    UartBaudProbeApp* app = (UartBaudProbeApp*)ctx;
    furi_message_queue_put(app->input_queue, input_event, FuriWaitForever);
}

/**
 * @brief Main entry point for Scorpion: UART Probe FAP application.
 *
 * @param p Unused launch argument
 * @return Exit status code (0 on clean shutdown)
 */
int32_t uart_baud_probe_app(void* p) {
    UNUSED(p);

    UartBaudProbeApp* app = malloc(sizeof(UartBaudProbeApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(UartBaudProbeApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->input_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->rx_stream = furi_stream_buffer_alloc(UART_PROBE_STREAM_SIZE, 1);
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->baud_index = 4; /* Default 115200 bps */
    app->running = true;

    app->serial = furi_hal_serial_control_acquire(FuriHalSerialIdUsart);
    if(app->serial) {
        furi_hal_serial_init(app->serial, kBaudRates[app->baud_index]);
        furi_hal_serial_async_rx_start(app->serial, uart_probe_rx_irq_cb, app, true);
        app->last_switch_tick = furi_get_tick();
    } else {
        app->serial_busy = true;
    }

    view_port_draw_callback_set(app->view_port, uart_probe_draw_callback, app);
    view_port_input_callback_set(app->view_port, uart_probe_input_callback, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent event;
    while(app->running) {
        FuriStatus status = furi_message_queue_get(app->input_queue, &event, 80);
        bool need_redraw = false;

        if(status == FuriStatusOk && (event.type == InputTypeShort || event.type == InputTypeRepeat)) {
            if(event.key == InputKeyBack) {
                app->running = false;
            } else if(!app->serial_busy) {
                if(event.key == InputKeyLeft) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->auto_sweep = false;
                    size_t next = (app->baud_index + UART_PROBE_BAUD_COUNT - 1u) % UART_PROBE_BAUD_COUNT;
                    furi_mutex_release(app->mutex);
                    uart_probe_set_baud_index(app, next);
                    need_redraw = true;
                } else if(event.key == InputKeyRight) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->auto_sweep = false;
                    size_t next = (app->baud_index + 1u) % UART_PROBE_BAUD_COUNT;
                    furi_mutex_release(app->mutex);
                    uart_probe_set_baud_index(app, next);
                    need_redraw = true;
                } else if(event.key == InputKeyOk) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->auto_sweep = !app->auto_sweep;
                    app->locked = false;
                    app->last_switch_tick = furi_get_tick();
                    furi_mutex_release(app->mutex);
                    need_redraw = true;
                } else if(event.key == InputKeyUp) {
                    uart_probe_clear_stats(app);
                    need_redraw = true;
                } else if(event.key == InputKeyDown) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->hex_mode = !app->hex_mode;
                    furi_mutex_release(app->mutex);
                    need_redraw = true;
                }
            }
        }

        if(!app->serial_busy) {
            if(uart_probe_drain_rx(app)) {
                need_redraw = true;
            }

            /* Advance baud rate automatically during Auto-Sweep if no lock yet */
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            bool do_step = app->auto_sweep &&
                           ((furi_get_tick() - app->last_switch_tick) >=
                            furi_ms_to_ticks(UART_PROBE_AUTO_DWELL_MS));
            size_t next_idx = (app->baud_index + 1u) % UART_PROBE_BAUD_COUNT;
            furi_mutex_release(app->mutex);

            if(do_step) {
                uart_probe_set_baud_index(app, next_idx);
                need_redraw = true;
            }
        }

        if(need_redraw) {
            view_port_update(app->view_port);
        }
    }

    if(app->serial) {
        furi_hal_serial_async_rx_stop(app->serial);
        furi_hal_serial_deinit(app->serial);
        furi_hal_serial_control_release(app->serial);
    }

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_stream_buffer_free(app->rx_stream);
    furi_message_queue_free(app->input_queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
