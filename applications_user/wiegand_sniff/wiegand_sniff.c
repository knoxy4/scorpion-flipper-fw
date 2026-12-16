/**
 * @file wiegand_sniff.c
 * @brief Scorpion Firmware by KNX - GPIO Wiegand D0/D1 Sniffer & Format Decoder.
 *
 * Connects to a physical access reader's Wiegand data lines on Flipper's external GPIO header:
 *   - Pin 4 (PA4) = D0 (Data 0 / Green wire)
 *   - Pin 2 (PA7) = D1 (Data 1 / White wire)
 *   - Pin 8/11/18 = GND (Black wire)
 *
 * Uses falling-edge EXTI interrupts with 25 ms inter-frame timeout to decode W26 (Standard HID
 * 26-bit), W34 (34-bit), W35 (Corporate 1000), W37, and raw bitframes, verifying even/odd
 * parity and displaying Facility Code, Card Number, and raw hex payload.
 */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_gpio.h>
#include <furi_hal_resources.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <stdio.h>
#include <string.h>

#define WIEGAND_D0_PIN       (&gpio_ext_pa4) /* Header Pin 4 */
#define WIEGAND_D1_PIN       (&gpio_ext_pa7) /* Header Pin 2 */
#define WIEGAND_MAX_BITS     64u
#define WIEGAND_FRAME_GAP_MS 30u

/** Application state for Scorpion Wiegand Sniffer */
typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* input_queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;

    /* Live IRQ accumulator (volatile, accessed from EXTI ISR + main loop) */
    volatile uint64_t irq_bits;
    volatile uint8_t irq_count;
    volatile uint32_t irq_last_tick;

    /* Latched decoded frame */
    bool has_frame;
    uint8_t frame_bits_len;
    uint64_t frame_bits;
    uint32_t capture_count;
    char fmt_line[32];
    char fc_id_line[36];
    char hex_line[36];
    char parity_line[32];

    bool running;
} WiegandSniffApp;

/**
 * @brief Count 1-bits in a 64-bit value (used for Wiegand even/odd parity verification).
 *
 * @param v Input bitfield
 * @return Number of set bits
 */
static uint8_t wiegand_popcount64(uint64_t v) {
    uint8_t c = 0;
    while(v) {
        c += (uint8_t)(v & 1ULL);
        v >>= 1u;
    }
    return c;
}

/**
 * @brief Falling-edge EXTI callback for Wiegand D0 line (shifts in a 0 bit).
 */
static void wiegand_d0_irq_cb(void* ctx) {
    WiegandSniffApp* app = (WiegandSniffApp*)ctx;
    if(app->irq_count < WIEGAND_MAX_BITS) {
        app->irq_bits = (app->irq_bits << 1u);
        app->irq_count++;
    }
    app->irq_last_tick = furi_get_tick();
}

/**
 * @brief Falling-edge EXTI callback for Wiegand D1 line (shifts in a 1 bit).
 */
static void wiegand_d1_irq_cb(void* ctx) {
    WiegandSniffApp* app = (WiegandSniffApp*)ctx;
    if(app->irq_count < WIEGAND_MAX_BITS) {
        app->irq_bits = (app->irq_bits << 1u) | 1ULL;
        app->irq_count++;
    }
    app->irq_last_tick = furi_get_tick();
}

/**
 * @brief Decode a completed Wiegand bit frame into format, FC/Card ID, parity, and raw hex.
 *
 * @param app Application state
 * @param bits Captured MSB-first bitfield
 * @param nbits Number of captured bits
 */
static void wiegand_decode_frame(WiegandSniffApp* app, uint64_t bits, uint8_t nbits) {
    char fmt[32] = {0};
    char fcid[36] = {0};
    char hex[36] = {0};
    char par[32] = {0};

    if((bits >> 32u) != 0ULL) {
        snprintf(
            hex,
            sizeof(hex),
            "HEX: 0x%lX%08lX",
            (unsigned long)(bits >> 32u),
            (unsigned long)(bits & 0xFFFFFFFFULL));
    } else {
        snprintf(hex, sizeof(hex), "HEX: 0x%08lX", (unsigned long)(bits & 0xFFFFFFFFULL));
    }

    if(nbits == 26u) {
        uint8_t fc = (uint8_t)((bits >> 17u) & 0xFFu);
        uint16_t card = (uint16_t)((bits >> 1u) & 0xFFFFu);
        /* W26: Bit 25 = Even parity over upper 12 data bits; Bit 0 = Odd parity over lower 12 */
        uint8_t upper_ones = wiegand_popcount64((bits >> 13u) & 0x1FFFu);
        uint8_t lower_ones = wiegand_popcount64(bits & 0x1FFFu);
        bool p_ok = ((upper_ones % 2u) == 0u) && ((lower_ones % 2u) == 1u);

        snprintf(fmt, sizeof(fmt), "FMT: W26 (HID H10301)");
        snprintf(fcid, sizeof(fcid), "FC:%u  ID:%u", (unsigned)fc, (unsigned)card);
        snprintf(par, sizeof(par), "Parity: %s (26b)", p_ok ? "VALID OK" : "MISMATCH!");
    } else if(nbits == 34u) {
        uint16_t fc = (uint16_t)((bits >> 17u) & 0xFFFFu);
        uint16_t card = (uint16_t)((bits >> 1u) & 0xFFFFu);
        uint8_t upper_ones = wiegand_popcount64((bits >> 17u) & 0x1FFFFu);
        uint8_t lower_ones = wiegand_popcount64(bits & 0x1FFFFu);
        bool p_ok = ((upper_ones % 2u) == 0u) && ((lower_ones % 2u) == 1u);

        snprintf(fmt, sizeof(fmt), "FMT: W34 (34-Bit)");
        snprintf(fcid, sizeof(fcid), "FC:%u  ID:%u", (unsigned)fc, (unsigned)card);
        snprintf(par, sizeof(par), "Parity: %s (34b)", p_ok ? "VALID OK" : "MISMATCH!");
    } else if(nbits == 35u) {
        uint16_t fc = (uint16_t)((bits >> 21u) & 0x0FFFu);
        uint32_t card = (uint32_t)((bits >> 1u) & 0xFFFFFu);
        snprintf(fmt, sizeof(fmt), "FMT: W35 (Corp 1000)");
        snprintf(fcid, sizeof(fcid), "FC:%u ID:%lu", (unsigned)fc, (unsigned long)card);
        snprintf(par, sizeof(par), "Captured 35-bit frame");
    } else if(nbits == 37u) {
        uint16_t fc = (uint16_t)((bits >> 20u) & 0xFFFFu);
        uint32_t card = (uint32_t)((bits >> 1u) & 0x7FFFFu);
        snprintf(fmt, sizeof(fmt), "FMT: W37 (H10304)");
        snprintf(fcid, sizeof(fcid), "FC:%u ID:%lu", (unsigned)fc, (unsigned long)card);
        snprintf(par, sizeof(par), "Captured 37-bit frame");
    } else {
        snprintf(fmt, sizeof(fmt), "FMT: RAW (%u-Bit)", (unsigned)nbits);
        snprintf(fcid, sizeof(fcid), "Val: %lu", (unsigned long)(bits & 0xFFFFFFFFULL));
        snprintf(par, sizeof(par), "Non-standard bit length");
    }

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->has_frame = true;
    app->frame_bits = bits;
    app->frame_bits_len = nbits;
    app->capture_count++;
    snprintf(app->fmt_line, sizeof(app->fmt_line), "%s", fmt);
    snprintf(app->fc_id_line, sizeof(app->fc_id_line), "%s", fcid);
    snprintf(app->hex_line, sizeof(app->hex_line), "%s", hex);
    snprintf(app->parity_line, sizeof(app->parity_line), "%s", par);
    furi_mutex_release(app->mutex);

    notification_message(app->notifications, &sequence_success);
}

/**
 * @brief Draw callback rendering Scorpion Wiegand Sniffer HUD.
 */
static void wiegand_draw_cb(Canvas* canvas, void* ctx) {
    WiegandSniffApp* app = (WiegandSniffApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    canvas_clear(canvas);

    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, ColorWhite);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 3, 9, "SCORPION: WIEGAND SNIFF");
    canvas_set_color(canvas, ColorBlack);

    if(!app->has_frame) {
        canvas_draw_frame(canvas, 2, 15, 124, 36);
        canvas_draw_str(canvas, 6, 25, "A4=D0 A7=D1 GND 5Vmax");
        canvas_draw_str(canvas, 6, 36, "Watch W26/W34/W35/W37");
        canvas_draw_str(canvas, 6, 46, "Tap card on wired rdr");
    } else {
        canvas_draw_str(canvas, 2, 21, app->fmt_line);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 2, 33, app->fc_id_line);
        canvas_set_font(canvas, FontSecondary);
        canvas_draw_str(canvas, 2, 43, app->parity_line);
        canvas_draw_str(canvas, 2, 52, app->hex_line);
    }

    canvas_draw_line(canvas, 0, 54, 128, 54);
    char foot[36];
    snprintf(foot, sizeof(foot), "[OK] Clear  Cap:#%lu", (unsigned long)app->capture_count);
    canvas_draw_str(canvas, 2, 63, foot);

    furi_mutex_release(app->mutex);
}

/**
 * @brief Input callback enqueuing button events.
 */
static void wiegand_input_cb(InputEvent* input_event, void* ctx) {
    WiegandSniffApp* app = (WiegandSniffApp*)ctx;
    furi_message_queue_put(app->input_queue, input_event, FuriWaitForever);
}

/**
 * @brief Main entry point for Scorpion: Wiegand Sniff FAP application.
 */
int32_t wiegand_sniff_app(void* p) {
    UNUSED(p);

    WiegandSniffApp* app = malloc(sizeof(WiegandSniffApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(WiegandSniffApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->input_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->running = true;

    /* Configure D0 (PA4) & D1 (PA7) as falling-edge interrupts with internal pull-up */
    furi_hal_gpio_init(WIEGAND_D0_PIN, GpioModeInterruptFall, GpioPullUp, GpioSpeedHigh);
    furi_hal_gpio_init(WIEGAND_D1_PIN, GpioModeInterruptFall, GpioPullUp, GpioSpeedHigh);
    furi_hal_gpio_add_int_callback(WIEGAND_D0_PIN, wiegand_d0_irq_cb, app);
    furi_hal_gpio_add_int_callback(WIEGAND_D1_PIN, wiegand_d1_irq_cb, app);

    view_port_draw_callback_set(app->view_port, wiegand_draw_cb, app);
    view_port_input_callback_set(app->view_port, wiegand_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent event;
    while(app->running) {
        if(furi_message_queue_get(app->input_queue, &event, 20) == FuriStatusOk) {
            if(event.type == InputTypeShort) {
                if(event.key == InputKeyBack) {
                    app->running = false;
                } else if(event.key == InputKeyOk) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->has_frame = false;
                    furi_mutex_release(app->mutex);
                    view_port_update(app->view_port);
                }
            }
        }

        /* Check if a Wiegand bitburst has finished (gap >= 30 ms) */
        if(app->irq_count > 0u) {
            uint32_t elapsed = furi_get_tick() - app->irq_last_tick;
            if(elapsed >= furi_ms_to_ticks(WIEGAND_FRAME_GAP_MS)) {
                furi_hal_gpio_disable_int_callback(WIEGAND_D0_PIN);
                furi_hal_gpio_disable_int_callback(WIEGAND_D1_PIN);
                uint64_t bits = app->irq_bits;
                uint8_t nbits = app->irq_count;
                app->irq_bits = 0;
                app->irq_count = 0;
                furi_hal_gpio_enable_int_callback(WIEGAND_D0_PIN);
                furi_hal_gpio_enable_int_callback(WIEGAND_D1_PIN);

                if(nbits >= 4u) {
                    wiegand_decode_frame(app, bits, nbits);
                    view_port_update(app->view_port);
                }
            }
        }
    }

    furi_hal_gpio_remove_int_callback(WIEGAND_D0_PIN);
    furi_hal_gpio_remove_int_callback(WIEGAND_D1_PIN);
    furi_hal_gpio_init(WIEGAND_D0_PIN, GpioModeAnalog, GpioPullNo, GpioSpeedLow);
    furi_hal_gpio_init(WIEGAND_D1_PIN, GpioModeAnalog, GpioPullNo, GpioSpeedLow);

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->input_queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
