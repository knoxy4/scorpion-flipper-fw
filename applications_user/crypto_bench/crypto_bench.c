/**
 * @file crypto_bench.c
 * @brief Scorpion Firmware by KNX - Hardware TRNG Key Generator & Entropy Bench.
 *
 * Uses Flipper Zero's STM32WB55 hardware true random number generator (furi_hal_random) to
 * generate unbiased lab passwords, AES-128 hex keys, and numeric tokens, validates TRNG bit
 * balance via a 2048-bit monobit health check, and supports explicit user-triggered USB HID
 * type-out onto your own workstation.
 */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_random.h>
#include <furi_hal_usb.h>
#include <furi_hal_usb_hid.h>
#include <gui/gui.h>
#include <input/input.h>
#include <stdio.h>
#include <string.h>

#define CRYPTO_BENCH_MAX_TOKEN_LEN 36u
#define CRYPTO_BENCH_SAMPLE_BYTES  256u

/** Generator output format */
typedef enum {
    CryptoModePass = 0,
    CryptoModeAes128Hex = 1,
    CryptoModePin12 = 2,
    CryptoModeCount = 3,
} CryptoMode;

/** Application state for Scorpion Crypto Bench */
typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* input_queue;
    ViewPort* view_port;
    Gui* gui;

    CryptoMode mode;
    char token[CRYPTO_BENCH_MAX_TOKEN_LEN];
    char status_msg[32];

    uint32_t ones_permille; /**< Hardware RNG 1-bit ratio in tenths of a percent (ideal: 500) */
    bool trng_pass;

    FuriHalUsbInterface* prev_usb_cfg;
    bool usb_hid_active;
    bool running;
} CryptoBenchApp;

static const char kPassAlphabet[] =
    "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-=?";
static const char kHexAlphabet[] = "0123456789ABCDEF";
static const char kPinAlphabet[] = "0123456789";

/**
 * @brief Sample an unbiased character from an alphabet using rejection sampling on HW TRNG.
 *
 * @param alphabet Null-terminated character set
 * @param alpha_len Length of character set (must be <= 255)
 * @return Uniformly random character from alphabet
 */
static char crypto_bench_uniform_char(const char* alphabet, size_t alpha_len) {
    uint8_t limit = (uint8_t)(256u - (256u % alpha_len));
    uint8_t raw = 0;
    do {
        furi_hal_random_fill_buf(&raw, 1u);
    } while(raw >= limit);
    return alphabet[raw % alpha_len];
}

/**
 * @brief Count set bits in a byte (popcount).
 *
 * @param b Input byte
 * @return Number of 1-bits (0..8)
 */
static uint8_t crypto_bench_popcount8(uint8_t b) {
    uint8_t count = 0;
    while(b) {
        count += (uint8_t)(b & 1u);
        b >>= 1u;
    }
    return count;
}

/**
 * @brief Run a 2048-bit hardware TRNG monobit balance check and regenerate active token.
 *
 * @param app Pointer to application state
 */
static void crypto_bench_regenerate(CryptoBenchApp* app) {
    /* 1. Hardware TRNG monobit balance audit over 256 fresh bytes (2048 bits) */
    uint8_t sample[CRYPTO_BENCH_SAMPLE_BYTES];
    furi_hal_random_fill_buf(sample, sizeof(sample));

    uint32_t ones = 0;
    for(size_t i = 0; i < sizeof(sample); i++) {
        ones += crypto_bench_popcount8(sample[i]);
    }
    const uint32_t total_bits = CRYPTO_BENCH_SAMPLE_BYTES * 8u;
    uint32_t permille = (ones * 1000u) / total_bits;
    bool pass = (permille >= 440u && permille <= 560u);

    /* 2. Generate credential according to active mode */
    char buf[CRYPTO_BENCH_MAX_TOKEN_LEN];
    memset(buf, 0, sizeof(buf));

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    CryptoMode mode = app->mode;
    furi_mutex_release(app->mutex);

    if(mode == CryptoModePass) {
        size_t alen = strlen(kPassAlphabet);
        for(size_t i = 0; i < 20u; i++) {
            buf[i] = crypto_bench_uniform_char(kPassAlphabet, alen);
        }
    } else if(mode == CryptoModeAes128Hex) {
        uint8_t raw[16];
        furi_hal_random_fill_buf(raw, sizeof(raw));
        for(size_t i = 0; i < 16u; i++) {
            buf[i * 2u] = kHexAlphabet[(raw[i] >> 4u) & 0x0Fu];
            buf[i * 2u + 1u] = kHexAlphabet[raw[i] & 0x0Fu];
        }
    } else {
        size_t alen = strlen(kPinAlphabet);
        for(size_t i = 0; i < 12u; i++) {
            buf[i] = crypto_bench_uniform_char(kPinAlphabet, alen);
        }
    }

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    memcpy(app->token, buf, sizeof(app->token));
    app->ones_permille = permille;
    app->trng_pass = pass;
    snprintf(app->status_msg, sizeof(app->status_msg), "Fresh HW TRNG Ready");
    furi_mutex_release(app->mutex);
}

/**
 * @brief Explicitly type the active token over USB HID keyboard to the user's host PC.
 *
 * @param app Pointer to application state
 */
static void crypto_bench_type_usb_hid(CryptoBenchApp* app) {
    char token_copy[CRYPTO_BENCH_MAX_TOKEN_LEN];

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    memcpy(token_copy, app->token, sizeof(token_copy));
    snprintf(app->status_msg, sizeof(app->status_msg), "Switching USB->HID...");
    furi_mutex_release(app->mutex);
    view_port_update(app->view_port);

    if(!app->usb_hid_active) {
        if(furi_hal_usb_is_locked()) {
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            snprintf(app->status_msg, sizeof(app->status_msg), "USB Locked by System");
            furi_mutex_release(app->mutex);
            return;
        }
        app->prev_usb_cfg = furi_hal_usb_get_config();
        furi_hal_usb_set_config(&usb_hid, NULL);
        app->usb_hid_active = true;

        /* Wait up to 1.5s for host USB HID enumeration */
        for(uint32_t i = 0; i < 30u && !furi_hal_hid_is_connected(); i++) {
            furi_delay_ms(50u);
        }
    }

    if(!furi_hal_hid_is_connected()) {
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        snprintf(app->status_msg, sizeof(app->status_msg), "USB HID Not Connected");
        furi_mutex_release(app->mutex);
        return;
    }

    size_t len = strlen(token_copy);
    for(size_t i = 0; i < len; i++) {
        uint8_t ch = (uint8_t)token_copy[i];
        if(ch < (sizeof(hid_asciimap) / sizeof(hid_asciimap[0]))) {
            uint16_t keycode = hid_asciimap[ch];
            if(keycode != HID_KEYBOARD_NONE) {
                furi_hal_hid_kb_press(keycode);
                furi_delay_ms(12u);
                furi_hal_hid_kb_release(keycode);
                furi_delay_ms(10u);
            }
        }
    }
    furi_hal_hid_kb_release_all();

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    snprintf(app->status_msg, sizeof(app->status_msg), "Typed %u chars via USB!", (unsigned)len);
    furi_mutex_release(app->mutex);
}

/**
 * @brief ViewPort draw callback rendering Scorpion Crypto Bench UI.
 *
 * @param canvas Target 128x64 canvas
 * @param ctx Pointer to CryptoBenchApp instance
 */
static void crypto_bench_draw_callback(Canvas* canvas, void* ctx) {
    CryptoBenchApp* app = (CryptoBenchApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    canvas_clear(canvas);

    /* Scorpion header bar */
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, ColorWhite);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 3, 9, "SCORPION: CRYPTO BENCH");
    canvas_set_color(canvas, ColorBlack);

    const char* mode_label = "PASS-20";
    if(app->mode == CryptoModeAes128Hex) mode_label = "AES-128 HEX";
    else if(app->mode == CryptoModePin12) mode_label = "PIN-12";

    char line[48];
    snprintf(
        line,
        sizeof(line),
        "%s | 1s:%lu.%lu%% %s",
        mode_label,
        (unsigned long)(app->ones_permille / 10u),
        (unsigned long)(app->ones_permille % 10u),
        app->trng_pass ? "OK" : "CHK");
    canvas_draw_str(canvas, 2, 21, line);
    canvas_draw_line(canvas, 0, 23, 128, 23);

    /* Split generated token neatly across 2 framed rows for readability */
    canvas_draw_frame(canvas, 2, 25, 124, 21);
    char row1[19] = {0};
    char row2[19] = {0};
    size_t tlen = strlen(app->token);
    size_t split = (tlen > 16u) ? 16u : tlen;
    memcpy(row1, app->token, split);
    if(tlen > split) {
        size_t rem = tlen - split;
        if(rem > 16u) rem = 16u;
        memcpy(row2, app->token + split, rem);
    }

    canvas_draw_str(canvas, 6, 34, row1);
    if(row2[0] != '\0') {
        canvas_draw_str(canvas, 6, 43, row2);
    }

    canvas_draw_str(canvas, 2, 54, app->status_msg);
    canvas_draw_str(canvas, 2, 63, "[OK]New [L/R]Mode [U]USB");

    furi_mutex_release(app->mutex);
}

/**
 * @brief ViewPort input callback enqueuing key events.
 *
 * @param input_event Incoming button event
 * @param ctx Pointer to CryptoBenchApp instance
 */
static void crypto_bench_input_callback(InputEvent* input_event, void* ctx) {
    CryptoBenchApp* app = (CryptoBenchApp*)ctx;
    furi_message_queue_put(app->input_queue, input_event, FuriWaitForever);
}

/**
 * @brief Main entry point for Scorpion: Crypto Bench FAP application.
 *
 * @param p Unused launch argument
 * @return Exit status code (0 on clean shutdown)
 */
int32_t crypto_bench_app(void* p) {
    UNUSED(p);

    CryptoBenchApp* app = malloc(sizeof(CryptoBenchApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(CryptoBenchApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->input_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->mode = CryptoModePass;
    app->running = true;

    crypto_bench_regenerate(app);

    view_port_draw_callback_set(app->view_port, crypto_bench_draw_callback, app);
    view_port_input_callback_set(app->view_port, crypto_bench_input_callback, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent event;
    while(app->running) {
        if(furi_message_queue_get(app->input_queue, &event, 200) == FuriStatusOk) {
            if(event.type == InputTypeShort) {
                if(event.key == InputKeyBack) {
                    app->running = false;
                } else if(event.key == InputKeyOk) {
                    crypto_bench_regenerate(app);
                    view_port_update(app->view_port);
                } else if(event.key == InputKeyLeft) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->mode = (CryptoMode)((app->mode + CryptoModeCount - 1u) % CryptoModeCount);
                    furi_mutex_release(app->mutex);
                    crypto_bench_regenerate(app);
                    view_port_update(app->view_port);
                } else if(event.key == InputKeyRight) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->mode = (CryptoMode)((app->mode + 1u) % CryptoModeCount);
                    furi_mutex_release(app->mutex);
                    crypto_bench_regenerate(app);
                    view_port_update(app->view_port);
                } else if(event.key == InputKeyUp) {
                    crypto_bench_type_usb_hid(app);
                    view_port_update(app->view_port);
                }
            }
        }
    }

    /* Restore original USB profile cleanly if HID was activated */
    if(app->usb_hid_active && app->prev_usb_cfg != NULL) {
        furi_hal_hid_kb_release_all();
        furi_hal_usb_set_config(app->prev_usb_cfg, NULL);
    }

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->input_queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
