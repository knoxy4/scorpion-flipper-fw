/**
 * @file hw_bus_recon.c
 * @brief Scorpion Firmware by KNX - Authorized Hardware Bus & GPIO Pinout Auditor.
 *
 * Provides two real-time hardware reconnaissance modes on Flipper Zero's external header:
 *  1. I2C Bus Scanner (Pins C0=SCL, C1=SDA): sweeps valid 7-bit addresses (0x08..0x77)
 *     and fingerprints common embedded ICs (EEPROMs, RTCs, OLEDs, Secure Elements, Sensors).
 *  2. Live 8-Pin GPIO Logic Auditor: polls PA7, PA6, PA4, PB3, PB2, PC3, PC1, PC0 at 10 Hz
 *     with switchable input bias (Floating / Pull-Up / Pull-Down) to identify debug headers.
 */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_i2c.h>
#include <furi_hal_gpio.h>
#include <furi_hal_resources.h>
#include <gui/gui.h>
#include <input/input.h>
#include <stdio.h>
#include <string.h>

#define HW_RECON_I2C_FIRST_ADDR 0x08u
#define HW_RECON_I2C_LAST_ADDR  0x77u
#define HW_RECON_MAX_DEVICES    32u
#define HW_RECON_GPIO_COUNT     8u

/** Active UI tab mode */
typedef enum {
    ReconModeI2c = 0,
    ReconModeGpio = 1,
} ReconMode;

/** Selectable GPIO input pull configuration */
typedef enum {
    PullCfgFloat = 0,
    PullCfgUp = 1,
    PullCfgDown = 2,
    PullCfgCount = 3,
} PullCfg;

/** Descriptor mapping an external GPIO header pin to its physical label */
typedef struct {
    const GpioPin* pin;
    const char* label;
    uint8_t header_num;
} ReconGpioPin;

/** Application state protected by mutex */
typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* input_queue;
    ViewPort* view_port;
    Gui* gui;

    ReconMode mode;
    PullCfg pull_cfg;

    uint8_t i2c_addrs[HW_RECON_MAX_DEVICES];
    size_t i2c_count;
    size_t i2c_scroll;
    bool i2c_scanned;
    bool i2c_scanning;

    bool gpio_states[HW_RECON_GPIO_COUNT];
    bool running;
} HwBusReconApp;

static const ReconGpioPin kReconPins[HW_RECON_GPIO_COUNT] = {
    {&gpio_ext_pa7, "A7", 2},
    {&gpio_ext_pa6, "A6", 3},
    {&gpio_ext_pa4, "A4", 4},
    {&gpio_ext_pb3, "B3", 5},
    {&gpio_ext_pb2, "B2", 6},
    {&gpio_ext_pc3, "C3", 7},
    {&gpio_ext_pc1, "C1", 15},
    {&gpio_ext_pc0, "C0", 16},
};

/**
 * @brief Map a 7-bit I2C slave address to common embedded IC hints.
 *
 * @param addr 7-bit I2C address (0x08..0x77)
 * @return Short human-readable IC hint string
 */
static const char* hw_bus_recon_i2c_hint(uint8_t addr) {
    if(addr >= 0x50u && addr <= 0x57u) return "EEPROM 24Cxx";
    if(addr >= 0x20u && addr <= 0x27u) return "PCF8574/MCP23";
    if(addr >= 0x40u && addr <= 0x45u) return "INA219/PCA9685";
    switch(addr) {
    case 0x1Eu:
        return "HMC5883L Mag";
    case 0x3Cu:
    case 0x3Du:
        return "SSD1306 OLED";
    case 0x48u:
    case 0x49u:
        return "ADS1115/TMP102";
    case 0x5Au:
        return "CCS811/MPR121";
    case 0x60u:
        return "ATECC608 Crypto";
    case 0x68u:
        return "DS3231/MPU6050";
    case 0x69u:
        return "MPU6050/IMU";
    case 0x76u:
    case 0x77u:
        return "BME280/BMP280";
    default:
        return "Unknown I2C IC";
    }
}

/**
 * @brief Apply the selected GPIO input pull bias to all 8 external header pins.
 *
 * @param cfg Desired input pull configuration
 */
static void hw_bus_recon_apply_gpio_pull(PullCfg cfg) {
    GpioPull pull = GpioPullNo;
    if(cfg == PullCfgUp) {
        pull = GpioPullUp;
    } else if(cfg == PullCfgDown) {
        pull = GpioPullDown;
    }

    for(size_t i = 0; i < HW_RECON_GPIO_COUNT; i++) {
        furi_hal_gpio_init(kReconPins[i].pin, GpioModeInput, pull, GpioSpeedLow);
    }
}

/**
 * @brief Reset all 8 external GPIO pins safely back to Hi-Z Analog mode.
 */
static void hw_bus_recon_reset_gpio(void) {
    for(size_t i = 0; i < HW_RECON_GPIO_COUNT; i++) {
        furi_hal_gpio_init(kReconPins[i].pin, GpioModeAnalog, GpioPullNo, GpioSpeedLow);
    }
}

/**
 * @brief Execute a full 7-bit I2C bus sweep on Flipper's external I2C bus (C0=SCL, C1=SDA).
 *
 * @param app Pointer to application state
 */
static void hw_bus_recon_scan_i2c(HwBusReconApp* app) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->i2c_scanning = true;
    app->i2c_count = 0;
    app->i2c_scroll = 0;
    furi_mutex_release(app->mutex);
    view_port_update(app->view_port);

    /* Release GPIO pins C0/C1 before acquiring external I2C peripheral */
    hw_bus_recon_reset_gpio();

    uint8_t found[HW_RECON_MAX_DEVICES];
    size_t found_count = 0;

    furi_hal_i2c_acquire(&furi_hal_i2c_handle_external);
    for(uint8_t addr = HW_RECON_I2C_FIRST_ADDR; addr <= HW_RECON_I2C_LAST_ADDR; addr++) {
        if(furi_hal_i2c_is_device_ready(&furi_hal_i2c_handle_external, (uint8_t)(addr << 1), 5u)) {
            if(found_count < HW_RECON_MAX_DEVICES) {
                found[found_count++] = addr;
            }
        }
    }
    furi_hal_i2c_release(&furi_hal_i2c_handle_external);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    memcpy(app->i2c_addrs, found, found_count);
    app->i2c_count = found_count;
    app->i2c_scanned = true;
    app->i2c_scanning = false;
    furi_mutex_release(app->mutex);
    view_port_update(app->view_port);
}

/**
 * @brief Sample live logic levels on all 8 external GPIO pins.
 *
 * @param app Pointer to application state
 */
static void hw_bus_recon_sample_gpio(HwBusReconApp* app) {
    bool sampled[HW_RECON_GPIO_COUNT];
    for(size_t i = 0; i < HW_RECON_GPIO_COUNT; i++) {
        sampled[i] = furi_hal_gpio_read(kReconPins[i].pin);
    }

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    memcpy(app->gpio_states, sampled, sizeof(sampled));
    furi_mutex_release(app->mutex);
}

/**
 * @brief ViewPort draw callback rendering the Scorpion HW Bus Recon UI.
 *
 * @param canvas Target Flipper 128x64 canvas
 * @param ctx Pointer to HwBusReconApp instance
 */
static void hw_bus_recon_draw_callback(Canvas* canvas, void* ctx) {
    HwBusReconApp* app = (HwBusReconApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    canvas_clear(canvas);

    /* Top Scorpion header bar */
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, ColorWhite);
    canvas_set_font(canvas, FontSecondary);
    if(app->mode == ReconModeI2c) {
        canvas_draw_str(canvas, 3, 9, "SCORPION: I2C SCAN  [L/R]");
    } else {
        canvas_draw_str(canvas, 3, 9, "SCORPION: GPIO MAP  [L/R]");
    }
    canvas_set_color(canvas, ColorBlack);

    char line[40];

    if(app->mode == ReconModeI2c) {
        canvas_draw_str(canvas, 2, 21, "Bus: C0=SCL C1=SDA (Ext)");
        canvas_draw_line(canvas, 0, 23, 128, 23);

        if(app->i2c_scanning) {
            canvas_set_font(canvas, FontPrimary);
            canvas_draw_str(canvas, 12, 42, "Scanning I2C...");
            canvas_set_font(canvas, FontSecondary);
        } else if(!app->i2c_scanned) {
            canvas_draw_str(canvas, 4, 38, "Wire: GND + C0(SCL) C1");
            canvas_draw_str(canvas, 14, 50, "Press [OK] to Scan Bus");
        } else if(app->i2c_count == 0) {
            canvas_draw_str(canvas, 14, 37, "No I2C devices ACKed.");
            canvas_draw_str(canvas, 6, 48, "Check 3.3V / GND / pull");
        } else {
            snprintf(
                line,
                sizeof(line),
                "Found: %u  (U/D scroll)",
                (unsigned)app->i2c_count);
            canvas_draw_str(canvas, 2, 32, line);

            const size_t visible = 2;
            for(size_t i = 0; i < visible; i++) {
                size_t idx = app->i2c_scroll + i;
                if(idx >= app->i2c_count) break;
                uint8_t addr = app->i2c_addrs[idx];
                snprintf(
                    line,
                    sizeof(line),
                    "0x%02X  %s",
                    addr,
                    hw_bus_recon_i2c_hint(addr));
                canvas_draw_str(canvas, 4, (int32_t)(43 + i * 10), line);
            }
        }

        canvas_draw_line(canvas, 0, 54, 128, 54);
        canvas_draw_str(canvas, 2, 63, "[OK] Scan  [L/R] GPIO");
    } else {
        const char* pull_name = "FLOAT";
        if(app->pull_cfg == PullCfgUp) pull_name = "PULL-UP";
        else if(app->pull_cfg == PullCfgDown) pull_name = "PULL-DN";

        snprintf(line, sizeof(line), "Bias: %s   [OK] Cycle", pull_name);
        canvas_draw_str(canvas, 2, 21, line);
        canvas_draw_line(canvas, 0, 23, 128, 23);

        /* Render 2 columns x 4 rows of external GPIO pins */
        for(size_t i = 0; i < HW_RECON_GPIO_COUNT; i++) {
            int32_t col_x = (i < 4) ? 2 : 66;
            int32_t row_y = (int32_t)(32 + (i % 4) * 8);
            bool high = app->gpio_states[i];

            snprintf(
                line,
                sizeof(line),
                "P%02u %s:%s",
                (unsigned)kReconPins[i].header_num,
                kReconPins[i].label,
                high ? "HI" : "lo");
            canvas_draw_str(canvas, col_x, row_y, line);

            /* Visual logic indicator box */
            if(high) {
                canvas_draw_box(canvas, col_x + 54, row_y - 6, 6, 6);
            } else {
                canvas_draw_frame(canvas, col_x + 54, row_y - 6, 6, 6);
            }
        }
    }

    furi_mutex_release(app->mutex);
}

/**
 * @brief ViewPort input callback forwarding events to the app message queue.
 *
 * @param input_event Incoming Flipper D-pad/button event
 * @param ctx Pointer to HwBusReconApp instance
 */
static void hw_bus_recon_input_callback(InputEvent* input_event, void* ctx) {
    HwBusReconApp* app = (HwBusReconApp*)ctx;
    furi_message_queue_put(app->input_queue, input_event, FuriWaitForever);
}

/**
 * @brief Main entry point for Scorpion: HW Bus Recon FAP application.
 *
 * @param p Unused launch parameter
 * @return Exit status code (0 on clean shutdown)
 */
int32_t hw_bus_recon_app(void* p) {
    UNUSED(p);

    HwBusReconApp* app = malloc(sizeof(HwBusReconApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(HwBusReconApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->input_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->mode = ReconModeI2c;
    app->pull_cfg = PullCfgFloat;
    app->running = true;

    view_port_draw_callback_set(app->view_port, hw_bus_recon_draw_callback, app);
    view_port_input_callback_set(app->view_port, hw_bus_recon_input_callback, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent event;
    while(app->running) {
        FuriStatus status = furi_message_queue_get(app->input_queue, &event, 100);
        if(status == FuriStatusOk) {
            if(event.type == InputTypeShort || event.type == InputTypeRepeat) {
                if(event.key == InputKeyBack) {
                    app->running = false;
                } else if(event.key == InputKeyLeft || event.key == InputKeyRight) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->mode = (app->mode == ReconModeI2c) ? ReconModeGpio : ReconModeI2c;
                    ReconMode new_mode = app->mode;
                    PullCfg pull_cfg = app->pull_cfg;
                    furi_mutex_release(app->mutex);

                    if(new_mode == ReconModeGpio) {
                        hw_bus_recon_apply_gpio_pull(pull_cfg);
                        hw_bus_recon_sample_gpio(app);
                    } else {
                        hw_bus_recon_reset_gpio();
                    }
                    view_port_update(app->view_port);
                } else if(event.key == InputKeyOk) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    ReconMode cur_mode = app->mode;
                    furi_mutex_release(app->mutex);

                    if(cur_mode == ReconModeI2c) {
                        hw_bus_recon_scan_i2c(app);
                    } else {
                        furi_mutex_acquire(app->mutex, FuriWaitForever);
                        app->pull_cfg = (PullCfg)((app->pull_cfg + 1) % PullCfgCount);
                        PullCfg next_pull = app->pull_cfg;
                        furi_mutex_release(app->mutex);

                        hw_bus_recon_apply_gpio_pull(next_pull);
                        hw_bus_recon_sample_gpio(app);
                        view_port_update(app->view_port);
                    }
                } else if(event.key == InputKeyUp) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    if(app->mode == ReconModeI2c && app->i2c_scroll > 0) {
                        app->i2c_scroll--;
                    }
                    furi_mutex_release(app->mutex);
                    view_port_update(app->view_port);
                } else if(event.key == InputKeyDown) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    if(app->mode == ReconModeI2c && app->i2c_count > 2 &&
                       app->i2c_scroll + 2 < app->i2c_count) {
                        app->i2c_scroll++;
                    }
                    furi_mutex_release(app->mutex);
                    view_port_update(app->view_port);
                }
            }
        }

        /* Live-refresh GPIO pins at 10 Hz when in GPIO Audit mode */
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        bool in_gpio = (app->mode == ReconModeGpio);
        furi_mutex_release(app->mutex);
        if(in_gpio) {
            hw_bus_recon_sample_gpio(app);
            view_port_update(app->view_port);
        }
    }

    hw_bus_recon_reset_gpio();

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->input_queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
