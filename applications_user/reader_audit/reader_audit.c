/**
 * @file reader_audit.c
 * @brief Scorpion Firmware by KNX - Passive Dual-Band Access Reader Vulnerability Assessor.
 *
 * Strictly passive, read-only security posture assessment for your own access readers:
 *  - Never brute-forces, fuzzes, or replays credentials.
 *  - Cleanly time-multiplexes Flipper's 125 kHz LF field detector and 13.56 MHz HF NFC listener
 *    (never holding both simultaneously, avoiding the shared TIM1 and gpio_nfc_irq_rfid_pull
 *    hardware conflict on STM32WB55).
 *  - Modes ([L/R]): AUTO DUAL (alternates LF 350 ms / HF 900 ms), 125 kHz ONLY, 13.56 MHz ONLY.
 *  - Grades reader posture (A..F) and exports CSV reports to /ext/scorpion_logs/reader_audit.csv.
 */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_rfid.h>
#include <furi_hal_rtc.h>
#include <datetime/datetime.h>
#include <gui/gui.h>
#include <input/input.h>
#include <storage/storage.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <toolbox/bit_buffer.h>
#include <nfc/nfc.h>
#include <nfc/nfc_listener.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a_listener.h>
#include <stdio.h>
#include <string.h>

#define READER_AUDIT_LOG_DIR  "/ext/scorpion_logs"
#define READER_AUDIT_LOG_FILE "/ext/scorpion_logs/reader_audit.csv"
#define READER_LF_DWELL_MS    350u
#define READER_HF_DWELL_MS    900u

/** Selectable passive listening band mode */
typedef enum {
    ListenModeAuto = 0,
    ListenModeLfOnly = 1,
    ListenModeHfOnly = 2,
    ListenModeCount = 3,
} ListenMode;

/** Active hardware peripheral (mutually exclusive to respect shared TIM1/IRQ pin) */
typedef enum {
    ActiveHwNone = 0,
    ActiveHwLf = 1,
    ActiveHwHf = 2,
} ActiveHw;

/** Observed HF 13.56 MHz reader authentication behavior */
typedef enum {
    HfPostureNone = 0,
    HfPostureUidOnly = 1,
    HfPosturePlainRead = 2,
    HfPostureCrypto1 = 3,
    HfPostureIso4Smart = 4,
} HfPosture;

/** Application state for Scorpion Reader Audit */
typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* input_queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;

    /* Mutually exclusive RF backends */
    ListenMode mode;
    ActiveHw active_hw;
    uint32_t phase_start_tick;
    Nfc* nfc;
    NfcListener* listener;
    Iso14443_3aData* dummy_card;

    /* Live Passive Telemetry */
    bool lf_detected;
    uint32_t lf_freq_hz;

    bool hf_detected;
    HfPosture hf_posture;
    uint8_t hf_first_cmd;

    /* Computed Vulnerability Grade & Verdict */
    char grade[4];
    char verdict[36];
    char finding_1[36];
    char finding_2[36];
    char status[36];

    uint8_t anim_tick;
    bool stealth_hud;
    bool running;
} ReaderAuditApp;

/**
 * @brief Recompute reader security grade (A..F) and defensive findings from passive telemetry.
 *
 * @param app Pointer to ReaderAuditApp (caller MUST hold app->mutex)
 */
static void reader_audit_evaluate_locked(ReaderAuditApp* app) {
    if(!app->lf_detected && !app->hf_detected) {
        snprintf(app->grade, sizeof(app->grade), "--");
        snprintf(app->verdict, sizeof(app->verdict), "Hold to wall reader");
        snprintf(
            app->finding_1,
            sizeof(app->finding_1),
            (app->mode == ListenModeHfOnly) ? "LF 125kHz: Paused (HF)" : "LF 125kHz: Listening...");
        snprintf(
            app->finding_2,
            sizeof(app->finding_2),
            (app->mode == ListenModeLfOnly) ? "HF 13.56M: Paused (LF)" : "HF 13.56M: Listening...");
        return;
    }

    if(app->lf_detected) {
        snprintf(
            app->finding_1,
            sizeof(app->finding_1),
            "[!] LF %lu.%lukHz ACTIVE",
            (unsigned long)(app->lf_freq_hz / 1000u),
            (unsigned long)((app->lf_freq_hz % 1000u) / 100u));
    } else {
        snprintf(app->finding_1, sizeof(app->finding_1), "[OK] No 125kHz LF Field");
    }

    if(!app->hf_detected) {
        snprintf(app->finding_2, sizeof(app->finding_2), "HF 13.56M: None detected");
    } else if(app->hf_posture == HfPostureIso4Smart) {
        snprintf(app->finding_2, sizeof(app->finding_2), "[OK] HF Asks ISO-4 (RATS)");
    } else if(app->hf_posture == HfPostureCrypto1) {
        snprintf(app->finding_2, sizeof(app->finding_2), "[!] HF Asks Crypto-1!");
    } else if(app->hf_posture == HfPosturePlainRead) {
        snprintf(app->finding_2, sizeof(app->finding_2), "[!] HF Plain Read (0x30)");
    } else {
        snprintf(app->finding_2, sizeof(app->finding_2), "[!] HF UID-Only (No Auth)");
    }

    if(app->lf_detected && !app->hf_detected) {
        snprintf(app->grade, sizeof(app->grade), "F");
        snprintf(app->verdict, sizeof(app->verdict), "VULN: 125kHz Only");
    } else if(app->lf_detected && app->hf_detected) {
        snprintf(app->grade, sizeof(app->grade), "D");
        snprintf(app->verdict, sizeof(app->verdict), "VULN: Dual-Band LF");
    } else if(app->hf_posture == HfPostureIso4Smart) {
        snprintf(app->grade, sizeof(app->grade), "A");
        snprintf(app->verdict, sizeof(app->verdict), "GOOD: SmartCard");
    } else if(app->hf_posture == HfPostureCrypto1) {
        snprintf(app->grade, sizeof(app->grade), "D");
        snprintf(app->verdict, sizeof(app->verdict), "VULN: Crypto-1");
    } else if(app->hf_posture == HfPosturePlainRead) {
        snprintf(app->grade, sizeof(app->grade), "D");
        snprintf(app->verdict, sizeof(app->verdict), "VULN: Plain Read");
    } else {
        snprintf(app->grade, sizeof(app->grade), "F");
        snprintf(app->verdict, sizeof(app->verdict), "VULN: UID-Only!");
    }
}

/**
 * @brief Passive ISO14443-3A listener callback inspecting the reader's requested auth command.
 */
static NfcCommand reader_audit_nfc_cb(NfcGenericEvent event, void* ctx) {
    ReaderAuditApp* app = (ReaderAuditApp*)ctx;
    const Iso14443_3aListenerEvent* iso_evt = (const Iso14443_3aListenerEvent*)event.event_data;

    if(iso_evt->type == Iso14443_3aListenerEventTypeReceivedStandardFrame ||
       iso_evt->type == Iso14443_3aListenerEventTypeReceivedData) {
        const BitBuffer* rx = iso_evt->data ? iso_evt->data->buffer : NULL;
        uint8_t cmd = 0;
        bool has_cmd = (rx != NULL && bit_buffer_get_size_bytes(rx) > 0u);
        if(has_cmd) {
            cmd = bit_buffer_get_byte(rx, 0u);
        }

        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->hf_detected = true;

        if(has_cmd) {
            app->hf_first_cmd = cmd;
            if(cmd == 0xE0u) {
                app->hf_posture = HfPostureIso4Smart;
            } else if((cmd == 0x60u || cmd == 0x61u) && app->hf_posture != HfPostureIso4Smart) {
                app->hf_posture = HfPostureCrypto1;
            } else if(cmd == 0x30u && app->hf_posture < HfPosturePlainRead) {
                app->hf_posture = HfPosturePlainRead;
            } else if(app->hf_posture == HfPostureNone) {
                app->hf_posture = HfPostureUidOnly;
            }
        } else if(app->hf_posture == HfPostureNone) {
            app->hf_posture = HfPostureUidOnly;
        }

        reader_audit_evaluate_locked(app);
        furi_mutex_release(app->mutex);
    } else if(iso_evt->type == Iso14443_3aListenerEventTypeHalted ||
              iso_evt->type == Iso14443_3aListenerEventTypeFieldOff) {
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->hf_detected = true;
        if(app->hf_posture == HfPostureNone) {
            app->hf_posture = HfPostureUidOnly;
        }
        reader_audit_evaluate_locked(app);
        furi_mutex_release(app->mutex);
    }

    return NfcCommandContinue;
}

/**
 * @brief Cleanly stop whichever RF peripheral (LF or HF) is currently active.
 */
static void reader_audit_stop_hw(ReaderAuditApp* app) {
    if(app->active_hw == ActiveHwLf) {
        furi_hal_rfid_field_detect_stop();
    } else if(app->active_hw == ActiveHwHf) {
        if(app->listener) {
            nfc_listener_stop(app->listener);
            nfc_listener_free(app->listener);
            app->listener = NULL;
        }
        if(app->nfc) {
            nfc_free(app->nfc);
            app->nfc = NULL;
        }
    }
    app->active_hw = ActiveHwNone;
}

/**
 * @brief Exclusively activate either the 125 kHz LF carrier detector or 13.56 MHz HF listener.
 */
static void reader_audit_activate_hw(ReaderAuditApp* app, ActiveHw target) {
    if(app->active_hw == target) return;
    reader_audit_stop_hw(app);

    if(target == ActiveHwLf) {
        furi_hal_rfid_field_detect_start();
        app->active_hw = ActiveHwLf;
    } else if(target == ActiveHwHf) {
        app->nfc = nfc_alloc();
        if(app->nfc) {
            app->listener =
                nfc_listener_alloc(app->nfc, NfcProtocolIso14443_3a, app->dummy_card);
            if(app->listener) {
                nfc_listener_start(app->listener, reader_audit_nfc_cb, app);
                app->active_hw = ActiveHwHf;
            } else {
                nfc_free(app->nfc);
                app->nfc = NULL;
            }
        }
    }
    app->phase_start_tick = furi_get_tick();
}

/**
 * @brief Export the current passive reader vulnerability assessment to /ext/scorpion_logs/.
 */
static void reader_audit_save_csv(ReaderAuditApp* app) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    if(!app->lf_detected && !app->hf_detected) {
        snprintf(app->status, sizeof(app->status), "Nothing detected yet");
        furi_mutex_release(app->mutex);
        return;
    }

    uint32_t lf_hz = app->lf_detected ? app->lf_freq_hz : 0u;
    bool hf = app->hf_detected;
    HfPosture posture = app->hf_posture;
    char grade_cp[4];
    char verdict_cp[36];
    snprintf(grade_cp, sizeof(grade_cp), "%s", app->grade);
    snprintf(verdict_cp, sizeof(verdict_cp), "%s", app->verdict);
    furi_mutex_release(app->mutex);

    const char* hf_str = "NONE";
    if(hf) {
        if(posture == HfPostureIso4Smart) hf_str = "ISO4_RATS";
        else if(posture == HfPostureCrypto1) hf_str = "CRYPTO1_AUTH";
        else if(posture == HfPosturePlainRead) hf_str = "PLAIN_READ";
        else hf_str = "UID_ONLY";
    }

    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    Storage* storage = furi_record_open(RECORD_STORAGE);
    storage_simply_mkdir(storage, READER_AUDIT_LOG_DIR);
    File* file = storage_file_alloc(storage);

    bool existed = storage_file_exists(storage, READER_AUDIT_LOG_FILE);
    bool ok = false;
    if(storage_file_open(file, READER_AUDIT_LOG_FILE, FSAM_WRITE, FSOM_OPEN_APPEND)) {
        if(!existed) {
            const char* header = "Timestamp,LF_Hz,HF_Posture,Grade,Verdict\n";
            storage_file_write(file, header, strlen(header));
        }
        char row[128];
        int n = snprintf(
            row,
            sizeof(row),
            "%04u-%02u-%02u %02u:%02u:%02u,%lu,%s,%s,\"%s\"\n",
            (unsigned)dt.year,
            (unsigned)dt.month,
            (unsigned)dt.day,
            (unsigned)dt.hour,
            (unsigned)dt.minute,
            (unsigned)dt.second,
            (unsigned long)lf_hz,
            hf_str,
            grade_cp,
            verdict_cp);
        if(n > 0) {
            ok = (storage_file_write(file, row, (size_t)n) == (size_t)n);
        }
        storage_file_close(file);
    }

    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    snprintf(
        app->status,
        sizeof(app->status),
        "%s",
        ok ? "Saved -> reader_audit.csv" : "SD Save Failed");
    furi_mutex_release(app->mutex);

    if(ok) notification_message(app->notifications, &sequence_success);
}

/**
 * @brief Reset latched reader findings for auditing the next wall reader.
 */
static void reader_audit_reset(ReaderAuditApp* app) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->lf_detected = false;
    app->lf_freq_hz = 0;
    app->hf_detected = false;
    app->hf_posture = HfPostureNone;
    app->hf_first_cmd = 0;
    app->status[0] = '\0';
    reader_audit_evaluate_locked(app);
    furi_mutex_release(app->mutex);
}

static bool reader_audit_load_stealth(void) {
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
 * @brief Draw callback rendering Scorpion Reader Audit passive scanner HUD.
 */
static void reader_audit_draw_cb(Canvas* canvas, void* ctx) {
    ReaderAuditApp* app = (ReaderAuditApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    Color fg = app->stealth_hud ? ColorWhite : ColorBlack;
    Color bg = app->stealth_hud ? ColorBlack : ColorWhite;

    canvas_set_color(canvas, bg);
    canvas_draw_box(canvas, 0, 0, 128, 64);

    canvas_set_color(canvas, fg);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, bg);
    canvas_set_font(canvas, FontSecondary);
    const char* hdr = "SCORPION: READER [AUTO]";
    if(app->mode == ListenModeLfOnly) hdr = "SCORPION: READER [125k]";
    else if(app->mode == ListenModeHfOnly) hdr = "SCORPION: READER [13.56]";
    canvas_draw_str(canvas, 3, 9, hdr);
    canvas_set_color(canvas, fg);

    /* Big Grade Box on top-right */
    canvas_draw_box(canvas, 106, 14, 20, 17);
    canvas_set_color(canvas, bg);
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str(canvas, (strlen(app->grade) > 1) ? 109 : 112, 26, app->grade);
    canvas_set_color(canvas, fg);
    canvas_set_font(canvas, FontSecondary);

    canvas_draw_str(canvas, 2, 22, app->verdict);

    if(!app->lf_detected && !app->hf_detected) {
        canvas_draw_frame(canvas, 2, 26, 98, 5);
        int32_t bx = 4 + ((app->anim_tick * 8) % 80);
        canvas_draw_box(canvas, bx, 28, 14, 1);
    } else if(app->status[0] != '\0') {
        canvas_draw_str(canvas, 2, 31, app->status);
    } else {
        char meta[32];
        snprintf(
            meta,
            sizeof(meta),
            "Band:%s | Cmd:0x%02X",
            (app->active_hw == ActiveHwLf) ? "LF" : "HF",
            (unsigned)app->hf_first_cmd);
        canvas_draw_str(canvas, 2, 31, meta);
    }

    canvas_draw_line(canvas, 0, 34, 128, 34);
    canvas_draw_str(canvas, 2, 43, app->finding_1);
    canvas_draw_str(canvas, 2, 52, app->finding_2);

    canvas_draw_line(canvas, 0, 54, 128, 54);
    canvas_draw_str(canvas, 2, 63, "[OK]Clr [U]CSV [L/R]Band");

    furi_mutex_release(app->mutex);
}

static void reader_audit_input_cb(InputEvent* input_event, void* ctx) {
    ReaderAuditApp* app = (ReaderAuditApp*)ctx;
    furi_message_queue_put(app->input_queue, input_event, FuriWaitForever);
}

/**
 * @brief Main entry point for Scorpion: Reader Audit FAP application.
 */
int32_t reader_audit_app(void* p) {
    UNUSED(p);

    ReaderAuditApp* app = malloc(sizeof(ReaderAuditApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(ReaderAuditApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->input_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->mode = ListenModeAuto;
    app->stealth_hud = reader_audit_load_stealth();
    app->running = true;

    reader_audit_reset(app);

    /* Configure benign non-privileged diagnostic dummy ISO14443-3A card (SAK 0x28) */
    app->dummy_card = iso14443_3a_alloc();
    const uint8_t dummy_uid[4] = {0x5Cu, 0x02u, 0x91u, 0x0Au};
    const uint8_t dummy_atqa[2] = {0x04u, 0x00u};
    iso14443_3a_set_uid(app->dummy_card, dummy_uid, sizeof(dummy_uid));
    iso14443_3a_set_atqa(app->dummy_card, dummy_atqa);
    iso14443_3a_set_sak(app->dummy_card, 0x28u);

    /* Start in LF phase first, then cleanly time-multiplex with HF (never simultaneous) */
    reader_audit_activate_hw(app, ActiveHwLf);

    view_port_draw_callback_set(app->view_port, reader_audit_draw_cb, app);
    view_port_input_callback_set(app->view_port, reader_audit_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    InputEvent ev;
    bool prev_any = false;
    while(app->running) {
        if(furi_message_queue_get(app->input_queue, &ev, 80) == FuriStatusOk) {
            if(ev.type == InputTypeShort) {
                if(ev.key == InputKeyBack) {
                    app->running = false;
                } else if(ev.key == InputKeyOk) {
                    reader_audit_reset(app);
                    prev_any = false;
                } else if(ev.key == InputKeyUp) {
                    reader_audit_save_csv(app);
                } else if(ev.key == InputKeyLeft || ev.key == InputKeyRight) {
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    if(ev.key == InputKeyRight) {
                        app->mode = (ListenMode)((app->mode + 1u) % ListenModeCount);
                    } else {
                        app->mode =
                            (ListenMode)((app->mode + ListenModeCount - 1u) % ListenModeCount);
                    }
                    ListenMode next_mode = app->mode;
                    reader_audit_evaluate_locked(app);
                    furi_mutex_release(app->mutex);

                    if(next_mode == ListenModeLfOnly) {
                        reader_audit_activate_hw(app, ActiveHwLf);
                    } else if(next_mode == ListenModeHfOnly) {
                        reader_audit_activate_hw(app, ActiveHwHf);
                    } else {
                        reader_audit_activate_hw(app, ActiveHwLf);
                    }
                }
            }
        }

        /* Sample passive 125 kHz LF carrier whenever LF hardware owns TIM1 */
        if(app->active_hw == ActiveHwLf) {
            uint32_t freq_hz = 0;
            if(furi_hal_rfid_field_is_present(&freq_hz) && freq_hz >= 80000u &&
               freq_hz <= 200000u) {
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->lf_detected = true;
                app->lf_freq_hz = freq_hz;
                reader_audit_evaluate_locked(app);
                furi_mutex_release(app->mutex);
            }
        }

        /* In AUTO DUAL mode, cleanly time-multiplex LF <-> HF with zero peripheral overlap */
        if(app->mode == ListenModeAuto) {
            uint32_t dwell_ms =
                (app->active_hw == ActiveHwLf) ? READER_LF_DWELL_MS : READER_HF_DWELL_MS;
            if((furi_get_tick() - app->phase_start_tick) >= furi_ms_to_ticks(dwell_ms)) {
                reader_audit_activate_hw(
                    app, (app->active_hw == ActiveHwLf) ? ActiveHwHf : ActiveHwLf);
            }
        }

        furi_mutex_acquire(app->mutex, FuriWaitForever);
        bool any_now = (app->lf_detected || app->hf_detected);
        app->anim_tick++;
        furi_mutex_release(app->mutex);

        if(any_now && !prev_any) {
            notification_message(app->notifications, &sequence_single_vibro);
            prev_any = true;
        }
        view_port_update(app->view_port);
    }

    reader_audit_stop_hw(app);
    iso14443_3a_free(app->dummy_card);

    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->input_queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
