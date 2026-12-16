/**
 * @file badge_auditor.c
 * @brief Scorpion Firmware by KNX - Movie-Hacker Dual-Band Access Card & Fob Auditor v2.
 *
 * Authorized physical-access audit suite for your own badges, fobs, and readers:
 *  - Animated Cyber-Radar Scan HUD with corner targeting brackets & live sweep progress.
 *  - 125 kHz LF-RFID: Decodes all 24 Flipper LF protocols, extracts HID H10301 Facility Code
 *    and Card ID, dumps raw bytes, grades clone risk (A..F), and supports [UP] Replay Self-Test.
 *  - 13.56 MHz HF-NFC: Runs NfcScanner + ISO14443-3A poller + live Gen1A Magic Blank backdoor
 *    probe (0x40 7-bit / 0x43 8-bit), fingerprints chip silicon via ATQA/SAK, detects Random UID,
 *    and presents a 2-page deep technical dossier ([DOWN] toggles Overview <-> Deep Spec).
 */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_rtc.h>
#include <datetime/datetime.h>
#include <gui/gui.h>
#include <input/input.h>
#include <storage/storage.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <lfrfid/lfrfid_worker.h>
#include <lfrfid/protocols/lfrfid_protocols.h>
#include <toolbox/protocols/protocol_dict.h>
#include <toolbox/bit_buffer.h>
#include <nfc/nfc.h>
#include <nfc/nfc_scanner.h>
#include <nfc/nfc_poller.h>
#include <nfc/nfc_device.h>
#include <nfc/protocols/nfc_protocol.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a_poller.h>
#include <stdio.h>
#include <string.h>

/** Active RF audit band */
typedef enum {
    AuditBandLf125 = 0,
    AuditBandHfNfc = 1,
} AuditBand;

/** Active RF worker state */
typedef enum {
    AuditStateIdle = 0,
    AuditStateScanning = 1,
    AuditStateResult = 2,
    AuditStateEmulating = 3,
} AuditState;

/** Gen1A magic probe verdict */
typedef enum {
    MagicStatusNone = 0,
    MagicStatusStd = 1,
    MagicStatusGen1a = 2,
} MagicStatus;

/** Internal app event types routed through main message queue */
typedef enum {
    AppEvtInput = 0,
    AppEvtLfDone = 1,
    AppEvtNfcDetected = 2,
    AppEvtNfcPolled = 3,
    AppEvtMagicDone = 4,
} AppEvtType;

/** Unified message queue event */
typedef struct {
    AppEvtType type;
    uint32_t gen;
    InputEvent input;
    ProtocolId lf_protocol;
    NfcProtocol nfc_protocol;
    bool nfc_has_iso3a;
    uint8_t nfc_uid[ISO14443_3A_MAX_UID_SIZE];
    uint8_t nfc_uid_len;
    uint8_t nfc_atqa[2];
    uint8_t nfc_sak;
    MagicStatus magic_status;
} BadgeAuditorEvent;

/** Main application context */
typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;

    /* LF-RFID 125 kHz subsystem */
    ProtocolDict* lf_dict;
    LFRFIDWorker* lf_worker;
    bool lf_worker_running;

    /* HF-NFC 13.56 MHz subsystem */
    Nfc* nfc;
    NfcScanner* nfc_scanner;
    NfcPoller* nfc_poller;
    NfcProtocol nfc_detected_proto;
    bool nfc_magic_probing;

    /* UI & Animation State */
    AuditBand band;
    AuditState state;
    bool stealth_hud;
    volatile uint32_t scan_gen;
    uint8_t anim_tick;
    uint8_t page; /**< 0 = Identity & Grade, 1 = Deep Technical Dossier */
    bool running;

    /* Decoded LF-RFID result */
    ProtocolId lf_proto_id;
    char lf_proto_name[28];
    char lf_vendor[20];
    char lf_uid_str[40];
    char lf_raw_hex[36];
    char lf_mod_str[28];

    /* Decoded HF-NFC result */
    NfcProtocol nfc_proto;
    char nfc_proto_name[28];
    char nfc_chip_hint[28];
    char nfc_uid_hex[36];
    char nfc_uid_compact[36];
    char nfc_meta[40];
    char nfc_uid_info[32];
    MagicStatus magic_status;

    /* Security Grading */
    char grade_char[4];
    char risk_line[34];
    char cipher_line[34];
    char tip_line[34];
    char save_msg[32];
} BadgeAuditorApp;

/**
 * @brief Identify specific ISO14443-3A chip class from SAK, ATQA, and detected protocol.
 *
 * @param proto Detected top-level NfcProtocol
 * @param sak Select Acknowledge byte
 * @param atqa 2-byte Answer To Request Type A
 * @return Short human-readable chip family label
 */
static const char*
    badge_auditor_chip_fingerprint(NfcProtocol proto, uint8_t sak, const uint8_t atqa[2]) {
    if(proto == NfcProtocolMfDesfire) return "MIFARE DESFire";
    if(proto == NfcProtocolMfPlus) return "MIFARE Plus";
    if(proto == NfcProtocolMfUltralight) return "Ultralight / NTAG";

    switch(sak) {
    case 0x00u:
        return "Ultralight / NTAG";
    case 0x08u:
        return "MIFARE Classic 1K";
    case 0x09u:
        return "MIFARE Mini 0.3K";
    case 0x18u:
        return "MIFARE Classic 4K";
    case 0x20u:
        if(atqa[0] == 0x44u && atqa[1] == 0x03u) return "DESFire EV1/2/3";
        return "ISO-4 SmartCard";
    case 0x28u:
        return "JCOP + Classic 1K";
    case 0x38u:
        return "JCOP + Classic 4K";
    case 0x88u:
        return "Infineon Classic 1K";
    default:
        return nfc_device_get_protocol_name(proto);
    }
}

/**
 * @brief Grade an NFC card from A to F with cipher class and actionable hardening advice.
 *
 * @param proto Detected NfcProtocol
 * @param magic Detected Gen1A magic blank status
 * @param app Pointer to BadgeAuditorApp to populate grade/risk/cipher/tip strings
 */
static void badge_auditor_grade_nfc(NfcProtocol proto, MagicStatus magic, BadgeAuditorApp* app) {
    if(magic == MagicStatusGen1a) {
        snprintf(app->grade_char, sizeof(app->grade_char), "F!");
        snprintf(app->risk_line, sizeof(app->risk_line), "MAGIC GEN1A BLANK!");
        snprintf(app->cipher_line, sizeof(app->cipher_line), "Backdoor 0x40/0x43 ACK");
        snprintf(app->tip_line, sizeof(app->tip_line), "UID writable clone card");
        return;
    }

    switch(proto) {
    case NfcProtocolMfUltralight:
        snprintf(app->grade_char, sizeof(app->grade_char), "D");
        snprintf(app->risk_line, sizeof(app->risk_line), "RISK: HIGH [Static]");
        snprintf(app->cipher_line, sizeof(app->cipher_line), "Auth: None / 32b PWD");
        snprintf(app->tip_line, sizeof(app->tip_line), "Trivial UID/page clone");
        break;
    case NfcProtocolMfClassic:
        snprintf(app->grade_char, sizeof(app->grade_char), "D");
        snprintf(app->risk_line, sizeof(app->risk_line), "RISK: HIGH [Crypto-1]");
        snprintf(app->cipher_line, sizeof(app->cipher_line), "Cipher: Broken Crypto-1");
        snprintf(app->tip_line, sizeof(app->tip_line), "Migrate -> DESFire EV3");
        break;
    case NfcProtocolIso14443_3a:
        snprintf(app->grade_char, sizeof(app->grade_char), "D");
        snprintf(app->risk_line, sizeof(app->risk_line), "RISK: HIGH [UID-Only?]");
        snprintf(app->cipher_line, sizeof(app->cipher_line), "Auth: Verify Reader");
        snprintf(app->tip_line, sizeof(app->tip_line), "Avoid UID-only locks");
        break;
    case NfcProtocolFelica:
    case NfcProtocolIso15693_3:
    case NfcProtocolSlix:
    case NfcProtocolSt25tb:
        snprintf(app->grade_char, sizeof(app->grade_char), "C");
        snprintf(app->risk_line, sizeof(app->risk_line), "RISK: MED [Check Auth]");
        snprintf(app->cipher_line, sizeof(app->cipher_line), "Auth: Vendor / Static");
        snprintf(app->tip_line, sizeof(app->tip_line), "Audit reader auth mode");
        break;
    case NfcProtocolMfPlus:
        snprintf(app->grade_char, sizeof(app->grade_char), "B+");
        snprintf(app->risk_line, sizeof(app->risk_line), "RISK: LOW [AES-128]");
        snprintf(app->cipher_line, sizeof(app->cipher_line), "Cipher: AES (SL3)");
        snprintf(app->tip_line, sizeof(app->tip_line), "Disable SL1 fallback");
        break;
    case NfcProtocolMfDesfire:
        snprintf(app->grade_char, sizeof(app->grade_char), "A");
        snprintf(app->risk_line, sizeof(app->risk_line), "RISK: LOW [Hardened]");
        snprintf(app->cipher_line, sizeof(app->cipher_line), "Cipher: AES/3DES Auth");
        snprintf(app->tip_line, sizeof(app->tip_line), "Enable Random UID");
        break;
    case NfcProtocolIso14443_4a:
    case NfcProtocolIso14443_4b:
    case NfcProtocolIso14443_3b:
        snprintf(app->grade_char, sizeof(app->grade_char), "B");
        snprintf(app->risk_line, sizeof(app->risk_line), "RISK: LOW-MED [ISO-4]");
        snprintf(app->cipher_line, sizeof(app->cipher_line), "Auth: APDU SmartCard");
        snprintf(app->tip_line, sizeof(app->tip_line), "Verify non-UID auth");
        break;
    default:
        snprintf(app->grade_char, sizeof(app->grade_char), "?");
        snprintf(app->risk_line, sizeof(app->risk_line), "RISK: UNKNOWN");
        snprintf(app->cipher_line, sizeof(app->cipher_line), "Auth: Inspect in NFC");
        snprintf(app->tip_line, sizeof(app->tip_line), "Use NFC app for dump");
        break;
    }
}

/**
 * @brief Stop all active LF-RFID and HF-NFC RF workers safely from the main thread.
 *
 * @param app Pointer to BadgeAuditorApp
 */
static void badge_auditor_stop_rf(BadgeAuditorApp* app) {
    app->scan_gen++;

    if(app->lf_worker_running) {
        lfrfid_worker_stop(app->lf_worker);
        lfrfid_worker_stop_thread(app->lf_worker);
        app->lf_worker_running = false;
    }

    if(app->nfc_scanner) {
        nfc_scanner_stop(app->nfc_scanner);
        nfc_scanner_free(app->nfc_scanner);
        app->nfc_scanner = NULL;
    }

    if(app->nfc_poller) {
        nfc_poller_stop(app->nfc_poller);
        nfc_poller_free(app->nfc_poller);
        app->nfc_poller = NULL;
    }

    if(app->nfc_magic_probing && app->nfc) {
        nfc_stop(app->nfc);
        app->nfc_magic_probing = false;
    }

    if(app->nfc) {
        nfc_free(app->nfc);
        app->nfc = NULL;
    }

    notification_message(app->notifications, &sequence_blink_stop);
}

/**
 * @brief LF-RFID read worker callback dispatching protocol completion to main queue.
 */
static void badge_auditor_lf_read_cb(
    LFRFIDWorkerReadResult result,
    ProtocolId protocol,
    void* ctx) {
    BadgeAuditorApp* app = (BadgeAuditorApp*)ctx;
    if(result == LFRFIDWorkerReadDone) {
        BadgeAuditorEvent evt;
        memset(&evt, 0, sizeof(evt));
        evt.type = AppEvtLfDone;
        evt.gen = app->scan_gen;
        evt.lf_protocol = protocol;
        furi_message_queue_put(app->queue, &evt, 0);
    }
}

/**
 * @brief NfcScanner callback picking the most specific detected protocol.
 */
static void badge_auditor_nfc_scanner_cb(NfcScannerEvent event, void* ctx) {
    BadgeAuditorApp* app = (BadgeAuditorApp*)ctx;
    if(event.type == NfcScannerEventTypeDetected && event.data.protocol_num > 0) {
        NfcProtocol best = event.data.protocols[0];
        bool has_3a = false;

        for(size_t i = 0; i < event.data.protocol_num; i++) {
            NfcProtocol p = event.data.protocols[i];
            if(p == NfcProtocolIso14443_3a ||
               nfc_protocol_has_parent(p, NfcProtocolIso14443_3a)) {
                has_3a = true;
            }
            if(p == NfcProtocolMfDesfire || p == NfcProtocolMfPlus ||
               p == NfcProtocolMfClassic || p == NfcProtocolMfUltralight) {
                best = p;
            }
        }

        BadgeAuditorEvent evt;
        memset(&evt, 0, sizeof(evt));
        evt.type = AppEvtNfcDetected;
        evt.gen = app->scan_gen;
        evt.nfc_protocol = best;
        evt.nfc_has_iso3a = has_3a;
        furi_message_queue_put(app->queue, &evt, 0);
    }
}

/**
 * @brief ISO14443-3A poller callback extracting UID, ATQA, and SAK.
 */
static NfcCommand badge_auditor_iso3a_poller_cb(NfcGenericEvent event, void* ctx) {
    BadgeAuditorApp* app = (BadgeAuditorApp*)ctx;
    const Iso14443_3aPollerEvent* iso_evt = (const Iso14443_3aPollerEvent*)event.event_data;

    if(iso_evt->type == Iso14443_3aPollerEventTypeReady) {
        const Iso14443_3aData* data =
            (const Iso14443_3aData*)nfc_poller_get_data(app->nfc_poller);

        BadgeAuditorEvent out;
        memset(&out, 0, sizeof(out));
        out.type = AppEvtNfcPolled;
        out.gen = app->scan_gen;
        out.nfc_protocol = app->nfc_detected_proto;
        if(data != NULL) {
            out.nfc_has_iso3a = true;
            out.nfc_uid_len = (data->uid_len <= ISO14443_3A_MAX_UID_SIZE) ?
                                  data->uid_len :
                                  ISO14443_3A_MAX_UID_SIZE;
            memcpy(out.nfc_uid, data->uid, out.nfc_uid_len);
            out.nfc_atqa[0] = data->atqa[0];
            out.nfc_atqa[1] = data->atqa[1];
            out.nfc_sak = data->sak;
        }
        furi_message_queue_put(app->queue, &out, 0);
        return NfcCommandStop;
    }

    if(iso_evt->type == Iso14443_3aPollerEventTypeError) {
        BadgeAuditorEvent out;
        memset(&out, 0, sizeof(out));
        out.type = AppEvtNfcPolled;
        out.gen = app->scan_gen;
        out.nfc_protocol = app->nfc_detected_proto;
        out.nfc_has_iso3a = false;
        furi_message_queue_put(app->queue, &out, 0);
        return NfcCommandStop;
    }

    return NfcCommandContinue;
}

/**
 * @brief Low-level ISO14443-3A Gen1A Magic Card probe callback (sends 7-bit 0x40 + 8-bit 0x43).
 */
static NfcCommand badge_auditor_magic_probe_cb(NfcEvent event, void* ctx) {
    BadgeAuditorApp* app = (BadgeAuditorApp*)ctx;
    if(event.type != NfcEventTypePollerReady) {
        return NfcCommandContinue;
    }

    MagicStatus verdict = MagicStatusStd;
    BitBuffer* tx = bit_buffer_alloc(8);
    BitBuffer* rx = bit_buffer_alloc(8);

    /* Send ISO14443-A HLTA with valid CRC-A (50 00 57 CD) before 7-bit magic wakeup */
    const uint8_t halt_cmd[4] = {0x50u, 0x00u, 0x57u, 0xCDu};
    bit_buffer_copy_bytes(tx, halt_cmd, sizeof(halt_cmd));
    (void)nfc_poller_trx(app->nfc, tx, rx, 20000u);

    /* Step 1: Transmit 7-bit Gen1A wakeup command 0x40; Magic Gen1A replies 4-bit ACK 0x0A */
    const uint8_t wupa_magic = 0x40u;
    bit_buffer_reset(tx);
    bit_buffer_reset(rx);
    bit_buffer_copy_bits(tx, &wupa_magic, 7u);
    NfcError err = nfc_poller_trx(app->nfc, tx, rx, 60000u);
    if(err == NfcErrorNone && bit_buffer_get_size(rx) == 4u &&
       (bit_buffer_get_byte(rx, 0u) & 0x0Fu) == 0x0Au) {
        /* Step 2: Confirm with 8-bit 0x43; Magic Gen1A replies 4-bit ACK 0x0A */
        const uint8_t unlock_magic = 0x43u;
        bit_buffer_reset(tx);
        bit_buffer_reset(rx);
        bit_buffer_copy_bits(tx, &unlock_magic, 8u);
        err = nfc_poller_trx(app->nfc, tx, rx, 60000u);
        if(err == NfcErrorNone && bit_buffer_get_size(rx) == 4u &&
           (bit_buffer_get_byte(rx, 0u) & 0x0Fu) == 0x0Au) {
            verdict = MagicStatusGen1a;
        }
    }

    bit_buffer_free(tx);
    bit_buffer_free(rx);

    BadgeAuditorEvent out;
    memset(&out, 0, sizeof(out));
    out.type = AppEvtMagicDone;
    out.gen = app->scan_gen;
    out.magic_status = verdict;
    furi_message_queue_put(app->queue, &out, 0);
    return NfcCommandStop;
}

/**
 * @brief Export the currently audited card or fob findings to /ext/scorpion_logs/badge_audit.csv.
 *
 * @param app Pointer to BadgeAuditorApp
 */
static void badge_auditor_save_csv(BadgeAuditorApp* app) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    if(app->state != AuditStateResult) {
        furi_mutex_release(app->mutex);
        return;
    }

    bool is_lf = (app->band == AuditBandLf125);
    char proto[32];
    char uid[40];
    char meta[40];
    char grade[4];
    char risk[34];
    const char* magic_str = (app->magic_status == MagicStatusGen1a) ?
                                "GEN1A_MAGIC" :
                            (app->magic_status == MagicStatusStd) ? "STD" :
                                                                    "NA";

    snprintf(proto, sizeof(proto), "%s", is_lf ? app->lf_proto_name : app->nfc_chip_hint);
    snprintf(uid, sizeof(uid), "%s", is_lf ? app->lf_uid_str : app->nfc_uid_hex);
    snprintf(meta, sizeof(meta), "%s", is_lf ? app->lf_raw_hex : app->nfc_meta);
    snprintf(grade, sizeof(grade), "%s", app->grade_char);
    snprintf(risk, sizeof(risk), "%s", app->risk_line);
    furi_mutex_release(app->mutex);

    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);

    Storage* storage = furi_record_open(RECORD_STORAGE);
    storage_simply_mkdir(storage, "/ext/scorpion_logs");
    File* file = storage_file_alloc(storage);

    const char* csv_path = "/ext/scorpion_logs/badge_audit.csv";
    bool existed = storage_file_exists(storage, csv_path);
    bool ok = false;

    if(storage_file_open(file, csv_path, FSAM_WRITE, FSOM_OPEN_APPEND)) {
        if(!existed) {
            const char* hdr = "Timestamp,Band,Protocol,UID,Details,Magic,Grade,Verdict\n";
            storage_file_write(file, hdr, strlen(hdr));
        }
        char row[192];
        int n = snprintf(
            row,
            sizeof(row),
            "%04u-%02u-%02u %02u:%02u:%02u,%s,\"%s\",\"%s\",\"%s\",%s,%s,\"%s\"\n",
            (unsigned)dt.year,
            (unsigned)dt.month,
            (unsigned)dt.day,
            (unsigned)dt.hour,
            (unsigned)dt.minute,
            (unsigned)dt.second,
            is_lf ? "125kHz" : "13.56MHz",
            proto,
            uid,
            meta,
            magic_str,
            grade,
            risk);
        if(n > 0) {
            ok = (storage_file_write(file, row, (size_t)n) == (size_t)n);
        }
        storage_file_close(file);
    }

    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    snprintf(
        app->save_msg,
        sizeof(app->save_msg),
        "%s",
        ok ? "Saved -> badge_audit.csv!" : "SD Save Failed");
    furi_mutex_release(app->mutex);

    if(ok) notification_message(app->notifications, &sequence_success);
}

/**
 * @brief Start a live RF scan on whichever band (125 kHz or 13.56 MHz) is currently active.
 */
static void badge_auditor_start_scan(BadgeAuditorApp* app) {
    badge_auditor_stop_rf(app);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    AuditBand band = app->band;
    app->state = AuditStateScanning;
    app->page = 0;
    app->anim_tick = 0;
    app->magic_status = MagicStatusNone;
    app->save_msg[0] = '\0';
    furi_mutex_release(app->mutex);

    notification_message(app->notifications, &sequence_blink_start_cyan);

    if(band == AuditBandLf125) {
        lfrfid_worker_start_thread(app->lf_worker);
        app->lf_worker_running = true;
        lfrfid_worker_read_start(
            app->lf_worker, LFRFIDWorkerReadTypeAuto, badge_auditor_lf_read_cb, app);
    } else {
        app->nfc = nfc_alloc();
        app->nfc_scanner = nfc_scanner_alloc(app->nfc);
        nfc_scanner_start(app->nfc_scanner, badge_auditor_nfc_scanner_cb, app);
    }

    view_port_update(app->view_port);
}

/**
 * @brief Start authorized replay self-test emulation for the last scanned 125 kHz fob.
 */
static void badge_auditor_start_lf_emulate(BadgeAuditorApp* app) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    bool valid = (app->band == AuditBandLf125 && app->state == AuditStateResult &&
                  app->lf_proto_id != PROTOCOL_NO);
    ProtocolId proto = app->lf_proto_id;
    furi_mutex_release(app->mutex);

    if(!valid) return;

    badge_auditor_stop_rf(app);
    lfrfid_worker_start_thread(app->lf_worker);
    app->lf_worker_running = true;
    lfrfid_worker_emulate_start(app->lf_worker, (LFRFIDProtocol)proto);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->state = AuditStateEmulating;
    app->anim_tick = 0;
    furi_mutex_release(app->mutex);

    notification_message(app->notifications, &sequence_blink_start_magenta);
    view_port_update(app->view_port);
}

/**
 * @brief Draw sleek corner targeting brackets around a viewport rectangle.
 */
static void badge_auditor_draw_brackets(
    Canvas* canvas,
    int32_t x,
    int32_t y,
    int32_t w,
    int32_t h) {
    const int32_t len = 5;
    /* Top-left */
    canvas_draw_line(canvas, x, y, x + len, y);
    canvas_draw_line(canvas, x, y, x, y + len);
    /* Top-right */
    canvas_draw_line(canvas, x + w - len, y, x + w, y);
    canvas_draw_line(canvas, x + w, y, x + w, y + len);
    /* Bottom-left */
    canvas_draw_line(canvas, x, y + h, x + len, y + h);
    canvas_draw_line(canvas, x, y + h - len, x, y + h);
    /* Bottom-right */
    canvas_draw_line(canvas, x + w - len, y + h, x + w, y + h);
    canvas_draw_line(canvas, x + w, y + h - len, x + w, y + h);
}

static bool badge_auditor_load_stealth(void) {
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
 * @brief Draw callback rendering the Scorpion v3 Movie-Hacker Badge Auditor HUD.
 */
static void badge_auditor_draw_cb(Canvas* canvas, void* ctx) {
    BadgeAuditorApp* app = (BadgeAuditorApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    Color fg = app->stealth_hud ? ColorWhite : ColorBlack;
    Color bg = app->stealth_hud ? ColorBlack : ColorWhite;

    canvas_set_color(canvas, bg);
    canvas_draw_box(canvas, 0, 0, 128, 64);

    /* Top Scorpion armored command bar */
    canvas_set_color(canvas, fg);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, bg);
    canvas_set_font(canvas, FontSecondary);
    if(app->band == AuditBandLf125) {
        canvas_draw_str(canvas, 3, 9, "SCORPION // 125kHz  [L/R]");
    } else {
        canvas_draw_str(canvas, 3, 9, "SCORPION // 13.56M  [L/R]");
    }
    canvas_set_color(canvas, fg);

    char line[64];

    if(app->state == AuditStateIdle) {
        badge_auditor_draw_brackets(canvas, 3, 15, 121, 36);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 16, 28, "BADGE RECON HUD");
        canvas_set_font(canvas, FontSecondary);
        if(app->band == AuditBandLf125) {
            canvas_draw_str(canvas, 8, 38, "24 LF Protos + Replay");
        } else {
            canvas_draw_str(canvas, 8, 38, "NFC + Magic Gen1A Probe");
        }
        canvas_draw_str(canvas, 18, 48, ">> Press [OK] to Scan");
    } else if(app->state == AuditStateScanning) {
        badge_auditor_draw_brackets(canvas, 3, 15, 121, 36);

        /* Animated radar concentric sweep circles on left */
        int32_t cx = 22, cy = 33;
        canvas_draw_circle(canvas, cx, cy, 12);
        canvas_draw_circle(canvas, cx, cy, (app->anim_tick % 4) * 3 + 2);
        canvas_draw_line(canvas, cx - 12, cy, cx + 12, cy);
        canvas_draw_line(canvas, cx, cy - 12, cx, cy + 12);

        /* Sweep telemetry on right */
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 40, 27, (app->band == AuditBandLf125) ? "125kHz SCAN" : "13.56 SCAN");
        canvas_set_font(canvas, FontSecondary);
        canvas_draw_str(canvas, 40, 37, "Tap card to back");

        /* Animated scan bar */
        canvas_draw_frame(canvas, 40, 41, 78, 6);
        int32_t bar_x = 42 + ((app->anim_tick * 9) % 58);
        canvas_draw_box(canvas, bar_x, 43, 16, 2);
    } else if(app->state == AuditStateEmulating) {
        badge_auditor_draw_brackets(canvas, 3, 15, 121, 36);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 14, 27, (app->anim_tick % 2) ? ">> TX ACTIVE <<" : "   TX ACTIVE   ");
        canvas_set_font(canvas, FontSecondary);
        snprintf(line, sizeof(line), "%s (%s)", app->lf_proto_name, app->lf_vendor);
        canvas_draw_str(canvas, 8, 38, line);
        canvas_draw_str(canvas, 8, 47, app->lf_uid_str);
    } else {
        /* AuditStateResult: Big Security Grade Box + 2-Page Technical Dossier */
        canvas_draw_box(canvas, 106, 14, 20, 17);
        canvas_set_color(canvas, bg);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, (strlen(app->grade_char) > 1) ? 109 : 112, 26, app->grade_char);
        canvas_set_color(canvas, fg);
        canvas_set_font(canvas, FontSecondary);

        if(app->band == AuditBandLf125) {
            if(app->page == 0) {
                snprintf(line, sizeof(line), "%.12s (%s)", app->lf_proto_name, app->lf_vendor);
                line[19] = '\0';
                canvas_draw_str(canvas, 2, 22, line);
                canvas_draw_str(canvas, 2, 31, app->lf_uid_str);
                canvas_draw_line(canvas, 0, 34, 128, 34);
                canvas_draw_str(canvas, 2, 43, app->risk_line);
                canvas_draw_str(canvas, 2, 52, app->tip_line);
            } else {
                canvas_draw_str(canvas, 2, 22, "DEEP SPEC [PG 2/2]");
                canvas_draw_str(canvas, 2, 31, app->lf_mod_str);
                canvas_draw_line(canvas, 0, 34, 128, 34);
                canvas_draw_str(canvas, 2, 43, app->lf_raw_hex);
                canvas_draw_str(canvas, 2, 52, "Blank: T5577 / EM4305");
            }
        } else {
            if(app->page == 0) {
                canvas_draw_str(canvas, 2, 22, app->nfc_chip_hint);
                snprintf(line, sizeof(line), "UID:%s", app->nfc_uid_compact);
                canvas_draw_str(canvas, 2, 31, line);
                canvas_draw_line(canvas, 0, 34, 128, 34);
                canvas_draw_str(canvas, 2, 43, app->risk_line);
                const char* mtag = (app->magic_status == MagicStatusGen1a) ?
                                       "SILICON: MAGIC GEN1A!" :
                                   (app->magic_status == MagicStatusStd) ?
                                       "SILICON: STD (Non-Gen1A)" :
                                       app->tip_line;
                canvas_draw_str(canvas, 2, 52, mtag);
            } else {
                canvas_draw_str(canvas, 2, 22, "DEEP SPEC [PG 2/2]");
                canvas_draw_str(canvas, 2, 31, app->nfc_meta);
                canvas_draw_line(canvas, 0, 34, 128, 34);
                canvas_draw_str(canvas, 2, 43, app->cipher_line);
                canvas_draw_str(canvas, 2, 52, app->nfc_uid_info);
            }
        }
    }

    canvas_draw_line(canvas, 0, 54, 128, 54);
    if(app->state == AuditStateEmulating) {
        canvas_draw_str(canvas, 2, 63, "[OK]/[BACK] Stop Replay");
    } else if(app->state == AuditStateResult) {
        if(app->save_msg[0] != '\0') {
            canvas_draw_str(canvas, 2, 63, app->save_msg);
        } else if(app->band == AuditBandLf125) {
            canvas_draw_str(canvas, 2, 63, "[U]Emu [Hld]CSV [D]Spec");
        } else {
            canvas_draw_str(canvas, 2, 63, "[OK]Scn [Hld]CSV [D]Spec");
        }
    } else {
        canvas_draw_str(canvas, 2, 63, "[OK] Scan   [L/R] Switch");
    }

    furi_mutex_release(app->mutex);
}

/**
 * @brief ViewPort input callback forwarding button events to unified queue.
 */
static void badge_auditor_input_cb(InputEvent* input_event, void* ctx) {
    BadgeAuditorApp* app = (BadgeAuditorApp*)ctx;
    BadgeAuditorEvent evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = AppEvtInput;
    evt.input = *input_event;
    furi_message_queue_put(app->queue, &evt, FuriWaitForever);
}

/**
 * @brief Main entry point for Scorpion: Badge Auditor v2 FAP application.
 */
int32_t badge_auditor_app(void* p) {
    UNUSED(p);

    BadgeAuditorApp* app = malloc(sizeof(BadgeAuditorApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(BadgeAuditorApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->queue = furi_message_queue_alloc(12, sizeof(BadgeAuditorEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);

    app->lf_dict = protocol_dict_alloc(lfrfid_protocols, LFRFIDProtocolMax);
    app->lf_worker = lfrfid_worker_alloc(app->lf_dict);
    app->lf_proto_id = PROTOCOL_NO;
    app->band = AuditBandLf125;
    app->state = AuditStateIdle;
    app->stealth_hud = badge_auditor_load_stealth();
    app->running = true;

    view_port_draw_callback_set(app->view_port, badge_auditor_draw_cb, app);
    view_port_input_callback_set(app->view_port, badge_auditor_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    BadgeAuditorEvent evt;
    while(app->running) {
        FuriStatus st_q = furi_message_queue_get(app->queue, &evt, 120);

        if(st_q != FuriStatusOk) {
            /* Animate radar sweep / TX pulse smoothly when scanning or emulating */
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            bool animate =
                (app->state == AuditStateScanning || app->state == AuditStateEmulating);
            if(animate) app->anim_tick++;
            furi_mutex_release(app->mutex);
            if(animate) view_port_update(app->view_port);
            continue;
        }

        if(evt.type == AppEvtInput) {
            if(evt.input.type == InputTypeLong && evt.input.key == InputKeyOk) {
                badge_auditor_save_csv(app);
                view_port_update(app->view_port);
                continue;
            }
            if(evt.input.type != InputTypeShort) continue;

            if(evt.input.key == InputKeyBack) {
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                AuditState st = app->state;
                furi_mutex_release(app->mutex);

                if(st == AuditStateEmulating || st == AuditStateScanning) {
                    badge_auditor_stop_rf(app);
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->state = (st == AuditStateEmulating) ? AuditStateResult : AuditStateIdle;
                    furi_mutex_release(app->mutex);
                    view_port_update(app->view_port);
                } else {
                    app->running = false;
                }
            } else if(evt.input.key == InputKeyLeft || evt.input.key == InputKeyRight) {
                badge_auditor_stop_rf(app);
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->band = (app->band == AuditBandLf125) ? AuditBandHfNfc : AuditBandLf125;
                app->state = AuditStateIdle;
                app->page = 0;
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            } else if(evt.input.key == InputKeyOk) {
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                AuditState st = app->state;
                furi_mutex_release(app->mutex);

                if(st == AuditStateEmulating) {
                    badge_auditor_stop_rf(app);
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->state = AuditStateResult;
                    furi_mutex_release(app->mutex);
                    view_port_update(app->view_port);
                } else {
                    badge_auditor_start_scan(app);
                }
            } else if(evt.input.key == InputKeyDown) {
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                if(app->state == AuditStateResult) {
                    app->page = (app->page + 1u) % 2u;
                    app->save_msg[0] = '\0';
                }
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            } else if(evt.input.key == InputKeyUp) {
                badge_auditor_start_lf_emulate(app);
            }
        } else if(evt.gen != app->scan_gen) {
            /* Drop stale async RF callback event from an earlier cancelled/switched scan */
            continue;
        } else if(evt.type == AppEvtLfDone) {
            badge_auditor_stop_rf(app);
            notification_message(app->notifications, &sequence_success);

            size_t pid = (size_t)evt.lf_protocol;
            size_t dsz = protocol_dict_get_data_size(app->lf_dict, pid);
            uint8_t raw[16] = {0};
            if(dsz > sizeof(raw)) dsz = sizeof(raw);
            protocol_dict_get_data(app->lf_dict, pid, raw, dsz);

            FuriString* uid_fstr = furi_string_alloc();
            protocol_dict_render_uid(app->lf_dict, uid_fstr, pid);

            uint32_t feat = protocol_dict_get_features(app->lf_dict, pid);
            const char* mod_name = (feat & LFRFIDFeaturePSK) ? "Mod: 125kHz PSK" : "Mod: 125kHz ASK";

            char hex_buf[36] = "RAW:";
            size_t pos = 4;
            for(size_t i = 0; i < dsz && pos + 3 < sizeof(hex_buf); i++) {
                pos += (size_t)snprintf(hex_buf + pos, sizeof(hex_buf) - pos, "%02X", raw[i]);
            }

            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->lf_proto_id = evt.lf_protocol;
            snprintf(
                app->lf_proto_name,
                sizeof(app->lf_proto_name),
                "%s",
                protocol_dict_get_name(app->lf_dict, pid));
            snprintf(
                app->lf_vendor,
                sizeof(app->lf_vendor),
                "%s",
                protocol_dict_get_manufacturer(app->lf_dict, pid));

            /* Explicitly parse HID H10301 26-bit Facility Code + Card Number */
            if(evt.lf_protocol == LFRFIDProtocolH10301 && dsz >= 3u) {
                uint8_t fc = raw[0];
                uint16_t card_id = (uint16_t)(((uint16_t)raw[1] << 8u) | raw[2]);
                snprintf(
                    app->lf_uid_str,
                    sizeof(app->lf_uid_str),
                    "FC:%u ID:%u",
                    (unsigned)fc,
                    (unsigned)card_id);
            } else {
                snprintf(
                    app->lf_uid_str,
                    sizeof(app->lf_uid_str),
                    "ID: %s",
                    furi_string_get_cstr(uid_fstr));
            }

            snprintf(app->lf_raw_hex, sizeof(app->lf_raw_hex), "%s", hex_buf);
            snprintf(app->lf_mod_str, sizeof(app->lf_mod_str), "%s (%uB)", mod_name, (unsigned)dsz);
            snprintf(app->grade_char, sizeof(app->grade_char), "F");
            snprintf(app->risk_line, sizeof(app->risk_line), "CLONE RISK: CRITICAL");
            snprintf(app->tip_line, sizeof(app->tip_line), "Static ID -> T5577 clone");
            app->page = 0;
            app->state = AuditStateResult;
            furi_mutex_release(app->mutex);

            furi_string_free(uid_fstr);
            view_port_update(app->view_port);
        } else if(evt.type == AppEvtNfcDetected) {
            if(app->nfc_scanner) {
                nfc_scanner_stop(app->nfc_scanner);
                nfc_scanner_free(app->nfc_scanner);
                app->nfc_scanner = NULL;
            }

            app->nfc_detected_proto = evt.nfc_protocol;
            if(evt.nfc_has_iso3a && app->nfc) {
                app->nfc_poller = nfc_poller_alloc(app->nfc, NfcProtocolIso14443_3a);
                nfc_poller_start(app->nfc_poller, badge_auditor_iso3a_poller_cb, app);
            } else {
                badge_auditor_stop_rf(app);
                notification_message(app->notifications, &sequence_success);

                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->nfc_proto = evt.nfc_protocol;
                snprintf(
                    app->nfc_proto_name,
                    sizeof(app->nfc_proto_name),
                    "%s",
                    nfc_device_get_protocol_name(evt.nfc_protocol));
                snprintf(app->nfc_chip_hint, sizeof(app->nfc_chip_hint), "%s", app->nfc_proto_name);
                snprintf(app->nfc_uid_hex, sizeof(app->nfc_uid_hex), "(Non-3A)");
                snprintf(app->nfc_uid_compact, sizeof(app->nfc_uid_compact), "(Non-3A)");
                snprintf(app->nfc_meta, sizeof(app->nfc_meta), "Proto: %s", app->nfc_proto_name);
                snprintf(app->nfc_uid_info, sizeof(app->nfc_uid_info), "Non-ISO14443A RF Tag");
                app->magic_status = MagicStatusNone;
                badge_auditor_grade_nfc(evt.nfc_protocol, MagicStatusNone, app);
                app->page = 0;
                app->state = AuditStateResult;
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            }
        } else if(evt.type == AppEvtNfcPolled) {
            /* Stop poller, store UID/ATQA/SAK, then run live Gen1A Magic backdoor check */
            if(app->nfc_poller) {
                nfc_poller_stop(app->nfc_poller);
                nfc_poller_free(app->nfc_poller);
                app->nfc_poller = NULL;
            }

            char uid_buf[36] = {0};
            char uid_compact[24] = {0};
            bool rand_uid = false;
            if(evt.nfc_has_iso3a && evt.nfc_uid_len > 0) {
                size_t pos = 0;
                size_t cpos = 0;
                for(size_t i = 0; i < evt.nfc_uid_len && pos + 3 < sizeof(uid_buf); i++) {
                    pos += (size_t)snprintf(
                        uid_buf + pos,
                        sizeof(uid_buf) - pos,
                        (i + 1 < evt.nfc_uid_len) ? "%02X:" : "%02X",
                        evt.nfc_uid[i]);
                    if(cpos + 2 < sizeof(uid_compact)) {
                        cpos += (size_t)snprintf(
                            uid_compact + cpos, sizeof(uid_compact) - cpos, "%02X", evt.nfc_uid[i]);
                    }
                }
                rand_uid = (evt.nfc_uid_len == 4u && evt.nfc_uid[0] == 0x08u);
            } else {
                snprintf(uid_buf, sizeof(uid_buf), "Retry");
                snprintf(uid_compact, sizeof(uid_compact), "Retry");
            }

            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->nfc_proto = evt.nfc_protocol;
            snprintf(
                app->nfc_proto_name,
                sizeof(app->nfc_proto_name),
                "%s",
                nfc_device_get_protocol_name(evt.nfc_protocol));
            snprintf(
                app->nfc_chip_hint,
                sizeof(app->nfc_chip_hint),
                "%s",
                badge_auditor_chip_fingerprint(evt.nfc_protocol, evt.nfc_sak, evt.nfc_atqa));
            snprintf(app->nfc_uid_hex, sizeof(app->nfc_uid_hex), "%s", uid_buf);
            snprintf(
                app->nfc_uid_compact,
                sizeof(app->nfc_uid_compact),
                "%s",
                (evt.nfc_uid_len <= 4u) ? uid_buf : uid_compact);
            if(evt.nfc_has_iso3a) {
                snprintf(
                    app->nfc_meta,
                    sizeof(app->nfc_meta),
                    "ATQA:%02X%02X SAK:%02X",
                    evt.nfc_atqa[0],
                    evt.nfc_atqa[1],
                    evt.nfc_sak);
                snprintf(
                    app->nfc_uid_info,
                    sizeof(app->nfc_uid_info),
                    "UID:%uB %s",
                    (unsigned)evt.nfc_uid_len,
                    rand_uid ? "(Random UID!)" : "(Fixed UID)");
            } else {
                snprintf(app->nfc_meta, sizeof(app->nfc_meta), "Hold card steady");
                snprintf(app->nfc_uid_info, sizeof(app->nfc_uid_info), "No 3A response");
            }
            furi_mutex_release(app->mutex);

            /* Trigger live Gen1A Magic Card probe while card is still on the back */
            if(evt.nfc_has_iso3a && app->nfc) {
                nfc_config(app->nfc, NfcModePoller, NfcTechIso14443a);
                app->nfc_magic_probing = true;
                nfc_start(app->nfc, badge_auditor_magic_probe_cb, app);
            } else {
                badge_auditor_stop_rf(app);
                notification_message(app->notifications, &sequence_success);
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                badge_auditor_grade_nfc(app->nfc_proto, MagicStatusNone, app);
                app->state = AuditStateResult;
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            }
        } else if(evt.type == AppEvtMagicDone) {
            badge_auditor_stop_rf(app);
            notification_message(app->notifications, &sequence_success);

            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->magic_status = evt.magic_status;
            badge_auditor_grade_nfc(app->nfc_proto, evt.magic_status, app);
            app->page = 0;
            app->state = AuditStateResult;
            furi_mutex_release(app->mutex);
            view_port_update(app->view_port);
        }
    }

    badge_auditor_stop_rf(app);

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
