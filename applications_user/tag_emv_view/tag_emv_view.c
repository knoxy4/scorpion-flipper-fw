/**
 * @file tag_emv_view.c
 * @brief Scorpion Firmware v3.0 by KNX - NFC NDEF Smart-Tag & EMV Public Metadata Viewer.
 *
 * Strictly read-only 13.56 MHz inspection tool with two modes ([LEFT]/[RIGHT]):
 *  1. NDEF Smart-Tag Inspector: Reads MIFARE Ultralight / NTAG pages (4..35) via
 *     MfUltralightPoller, parses TLV 0x03 NDEF records (URI prefixes, Text records, Wi-Fi/MIME
 *     headers), and displays the decoded human-readable payload.
 *  2. EMV Public Metadata Viewer: Sends standard read-only SELECT 2PAY.SYS.DDF01 (PPSE) APDU
 *     over Iso14443_4aPoller to display public Application ID (AID), card scheme (Visa, MC,
 *     Amex, Discover, JCB), and public Application Label. Never reads track data or clones.
 */

#include <furi.h>
#include <gui/gui.h>
#include <input/input.h>
#include <storage/storage.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <toolbox/bit_buffer.h>
#include <nfc/nfc.h>
#include <nfc/nfc_poller.h>
#include <nfc/protocols/mf_ultralight/mf_ultralight.h>
#include <nfc/protocols/mf_ultralight/mf_ultralight_poller.h>
#include <nfc/protocols/iso14443_4a/iso14443_4a.h>
#include <nfc/protocols/iso14443_4a/iso14443_4a_poller.h>
#include <stdio.h>
#include <string.h>

#define TAG_USER_MEM_MAX 128u

typedef enum {
    InspectTabNdef = 0,
    InspectTabEmv = 1,
} InspectTab;

typedef enum {
    InspectStateIdle = 0,
    InspectStateScanning = 1,
    InspectStateResult = 2,
} InspectState;

typedef enum {
    TagEvtInput = 0,
    TagEvtDone = 1,
} TagEvtType;

typedef struct {
    TagEvtType type;
    uint32_t gen;
    InputEvent input;
    bool ok;
    char title[28];
    char line1[28];
    char line2[28];
    char line3[28];
} TagEmvEvent;

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* queue;
    ViewPort* view_port;
    Gui* gui;
    NotificationApp* notifications;

    Nfc* nfc;
    NfcPoller* poller;
    volatile uint32_t scan_gen;

    bool stealth_hud;
    InspectTab tab;
    InspectState state;
    uint8_t anim_tick;

    char title[28];
    char line1[28];
    char line2[28];
    char line3[28];
    bool running;
} TagEmvApp;

static const char* kNdefUriPrefixes[] = {
    "",
    "http://www.",
    "https://www.",
    "http://",
    "https://",
    "tel:",
    "mailto:",
};
#define NDEF_URI_PREFIX_CNT (sizeof(kNdefUriPrefixes) / sizeof(kNdefUriPrefixes[0]))

static bool tag_load_stealth_pref(void) {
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
 * @brief Parse raw Ultralight/NTAG user memory bytes into readable NDEF record summary.
 */
static void tag_parse_ndef(
    const uint8_t* mem,
    size_t len,
    char* title,
    size_t tsz,
    char* l1,
    size_t l1sz,
    char* l2,
    size_t l2sz,
    char* l3,
    size_t l3sz) {
    size_t i = 0;
    while(i + 2u < len) {
        uint8_t tlv = mem[i++];
        if(tlv == 0x00u) continue;
        if(tlv == 0xFEu) break;
        size_t tlen = mem[i++];
        if(tlen == 0xFFu) {
            if(i + 2u > len) break;
            tlen = ((size_t)mem[i] << 8) | (size_t)mem[i + 1u];
            i += 2u;
        }
        if(tlv == 0x03u && tlen >= 4u && i < len) {
            size_t avail = len - i;
            size_t parse_end = i + ((tlen < avail) ? tlen : avail);
            uint8_t hdr = mem[i];
            uint8_t tnf = hdr & 0x07u;
            bool sr = (hdr & 0x10u) != 0u;
            bool il = (hdr & 0x08u) != 0u;
            size_t pos = i + 1u;
            if(pos >= parse_end) break;
            uint8_t type_len = mem[pos++];
            uint32_t pay_len = 0;
            if(sr) {
                if(pos >= parse_end) break;
                pay_len = mem[pos++];
            } else {
                if(pos + 4u > parse_end) break;
                pay_len = ((uint32_t)mem[pos] << 24) | ((uint32_t)mem[pos + 1] << 16) |
                          ((uint32_t)mem[pos + 2] << 8) | mem[pos + 3];
                pos += 4u;
            }
            uint8_t id_len = 0;
            if(il && pos < parse_end) id_len = mem[pos++];

            if(pos + type_len + id_len > parse_end) break;
            const uint8_t* rtype = &mem[pos];
            pos += type_len + id_len;
            if(pos >= parse_end) break;
            if(pos + pay_len > parse_end) pay_len = (uint32_t)(parse_end - pos);
            const uint8_t* pay = &mem[pos];

            char decoded[64] = {0};
            if(tnf == 1u && type_len == 1u && rtype[0] == 'U' && pay_len >= 1u) {
                snprintf(title, tsz, "NDEF: URI Record");
                uint8_t pfx_id = pay[0];
                const char* pfx = (pfx_id < NDEF_URI_PREFIX_CNT) ? kNdefUriPrefixes[pfx_id] : "";
                size_t dp = (size_t)snprintf(decoded, sizeof(decoded), "%s", pfx);
                for(size_t k = 1u; k < pay_len && dp + 1u < sizeof(decoded); k++) {
                    uint8_t c = pay[k];
                    decoded[dp++] = (c >= 0x20u && c <= 0x7Eu) ? (char)c : '.';
                }
                decoded[dp] = '\0';
            } else if(tnf == 1u && type_len == 1u && rtype[0] == 'T' && pay_len >= 1u) {
                snprintf(title, tsz, "NDEF: Text Record");
                uint8_t lang_len = pay[0] & 0x3Fu;
                size_t start = 1u + lang_len;
                size_t dp = 0;
                for(size_t k = start; k < pay_len && dp + 1u < sizeof(decoded); k++) {
                    uint8_t c = pay[k];
                    decoded[dp++] = (c >= 0x20u && c <= 0x7Eu) ? (char)c : ' ';
                }
                decoded[dp] = '\0';
            } else if(tnf == 2u) {
                snprintf(title, tsz, "NDEF: MIME / WiFi");
                size_t dp = 0;
                for(size_t k = 0; k < type_len && dp + 1u < sizeof(decoded); k++) {
                    uint8_t c = rtype[k];
                    decoded[dp++] = (c >= 0x20u && c <= 0x7Eu) ? (char)c : '.';
                }
                decoded[dp] = '\0';
            } else {
                snprintf(title, tsz, "NDEF: TNF=%u (%luB)", (unsigned)tnf, (unsigned long)pay_len);
                snprintf(decoded, sizeof(decoded), "Binary / Custom NDEF");
            }

            snprintf(l1, l1sz, "%.22s", decoded);
            snprintf(l2, l2sz, "%.22s", (strlen(decoded) > 22u) ? (decoded + 22u) : "");
            snprintf(l3, l3sz, "NDEF TLV: %u bytes", (unsigned)tlen);
            return;
        }
        i += tlen;
    }

    snprintf(title, tsz, "NTAG / Ultralight");
    snprintf(l1, l1sz, "No NDEF TLV found");
    snprintf(l2, l2sz, "Empty or raw user data");
    snprintf(l3, l3sz, "Pages 4..35 scanned");
}

/**
 * @brief MfUltralight poller callback reading pages 4..35 for NDEF decoding.
 */
static NfcCommand tag_ul_poller_cb(NfcGenericEvent event, void* ctx) {
    TagEmvApp* app = (TagEmvApp*)ctx;
    const MfUltralightPollerEvent* ul_evt = (const MfUltralightPollerEvent*)event.event_data;

    if(ul_evt->type == MfUltralightPollerEventTypeRequestMode) {
        ul_evt->data->poller_mode = MfUltralightPollerModeRead;
        return NfcCommandContinue;
    }

    if(ul_evt->type == MfUltralightPollerEventTypeReadSuccess) {
        const MfUltralightData* data =
            (const MfUltralightData*)nfc_poller_get_data(app->poller);

        TagEmvEvent out;
        memset(&out, 0, sizeof(out));
        out.type = TagEvtDone;
        out.gen = app->scan_gen;
        out.ok = true;

        uint8_t* user_mem = calloc(1, TAG_USER_MEM_MAX);
        if(user_mem && data && data->pages_read > 4u) {
            size_t copy_pages = data->pages_read - 4u;
            if(copy_pages > (TAG_USER_MEM_MAX / 4u)) copy_pages = TAG_USER_MEM_MAX / 4u;
            for(size_t p = 0; p < copy_pages; p++) {
                memcpy(user_mem + p * 4u, data->page[4u + p].data, 4u);
            }
            tag_parse_ndef(
                user_mem,
                copy_pages * 4u,
                out.title,
                sizeof(out.title),
                out.line1,
                sizeof(out.line1),
                out.line2,
                sizeof(out.line2),
                out.line3,
                sizeof(out.line3));
        } else {
            snprintf(out.title, sizeof(out.title), "Tag Read Empty");
            snprintf(out.line1, sizeof(out.line1), "No user pages read");
        }
        free(user_mem);

        furi_message_queue_put(app->queue, &out, 0);
        return NfcCommandStop;
    }

    if(ul_evt->type == MfUltralightPollerEventTypeReadFailed ||
       ul_evt->type == MfUltralightPollerEventTypeCardLocked) {
        TagEmvEvent out;
        memset(&out, 0, sizeof(out));
        out.type = TagEvtDone;
        out.gen = app->scan_gen;
        out.ok = false;
        snprintf(out.title, sizeof(out.title), "Read Failed / Locked");
        snprintf(out.line1, sizeof(out.line1), "Not NTAG/UL or locked");
        furi_message_queue_put(app->queue, &out, 0);
        return NfcCommandStop;
    }

    return NfcCommandContinue;
}

/**
 * @brief Parse public EMV PPSE TLV response (AID tag 0x4F and App Label tag 0x50).
 */
static void tag_parse_emv_ppse(
    const uint8_t* buf,
    size_t len,
    char* title,
    size_t tsz,
    char* l1,
    size_t l1sz,
    char* l2,
    size_t l2sz,
    char* l3,
    size_t l3sz) {
    char aid_hex[24] = "Unknown AID";
    char label[24] = "No App Label";
    const char* scheme = "ISO-4 SmartCard";

    for(size_t i = 0; i + 2u < len; i++) {
        if(buf[i] == 0x4Fu && buf[i + 1u] >= 5u && (i + 2u + buf[i + 1u]) <= len) {
            uint8_t alen = buf[i + 1u];
            const uint8_t* aid = &buf[i + 2u];
            size_t pos = 0;
            for(size_t k = 0; k < alen && pos + 2u < sizeof(aid_hex); k++) {
                pos += (size_t)snprintf(aid_hex + pos, sizeof(aid_hex) - pos, "%02X", aid[k]);
            }
            if(aid[0] == 0xA0u && aid[1] == 0x00u && aid[2] == 0x00u) {
                if(aid[3] == 0x00u && aid[4] == 0x03u) scheme = "EMV: VISA";
                else if(aid[3] == 0x00u && aid[4] == 0x04u) scheme = "EMV: MASTERCARD";
                else if(aid[3] == 0x00u && aid[4] == 0x25u) scheme = "EMV: AMEX";
                else if(aid[3] == 0x01u && aid[4] == 0x52u) scheme = "EMV: DISCOVER";
                else if(aid[3] == 0x00u && aid[4] == 0x65u) scheme = "EMV: JCB";
            }
            i += 1u + alen;
        } else if(buf[i] == 0x50u && buf[i + 1u] >= 2u && (i + 2u + buf[i + 1u]) <= len) {
            uint8_t llen = buf[i + 1u];
            size_t cp = 0;
            for(size_t k = 0; k < llen && cp + 1u < sizeof(label); k++) {
                uint8_t c = buf[i + 2u + k];
                label[cp++] = (c >= 0x20u && c <= 0x7Eu) ? (char)c : ' ';
            }
            label[cp] = '\0';
            i += 1u + llen;
        }
    }

    snprintf(title, tsz, "%s", scheme);
    snprintf(l1, l1sz, "Lbl: %.18s", label);
    snprintf(l2, l2sz, "AID: %.18s", aid_hex);
    snprintf(l3, l3sz, "Read-Only Public PPSE");
}

/**
 * @brief ISO14443-4A poller callback issuing read-only SELECT 2PAY.SYS.DDF01 (PPSE).
 */
static NfcCommand tag_emv_poller_cb(NfcGenericEvent event, void* ctx) {
    TagEmvApp* app = (TagEmvApp*)ctx;
    Iso14443_4aPoller* iso4 = (Iso14443_4aPoller*)event.instance;
    const Iso14443_4aPollerEvent* ev4 = (const Iso14443_4aPollerEvent*)event.event_data;

    if(ev4->type == Iso14443_4aPollerEventTypeReady) {
        /* Standard read-only EMV PPSE SELECT APDU: 2PAY.SYS.DDF01 */
        static const uint8_t kSelectPpse[] = {
            0x00, 0xA4, 0x04, 0x00, 0x0E, 0x32, 0x50, 0x41, 0x59, 0x2E,
            0x53, 0x59, 0x53, 0x2E, 0x44, 0x44, 0x46, 0x30, 0x31, 0x00,
        };
        BitBuffer* tx = bit_buffer_alloc(32);
        BitBuffer* rx = bit_buffer_alloc(256);
        bit_buffer_copy_bytes(tx, kSelectPpse, sizeof(kSelectPpse));

        Iso14443_4aError err = iso14443_4a_poller_send_block(iso4, tx, rx);

        TagEmvEvent out;
        memset(&out, 0, sizeof(out));
        out.type = TagEvtDone;
        out.gen = app->scan_gen;

        if(err == Iso14443_4aErrorNone && bit_buffer_get_size_bytes(rx) >= 2u) {
            size_t rlen = bit_buffer_get_size_bytes(rx);
            const uint8_t* rdata = bit_buffer_get_data(rx);
            if(rdata[rlen - 2u] == 0x90u && rdata[rlen - 1u] == 0x00u) {
                out.ok = true;
                tag_parse_emv_ppse(
                    rdata,
                    rlen - 2u,
                    out.title,
                    sizeof(out.title),
                    out.line1,
                    sizeof(out.line1),
                    out.line2,
                    sizeof(out.line2),
                    out.line3,
                    sizeof(out.line3));
            } else {
                out.ok = true;
                snprintf(out.title, sizeof(out.title), "ISO14443-4A Card");
                snprintf(
                    out.line1,
                    sizeof(out.line1),
                    "PPSE SW: %02X%02X",
                    rdata[rlen - 2u],
                    rdata[rlen - 1u]);
                snprintf(out.line2, sizeof(out.line2), "Non-EMV SmartCard");
                snprintf(out.line3, sizeof(out.line3), "(DESFire / Transit / ID)");
            }
        } else {
            out.ok = false;
            snprintf(out.title, sizeof(out.title), "No ISO-4 Response");
            snprintf(out.line1, sizeof(out.line1), "Hold card flat on back");
        }

        bit_buffer_free(tx);
        bit_buffer_free(rx);
        furi_message_queue_put(app->queue, &out, 0);
        return NfcCommandStop;
    }

    if(ev4->type == Iso14443_4aPollerEventTypeError) {
        TagEmvEvent out;
        memset(&out, 0, sizeof(out));
        out.type = TagEvtDone;
        out.gen = app->scan_gen;
        out.ok = false;
        snprintf(out.title, sizeof(out.title), "ISO-4 Activation Err");
        snprintf(out.line1, sizeof(out.line1), "Card is not ISO14443-4A");
        furi_message_queue_put(app->queue, &out, 0);
        return NfcCommandStop;
    }

    return NfcCommandContinue;
}

static void tag_stop_rf(TagEmvApp* app) {
    app->scan_gen++;
    if(app->poller) {
        nfc_poller_stop(app->poller);
        nfc_poller_free(app->poller);
        app->poller = NULL;
    }
    if(app->nfc) {
        nfc_free(app->nfc);
        app->nfc = NULL;
    }
    notification_message(app->notifications, &sequence_blink_stop);
}

static void tag_start_scan(TagEmvApp* app) {
    tag_stop_rf(app);

    furi_mutex_acquire(app->mutex, FuriWaitForever);
    InspectTab tab = app->tab;
    app->state = InspectStateScanning;
    app->anim_tick = 0;
    furi_mutex_release(app->mutex);

    notification_message(app->notifications, &sequence_blink_start_cyan);
    app->nfc = nfc_alloc();
    if(tab == InspectTabNdef) {
        app->poller = nfc_poller_alloc(app->nfc, NfcProtocolMfUltralight);
        nfc_poller_start(app->poller, tag_ul_poller_cb, app);
    } else {
        app->poller = nfc_poller_alloc(app->nfc, NfcProtocolIso14443_4a);
        nfc_poller_start(app->poller, tag_emv_poller_cb, app);
    }
    view_port_update(app->view_port);
}

static void tag_draw_cb(Canvas* canvas, void* ctx) {
    TagEmvApp* app = (TagEmvApp*)ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    Color fg = app->stealth_hud ? ColorWhite : ColorBlack;
    Color bg = app->stealth_hud ? ColorBlack : ColorWhite;

    canvas_set_color(canvas, bg);
    canvas_draw_box(canvas, 0, 0, 128, 64);

    canvas_set_color(canvas, fg);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, bg);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(
        canvas,
        3,
        9,
        (app->tab == InspectTabNdef) ? "SCORPION: NDEF TAG [L/R]" : "SCORPION: EMV INFO [L/R]");

    canvas_set_color(canvas, fg);

    if(app->state == InspectStateIdle) {
        canvas_draw_frame(canvas, 4, 15, 120, 36);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(
            canvas, 12, 29, (app->tab == InspectTabNdef) ? "NDEF INSPECTOR" : "EMV PUBLIC INFO");
        canvas_set_font(canvas, FontSecondary);
        canvas_draw_str(
            canvas,
            8,
            42,
            (app->tab == InspectTabNdef) ? "Decode URI/Text/WiFi" : "Read-Only AID & Label");
    } else if(app->state == InspectStateScanning) {
        canvas_draw_frame(canvas, 4, 15, 120, 36);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 14, 29, "READING TAG...");
        canvas_set_font(canvas, FontSecondary);
        canvas_draw_str(canvas, 14, 39, "Hold card to back");
        canvas_draw_frame(canvas, 14, 42, 98, 5);
        int32_t bx = 16 + ((app->anim_tick * 9) % 80);
        canvas_draw_box(canvas, bx, 44, 14, 1);
    } else {
        canvas_draw_str(canvas, 2, 22, app->title);
        canvas_draw_line(canvas, 0, 24, 128, 24);
        canvas_draw_str(canvas, 2, 34, app->line1);
        canvas_draw_str(canvas, 2, 43, app->line2);
        canvas_draw_str(canvas, 2, 52, app->line3);
    }

    canvas_draw_line(canvas, 0, 54, 128, 54);
    canvas_draw_str(canvas, 2, 63, "[OK]Scan [U]Dark [L/R]");

    furi_mutex_release(app->mutex);
}

static void tag_input_cb(InputEvent* ev, void* ctx) {
    TagEmvApp* app = (TagEmvApp*)ctx;
    TagEmvEvent e;
    memset(&e, 0, sizeof(e));
    e.type = TagEvtInput;
    e.input = *ev;
    furi_message_queue_put(app->queue, &e, FuriWaitForever);
}

int32_t tag_emv_view_app(void* p) {
    UNUSED(p);

    TagEmvApp* app = malloc(sizeof(TagEmvApp));
    furi_check(app != NULL);
    memset(app, 0, sizeof(TagEmvApp));

    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->queue = furi_message_queue_alloc(10, sizeof(TagEmvEvent));
    app->view_port = view_port_alloc();
    app->gui = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->stealth_hud = tag_load_stealth_pref();
    app->tab = InspectTabNdef;
    app->state = InspectStateIdle;
    app->running = true;

    view_port_draw_callback_set(app->view_port, tag_draw_cb, app);
    view_port_input_callback_set(app->view_port, tag_input_cb, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    TagEmvEvent ev;
    while(app->running) {
        if(furi_message_queue_get(app->queue, &ev, 120) != FuriStatusOk) {
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            bool anim = (app->state == InspectStateScanning);
            if(anim) app->anim_tick++;
            furi_mutex_release(app->mutex);
            if(anim) view_port_update(app->view_port);
            continue;
        }

        if(ev.type == TagEvtInput) {
            if(ev.input.type != InputTypeShort) continue;
            if(ev.input.key == InputKeyBack) {
                if(app->state == InspectStateScanning) {
                    tag_stop_rf(app);
                    furi_mutex_acquire(app->mutex, FuriWaitForever);
                    app->state = InspectStateIdle;
                    furi_mutex_release(app->mutex);
                    view_port_update(app->view_port);
                } else {
                    app->running = false;
                }
            } else if(ev.input.key == InputKeyLeft || ev.input.key == InputKeyRight) {
                tag_stop_rf(app);
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->tab = (app->tab == InspectTabNdef) ? InspectTabEmv : InspectTabNdef;
                app->state = InspectStateIdle;
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            } else if(ev.input.key == InputKeyOk) {
                tag_start_scan(app);
            } else if(ev.input.key == InputKeyUp) {
                furi_mutex_acquire(app->mutex, FuriWaitForever);
                app->stealth_hud = !app->stealth_hud;
                furi_mutex_release(app->mutex);
                view_port_update(app->view_port);
            }
        } else if(ev.gen == app->scan_gen && ev.type == TagEvtDone) {
            tag_stop_rf(app);
            if(ev.ok) notification_message(app->notifications, &sequence_success);

            furi_mutex_acquire(app->mutex, FuriWaitForever);
            snprintf(app->title, sizeof(app->title), "%s", ev.title);
            snprintf(app->line1, sizeof(app->line1), "%s", ev.line1);
            snprintf(app->line2, sizeof(app->line2), "%s", ev.line2);
            snprintf(app->line3, sizeof(app->line3), "%s", ev.line3);
            app->state = InspectStateResult;
            furi_mutex_release(app->mutex);
            view_port_update(app->view_port);
        }
    }

    tag_stop_rf(app);
    gui_remove_view_port(app->gui, app->view_port);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    view_port_free(app->view_port);
    furi_message_queue_free(app->queue);
    furi_mutex_free(app->mutex);
    free(app);

    return 0;
}
