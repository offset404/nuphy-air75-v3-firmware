/* HID transport selection and reports shared by all three interfaces. */
#include "report_transport.h"
#include <stdbool.h>

typedef struct {
    const ReportTransport *active;
    uint16_t consumer, system;
} ReportRouter;
extern ReportRouter report_router;
extern SixKeyReport *primary;
extern BitmapReport *bitmap;
extern void mid_fill(void *,unsigned,unsigned);
extern int stripped_enqueue(unsigned,const void *,unsigned);
extern void event_default(unsigned);
extern uint8_t protocol_enabled;
extern uint16_t key_options;

void io_select_transport(const ReportTransport *table)
{
    report_router.active = table;
}

const ReportTransport *power_selected_transport(void)
{
    return report_router.active;
}

uint8_t current_leds(void)
{
    return report_router.active ? report_router.active->read_leds() : 0;
}

unsigned side_host_leds(void)
{
    return current_leds();
}

void submit_primary(const SixKeyReport *report)
{
    if (report_router.active) report_router.active->primary(report);
}

void submit_bitmap(BitmapReport *report)
{
    if (report_router.active) {
        report->report_id = REPORT_BITMAP;
        report_router.active->bitmap(report);
    }
}

void submit_pointer(const PointerPayload *packet)
{
    if (report_router.active) report_router.active->pointer(packet);
}

/* Releases (usage zero) go through the same filter. Remember transitions
 * even with the cable removed or during transport handoff. */
static void send_usage(uint16_t *previous, uint8_t id, uint16_t usage)
{
    if (*previous == usage) return;
    *previous = usage;
    if (report_router.active) {
        ControlReport report = {id, usage, usage >> 8};
        report_router.active->control(&report);
    }
}

void submit_system(uint16_t usage)
{
    send_usage(&report_router.system, REPORT_SYSTEM, usage);
}

void submit_consumer(uint16_t usage)
{
    send_usage(&report_router.consumer, REPORT_CONSUMER, usage);
}

void six_remove(SixKeyReport *report, uint8_t key)
{
    for (unsigned i=0; i<sizeof report->keys; ++i)
        if (report->keys[i] == key) report->keys[i] = 0;
}

/* Keep modifier and report header intact. */
void hid_clear_keys(void)
{
    if (protocol_enabled && (key_options & 0x80))
        mid_fill(bitmap->bitmap,0,sizeof bitmap->bitmap);
    else
        mid_fill(primary->keys,0,sizeof primary->keys);
}

static bool moved(int8_t delta, int8_t previous)
{
    return delta && delta != previous;
}

unsigned pointer_changed(const PointerPayload *next, const PointerPayload *previous)
{
    return next->buttons != previous->buttons ||
           moved(next->dx,previous->dx) || moved(next->dy,previous->dy) ||
           moved(next->pan,previous->pan) || moved(next->wheel,previous->wheel);
}

void event_hook(unsigned event)
{
    event_default(event);
}

/* The BLE keyboard characteristic excludes the report ID for the bitmap. */
int radio_stripped_control(const ControlReport *report)
{
    return stripped_enqueue(2,report,sizeof *report);
}

int radio_stripped_bitmap(const BitmapReport *report)
{
    return stripped_enqueue(1,&report->modifier,sizeof *report - 1);
}

int radio_stripped_primary(const SixKeyReport *report)
{
    /* If disabled, preserve the original callback's pointer-valued result. */
    if (!protocol_enabled) return (int)(uintptr_t)report;
    return stripped_enqueue(0,report,sizeof *report);
}
