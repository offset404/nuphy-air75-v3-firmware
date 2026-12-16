/* Board startup, reset mode selection and encoder pin quiescence.
 * The storage routine and hardware services are external device interfaces.
 * Tests replace them only in the emulator. */
#include <stdint.h>
#include <stddef.h>

typedef struct {
    volatile uint32_t direction, level, set, clear, pull_up, pull_down;
} ControlPins;
typedef struct Transport Transport;
struct Transport {
    void (*reserved[7])(void);
    void (*started)(Transport *);
};
_Static_assert(offsetof(Transport,started)==28, "transport callback");

extern ControlPins control_pins;
extern volatile uint16_t clock_control;
extern volatile uint8_t reset_inhibited;
extern uint8_t wake_state, service_started;
extern uint32_t active_page, services_time;
extern unsigned page_operation(unsigned command, unsigned offset, void *data, unsigned size);
extern void prepare_pins(void), select_transport(void);
extern unsigned sleep_hook(unsigned mode);
extern unsigned load_record(void *);
extern unsigned schedule_page(unsigned id, unsigned size, const void *data);
extern void invalidate_slots(void), configure_services(uint32_t mask, unsigned options);
extern void start_events(void);
extern uint32_t stable_counter(void);
extern Transport *transport_if_ready(void);

enum { ERASE = 9, WRITE = 10, READ = 11, MODE_PAGE = 0x4f00, PAGE_SIZE = 256 };

void set_wake_pin(unsigned level)
{
    const unsigned bit = 1u << 12;
    if (level) control_pins.set |= bit;
    else control_pins.clear |= bit;
    control_pins.pull_down &= ~bit;
    control_pins.direction |= bit;
    wake_state = level;
}

void prepare_reset(unsigned mode)
{
    set_wake_pin(0);
    prepare_pins();
    /* The two contacts are released separately. Combining the masks changes
     * the order of pin transitions even when the final values are identical. */
    for (unsigned bit = 1u << 20; bit <= (1u << 21); bit <<= 1) {
        control_pins.pull_down |= bit;
        control_pins.pull_up &= ~bit;
        control_pins.direction &= ~bit;
    }
    sleep_hook(mode);
}

void write_reset_mode(unsigned mode)
{
    uint8_t page[PAGE_SIZE];
    if (mode!=5 && mode!=10 && mode!=80 && mode!=160) return;
    while ((uint8_t)page_operation(READ, MODE_PAGE, page, sizeof page)) {}
    page[0] = mode;
    do {
        while (page_operation(ERASE, MODE_PAGE, NULL, sizeof page)) {}
    } while (page_operation(WRITE, MODE_PAGE, page, sizeof page));
}

unsigned consume_mode_marker(void)
{
    uint8_t marker;
    if (page_operation(READ, 5, &marker, 1) != 1) return 1;
    if (marker != 0xbb) return 0;
    marker = 0x88;
    page_operation(WRITE, 5, &marker, 1);
    return 1;
}

void start_services(uint32_t mask, unsigned options)
{
    invalidate_slots();
    configure_services(mask, options);
    start_events();
    if (!service_started) {
        services_time = stable_counter();
        service_started = 1;
    }
}

static __attribute__((noipa)) void notify_started(void)
{
    Transport *current = transport_if_ready();
    if (current) current->started(current);
    (void)reset_inhibited;
}

void initialize_transport(void)
{
    uint8_t record[48];
    clock_control |= 0x2000;
    select_transport();
    load_record(record);
    if (record[27]!=0xff && (record[27]&1)) {
        for (unsigned page=0x7800; page<0x7c00; page+=PAGE_SIZE) {
            active_page = page;
            schedule_page(0x410,0,0);
        }
        page_operation(ERASE,0x500,NULL,sizeof record);
    }
    start_services(UINT32_MAX, 0);
    notify_started();
}
