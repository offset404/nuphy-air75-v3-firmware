/* RTC alarm, sleep and event dispatch. Names of peripheral fields are inferred
 * from their use. The 32-bit counter wraps at 24 hours of 32768-Hz ticks. */
#include <stdint.h>
#include "protected_write.h"

static volatile uint8_t *const protected_io = (volatile uint8_t *)0x40001000u;
#define IO8(off)   protected_io[off]
#define IO16(off)  (*(volatile uint16_t *)(protected_io + (off)))
#define IO32(off)  (*(volatile uint32_t *)(protected_io + (off)))
#define LOCK       IO8(0x40)
#define SYSTEM_CTL (*(volatile uint32_t *)0xe000ed10u)
#define IRQ_ENABLE (*(volatile uint32_t *)0xe000e100u)

typedef unsigned (*Task)(unsigned id, unsigned pending);
extern volatile uint8_t rtc_task_id, switch_task_id;
extern volatile uint32_t rtc_expired;
extern Task *task_handlers;
extern void *take_task_message(unsigned);
extern unsigned release_task_message(void *);
extern unsigned post_task_bits(unsigned, unsigned);
extern unsigned cancel_task_timer(unsigned, unsigned);
extern unsigned post_delayed_bits(unsigned, unsigned, unsigned);
extern unsigned clear_task_bits(unsigned, unsigned);
extern unsigned select_task_clock(const void *);
extern void refresh_radio_state(void);
extern uint8_t mode_flag(void);
extern unsigned update_switch(void);
extern void prepare_usb(void);
extern void clear_mode_flag(void);
extern void save_interrupts(uint32_t *);
extern void enable_interrupts(uint32_t);
extern uint32_t samples_flash(void);
extern void protected_set_mode(unsigned);
extern void rtc_flash_operation(unsigned, unsigned, void *, unsigned);
extern void rtc_delay(unsigned);

enum { MESSAGE = 0x8000, REFRESH = 0x2000, REFRESH_INTERVAL = 192000 };

unsigned register_event_task(Task handler)
{
    /* ble_runtime + 1, shared with the scheduler. Each load is volatile. */
    enum { REGISTERED_TASKS=0, TASK_CAPACITY=1 };
    extern volatile uint8_t task_slots[];
    unsigned id = task_slots[REGISTERED_TASKS];
    if (id >= task_slots[TASK_CAPACITY]) return 0xff;
    task_slots[REGISTERED_TASKS] = id + 1;
    task_handlers[id] = handler;
    return id;
}

unsigned rtc_events(unsigned id, unsigned pending)
{
    /* A single event is consumed per scheduler pass, in priority order. */
    if (pending & MESSAGE) {
        void *message = take_task_message(id);
        if (message) release_task_message(message);
        return pending ^ MESSAGE;
    }
    if (pending & 1) return pending ^ 1;
    if (pending & REFRESH) {
        refresh_radio_state();
        post_delayed_bits(rtc_task_id, REFRESH, REFRESH_INTERVAL);
        return pending ^ REFRESH;
    }
    return 0;
}

unsigned reschedule_mode_events(void)
{
    clear_task_bits(switch_task_id, 0x10);
    cancel_task_timer(switch_task_id, 0x10);
    post_delayed_bits(switch_task_id, 4, 7);
    post_task_bits(switch_task_id, 1);
    clear_task_bits(switch_task_id, 0x20);
    return cancel_task_timer(switch_task_id, 0x20);
}

static __attribute__((noipa)) unsigned apply_rtc_init_clock(volatile uint8_t *protected_io)
{
    begin_protected_write_at(protected_io);
    IO8(0x2f) |= 7;
    LOCK = 0;
    return select_task_clock(0);
}

unsigned rtc_init_clock(void)
{
    return apply_rtc_init_clock(protected_io);
}

static __attribute__((noipa)) void apply_rtc_enable_irq(volatile uint8_t *protected_io)
{
    begin_protected_write_at(protected_io);
    IO8(0x0e) |= 8;
    LOCK = 0;
    begin_protected_write_at(protected_io);
    IO8(0x31) |= 0x20;
    LOCK = 0;
    IRQ_ENABLE = 1u << 28;
}

void rtc_enable_irq(void)
{
    apply_rtc_enable_irq(protected_io);
}

unsigned rtc_start(void)
{
    rtc_task_id = register_event_task(rtc_events);
    rtc_init_clock();
    rtc_enable_irq();
    return post_delayed_bits(rtc_task_id, REFRESH, REFRESH_INTERVAL);
}

void rtc_arm(uint32_t deadline)
{
    begin_protected_write_at(protected_io);
    IO32(0x34) = deadline;
    LOCK = 0;
    rtc_expired = 0;
}

/* The stock fast interrupt uses the chip's hardware-saved context, with
 * no software prologue. Check for stackless code and mret in the ELF. */
void rtc_interrupt(void)
{
    *(volatile uint8_t *)0x40001030u = 0x30;
    rtc_expired = 1;
    __asm__ volatile("mret" ::: "memory");
    __builtin_unreachable();
}

static inline __attribute__((always_inline)) void wait_for_interrupt(void)
{
    SYSTEM_CTL &= ~8u;
    __asm__ volatile("wfi\n\tnop\n\tnop" ::: "memory");
}

void rtc_light_sleep(void)
{
    rtc_flash_operation(4, 0, 0, 0);
    *(volatile uint8_t *)0x40001806u = 4;
    SYSTEM_CTL &= ~4u;
    wait_for_interrupt();
}

typedef struct { uint32_t word; uint16_t tail; } FlashSample;
static inline __attribute__((always_inline)) unsigned read_sleep_sample(void)
{
    FlashSample sample = { 0, 0 };
    rtc_flash_operation(6, 0x7f018, &sample, 0);
    return sample.word;
}

static __attribute__((noipa)) void apply_rtc_deep_sleep(volatile uint8_t *protected_io, uint16_t retain)
{
    unsigned expected = read_sleep_sample();
    uint8_t clock = IO8(0x2e);
    uint8_t mode = IO8(0x4e) | 3;
    if (IO16(0x38) >= 0x4000) clock = (clock & ~3u) | 1u;
    begin_protected_write_at(protected_io);
    IO8(0x24) = 0;
    LOCK = 0;
    begin_protected_write_at(protected_io);
    IO8(0x2e) = clock;
    IO8(0x4e) = mode;
    LOCK = 0;
    SYSTEM_CTL |= 4;
    uint16_t plan = (IO16(0x20) & 0x600) | retain | 0x9004;
    __asm__ volatile("nop" ::: "memory");
    begin_protected_write_at(protected_io);
    IO8(0x0f) |= 0x40;
    IO8(0x4b) |= 0x20;
    IO16(0x20) = plan;
    LOCK = 0;
    do {
        wait_for_interrupt();
        rtc_delay(300);
    } while (read_sleep_sample() != expected);
    begin_protected_write_at(protected_io);
    IO8(0x4b) &= ~0x20;
    LOCK = 0;
    rtc_delay(20);
}

void rtc_deep_sleep(uint16_t retain)
{
    apply_rtc_deep_sleep(protected_io, retain);
}

enum SleepResult { SLEPT = 0, OUTSIDE_WINDOW = 2, ALREADY_EXPIRED = 3, MODE_CHANGED = 4 };

enum SleepResult rtc_sleep_until(uint32_t deadline)
{
    const uint32_t day = 86400u * 32768u;
    if (mode_flag() || update_switch()) {
        reschedule_mode_events();
        prepare_usb();
        clear_mode_flag();
        return MODE_CHANGED;
    }
    uint32_t mask;
    save_interrupts(&mask);
    uint32_t now = samples_flash();
    uint32_t delay = deadline - now;
    if (deadline < now) delay += day;
    if (delay < 33 || delay > 0xa6f63c80u) {
        enable_interrupts(mask);
        return OUTSIDE_WINDOW;
    }
    rtc_arm(deadline);
    enable_interrupts(mask);
    if (rtc_expired) return ALREADY_EXPIRED;
    rtc_deep_sleep(0x1a);
    if (rtc_expired) {
        uint32_t next = deadline + 46;
        if (next > day) next -= day; /* Equality is left unchanged in flash. */
        rtc_arm(next);
        rtc_light_sleep();
    }
    protected_set_mode(1);
    return SLEPT;
}
