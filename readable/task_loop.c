/* These entry points execute from RAM. The scheduler runs at most one
 * task per call. Task zero keeps priority until it drains its event mask. */
#include "scheduler.h"
#include "radio_hw.h"

extern void radio_finish_packet(void), service_deferred_radio(void);

void poll_task_timers(void)
{
    Timer **link=&active_timers;
    if (!*link) return;
    while (*link) {
        Timer *p=*link;
        if (p->events) {
            unsigned now=link_clock();
            unsigned age=now-p->deadline;
            if (now<p->deadline) age+=task_clock.wrap;
            if (age>=LATE_WINDOW) {
                if (ble_config.sleep) {
                    unsigned wait=p->deadline-now;
                    if (p->deadline<now) wait+=task_clock.wrap;
                    if (wait<ble_runtime.idle_ticks) ble_runtime.idle_ticks=wait;
                }
                link=&p->next;
                continue;
            }
            ble_runtime.idle_ticks=0;
            post_task_bits(p->task,p->events);
            if (p->period) {
                /* Advance from the old deadline, even if the handler is late. */
                p->deadline=add_ticks(p->deadline,p->period);
                link=&p->next;
                continue;
            }
        }
        *link=p->next;
        pool_release(p);
    }
    unsigned wait=ble_runtime.idle_ticks;
    ble_runtime.idle_ticks=wait>2 ? wait-2 : 0;
}

void service_tasks(void)
{
    if (ble_timers[0]) {
        ble_timers[0]();
        ble_timers[0]=NULL;
    }
    if (radio_link.pending&1) {
        radio_link.pending=0;
        if (radio_link.mode>5) {
            radio_finish_packet();
            ble_timers[radio_link.mode-3]();
        }
    }
    if (ble_timers[2]) ble_timers[2]();

    while (ble_runtime.current<ble_runtime.count && !ble_events[ble_runtime.current])
        ++ble_runtime.current;
    if (ble_runtime.current<ble_runtime.count) {
        unsigned task=ble_runtime.current;
        unsigned events=ble_events[task];
        ble_events[task]=0;
        cancelled_events=0;
        unsigned unhandled=ble_handlers[task](task,events);
        /* Include any new events posted by the handler itself. */
        ble_events[ble_runtime.current]|=unhandled&~cancelled_events;
        if (ble_runtime.current) ++ble_runtime.current;
        if (ble_runtime.current<ble_runtime.count) return;
    }

    ble_runtime.current=0;
    if (ble_timers[0]) return;
    if (radio_link.previous_valid && !radio_link.mode) {
        radio_link.previous_valid=0;
        service_deferred_radio();
    }
    if (!link_clock) return;
    ble_runtime.idle_ticks=task_clock.wrap;
    poll_task_timers();
    if (!ble_config.sleep || ble_config.wake_lead_ticks>ble_runtime.idle_ticks ||
        radio_link.mode>=6 || (exchange.flags&4)) return;
    for (unsigned i=0;i<ble_runtime.count;++i)
        if (ble_events[i]) return;
    run_idle_sleep();
}

#define COUNTER_CONTROL counter_registers[0x20c/4]
#define COUNTER_VALUE counter_registers[0x268/4]

static __attribute__((noinline)) unsigned sample_counter(void)
{
    volatile uint32_t *counter_registers=(volatile uint32_t *)0x4000c000;
    COUNTER_CONTROL=0xb00f;
    __asm__ volatile("fence.i" ::: "memory");
    extern volatile unsigned rollover_count;
    unsigned upper=rollover_count;
    unsigned lower=~COUNTER_VALUE;
    COUNTER_CONTROL=0xf00f;
    return (upper<<26)|(lower>>6);
}

/* Keep the original public address. GCC can place the larger body
 * in another free part of the same execution region. */
unsigned read_downcounter(void)
{
    return sample_counter();
}

unsigned read_stable_clock(void)
{
    volatile uint32_t *counter=(volatile uint32_t *)0x40001038;
    unsigned value;
    do value=*counter; while (value!=*counter);
    return value;
}
