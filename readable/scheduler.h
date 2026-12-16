#pragma once
#include "radio_abi.h"

/* Runtime state and callback arena shared by the flash API and the RAM
 * scheduler. Only the first three tasks use the 16 callback slots per task. */
typedef unsigned (*TaskHandler)(unsigned task, unsigned events);
typedef void (*WorkHandler)(unsigned argument);
typedef unsigned (*ClockRead)(void);
typedef void (*SchedulerHook)(void);
enum { TASK_GROUPS=3, SLOTS=16, WORK_COUNT=TASK_GROUPS*SLOTS,
       MESSAGE=0x8000, DETACHED=255, BAD_ARGUMENT=2, BAD_TASK=3,
       BUSY=4, BAD_MESSAGE=5, NOT_FOUND=6, FULL=8, NO_STORAGE=11,
       UNITS_PER_SECOND=1600, LATE_WINDOW=30000000 };

typedef struct {
    Byte current, count, capacity, scan_task;
    Byte unknown04[2];
    uint16_t available_bytes;
    uint16_t sample;
    Byte reserved10[6];
    uint32_t idle_ticks, elapsed, last_time, overflows;
    uint32_t *page_cache;
    unsigned page_cursor;
} RadioRuntime;
typedef struct {
    WorkHandler run;
    unsigned argument, period;
} Work;
typedef struct Timer {
    Byte task, flags;
    uint16_t events;
    uint32_t period, deadline;
    struct Timer *next;
} Timer;
/* task_clock +4/+8/+12 also have the independently linked names
 * radio_period, link_tick_hz and ll_schedule_disabled. Keep mode neutral. */
typedef struct {
    ClockRead read;
    uint32_t wrap;
    uint16_t hz, ppm;
    Byte mode, reserved[3];
} ClockConfig;
_Static_assert(sizeof(RadioRuntime)==40 && offsetof(RadioRuntime,count)==1 &&
               offsetof(RadioRuntime,capacity)==2 && offsetof(RadioRuntime,scan_task)==3 &&
               offsetof(RadioRuntime,available_bytes)==6 && offsetof(RadioRuntime,sample)==8 &&
               offsetof(RadioRuntime,page_cache)==32 && offsetof(RadioRuntime,page_cursor)==36 &&
               offsetof(RadioRuntime,idle_ticks)==16 && offsetof(RadioRuntime,overflows)==28,
               "radio scheduler state");
_Static_assert(sizeof(Work)*WORK_COUNT==576 && sizeof(Timer)==16 &&
               offsetof(Timer,deadline)==8 && sizeof(ClockConfig)==16 &&
               offsetof(ClockConfig,wrap)==4 && offsetof(ClockConfig,hz)==8 &&
               offsetof(ClockConfig,mode)==12,"task slab");

extern RadioConfig ble_config;
extern RadioRuntime ble_runtime;
extern Work *ble_work;
extern uint16_t *ble_events, cancelled_events;
extern TaskHandler *ble_handlers;
extern SchedulerHook ble_timers[7];
extern ClockRead link_clock, elapsed_clock;
extern ClockConfig task_clock;
extern Timer *active_timers;
extern void *pool_reserve(unsigned,unsigned);
extern void pool_release(void *);
extern void (*pool_error)(unsigned,unsigned);
extern uint64_t u64_quotient(uint64_t,uint64_t);
extern void copy_bytes(void *,const void *,unsigned);

unsigned ble_primary_task(unsigned,unsigned);
unsigned ble_auxiliary_task(unsigned,unsigned);
unsigned post_task_bits(unsigned,unsigned);
unsigned cancel_task_timer(unsigned,unsigned);
unsigned clear_task_bits(unsigned,unsigned);
unsigned post_delayed_bits(unsigned,unsigned,unsigned);
void *take_task_message(unsigned);
unsigned release_task_message(void *);
void ble_reset_pending(void);
void run_idle_sleep(void);
void poll_task_timers(void);
unsigned install_tick_source(ClockRead);
void set_scheduler_hook(SchedulerHook,unsigned);
unsigned timer_units_left(unsigned,unsigned);
unsigned select_task_clock(const void *);

/* The hardware counter wraps at the configured period, not necessarily
 * at 2^32. Keep the carry test for a period near UINT32_MAX. */
static inline unsigned add_ticks(unsigned base, unsigned ticks)
{
    unsigned sum=base+ticks;
    return sum<ticks || sum>=task_clock.wrap ? sum-task_clock.wrap : sum;
}
static inline unsigned ticks_to_units(unsigned ticks,unsigned hz)
{
    return u64_quotient((uint64_t)ticks*UNITS_PER_SECOND,hz);
}
static inline unsigned units_to_ticks(unsigned units)
{
    return u64_quotient((uint64_t)units*task_clock.hz+UNITS_PER_SECOND/2,UNITS_PER_SECOND);
}
