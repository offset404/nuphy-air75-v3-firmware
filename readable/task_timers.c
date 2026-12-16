/* Deadlines are hardware ticks. Delayed task events use 1/1600 s units,
 * while primary callbacks are installed with absolute counter values. */
#include "scheduler.h"

static __attribute__((noinline)) Timer *timer_for_event(unsigned task,unsigned events)
{
    for (Timer *p=active_timers;p;p=p->next)
        if (p->task==task && p->events==events) return p;
    return NULL;
}

/* Keep the original public address. GCC can place the larger body
 * in another free part of the same execution region. */
Timer *find_timer(unsigned task,unsigned events)
{
    return timer_for_event(task,events);
}

static Timer *new_timer(unsigned task,unsigned mask,unsigned time,unsigned period)
{
    Timer *p=pool_reserve(sizeof *p,0xff00|task);
    if (!p) {
        if (pool_error) pool_error(4,task);
        return NULL;
    }
    Timer **tail=&active_timers;
    while (*tail) tail=&(*tail)->next;
    *tail=p;
    p->next=NULL;
    p->task=task;
    p->events=mask;
    p->deadline=time;
    p->period=period;
    return p;
}

unsigned post_delayed_bits(unsigned task,unsigned mask,unsigned delay)
{
    if (task>=ble_runtime.count || !link_clock ||
        units_to_ticks(delay)>task_clock.wrap-LATE_WINDOW) return 0;
    unsigned now=link_clock();
    /* Reread the frequency after the clock callback as in the device. */
    unsigned deadline=add_ticks(now,units_to_ticks(delay));
    Timer *p=find_timer(task,mask);
    if (p) p->deadline=deadline;
    else {
        p=new_timer(task,mask,deadline,0);
        if (!p) return 0;
        p->flags=1;
    }
    return 1;
}

unsigned post_periodic_bits(unsigned task,unsigned mask,unsigned period)
{
    post_delayed_bits(task,mask,period);
    Timer *p=find_timer(task,mask);
    if (!p) return FULL;
    p->period=units_to_ticks(period);
    return 0;
}

static __attribute__((noinline)) unsigned retire_event(unsigned task,unsigned mask)
{
    Timer *p=find_timer(task,mask);
    if (p) p->events=0; /* RAM timer traversal reclaims the node. */
    cancel_task_timer(task,mask);
    if (task==ble_runtime.current) cancelled_events|=mask;
    return p ? 0 : NOT_FOUND;
}

/* Keep the original public address. GCC can place the larger body
 * in another free part of the same execution region. */
unsigned clear_task_bits(unsigned task,unsigned mask)
{
    return retire_event(task,mask);
}

unsigned timer_units_left(unsigned task,unsigned mask)
{
    Timer *p=find_timer(task,mask);
    if (!p) return 0;
    unsigned deadline=p->deadline;
    unsigned now=link_clock();
    if (deadline<now) deadline+=task_clock.wrap;
    unsigned delta=deadline-now;
    return delta<task_clock.wrap-LATE_WINDOW ? ticks_to_units(delta,task_clock.hz) : 0;
}

static inline unsigned slot_bit(unsigned index) { return 1u<<(index%SLOTS); }

unsigned schedule_absolute(WorkHandler run,unsigned arg,unsigned time,Byte *id,unsigned period)
{
    if (!run) return BAD_ARGUMENT;
    link_clock();
    for (unsigned i=0;i<SLOTS;++i) {
        if (ble_work[i].run) continue;
        /* Primary timers leave the flags byte untouched. */
        if (!new_timer(0,slot_bit(i),time,period)) return NO_STORAGE;
        ble_work[i]=(Work){run,arg,period};
        if (id) *id=i;
        return 0;
    }
    return FULL;
}

unsigned schedule_once(WorkHandler run,unsigned arg,unsigned delay,Byte *id)
{
    if (!run) return BAD_ARGUMENT;
    for (unsigned i=SLOTS;i<WORK_COUNT;++i) {
        if (ble_work[i].run || !post_delayed_bits(i/SLOTS,slot_bit(i),delay)) continue;
        ble_work[i].run=run;
        ble_work[i].argument=arg;
        if (id) *id=i;
        return 0;
    }
    return FULL;
}

unsigned change_delay(unsigned slot,unsigned delay)
{
    if (slot<SLOTS || slot>=WORK_COUNT || !ble_work[slot].run) return BAD_ARGUMENT;
    unsigned group=slot/SLOTS, bit=slot_bit(slot);
    Timer *p=find_timer(group,bit);
    if (p) {
        cancel_task_timer(group,bit);
        unsigned now=link_clock();
        p->deadline=add_ticks(now,units_to_ticks(delay));
    }
    return 0;
}

unsigned change_deadline(unsigned slot,unsigned deadline)
{
    if (slot>=SLOTS || !ble_work[slot].run) return BAD_ARGUMENT;
    unsigned bit=slot_bit(slot);
    Timer *p=find_timer(0,bit);
    if (p) {
        cancel_task_timer(0,bit);
        p->deadline=deadline;
    }
    return 0;
}

static inline void detach(Work *work)
{
    work->run=NULL;
    work->argument=0;
}

unsigned cancel_work(unsigned slot)
{
    if (slot>=WORK_COUNT || !ble_work[slot].run) return BAD_ARGUMENT;
    clear_task_bits(slot/SLOTS,slot_bit(slot));
    detach(&ble_work[slot]);
    return 0;
}

unsigned ble_primary_task(unsigned group,unsigned events)
{
    for (unsigned i=0;i<SLOTS;++i) {
        unsigned bit=slot_bit(i);
        if (!(events&bit)) continue;
        Work *work=&ble_work[group*SLOTS+i];
        if (work->run) work->run(work->argument);
        if (!ble_work[i].period) detach(work);
        return events^bit;
    }
    return events;
}

unsigned ble_auxiliary_task(unsigned group,unsigned events)
{
    if (events&MESSAGE) {
        void *message=take_task_message(group);
        if (message) release_task_message(message);
        return events^MESSAGE;
    }
    for (unsigned i=0;i<SLOTS;++i) {
        unsigned bit=slot_bit(i);
        if (!(events&bit)) continue;
        Work *work=&ble_work[group*SLOTS+i];
        work->run(work->argument);
        detach(work);
        return events^bit;
    }
    return events;
}
