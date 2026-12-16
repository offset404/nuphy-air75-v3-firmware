/* Dual-role key decisions. Records that must wait for an earlier press
 * are revisited in FIFO order. Ticks roll over every 65,536 units. */
#include <stdbool.h>
#include <stddef.h>
#include "input.h"
enum { QUEUE_SIZE=8, TAP_WINDOW=200, COUNT_MASK=0xf0, INTERRUPTED=1 };
extern KeyRecord tapping, waiting[QUEUE_SIZE];
extern uint8_t wait_head,wait_tail;
extern void dispatch_action(KeyRecord *event);
extern unsigned live_action(uint32_t pos),is_tap_key(const KeyRecord *event);
extern void clear_input_reports(void);
extern void begin_tap(KeyRecord *event);
extern void observe_record(KeyRecord record);
extern void observe_timeout(Input input);

static unsigned next_slot(unsigned index) { return (index+1)&(QUEUE_SIZE-1); }
static bool same_key(const KeyRecord *a,const KeyRecord *b) {
    return a->input.column==b->input.column && a->input.row==b->input.row;
}
static bool in_window(const KeyRecord *event) {
    return (uint16_t)(event->input.tick-tapping.input.tick)<TAP_WINDOW;
}
static void first_tap(KeyRecord *event) {
    event->tap=(event->tap&~COUNT_MASK)|0x10;
}
static void observe_queue(void) {
    for (unsigned i=wait_tail;i!=wait_head;i=next_slot(i))
        observe_record(waiting[i]);
}
/* A queued release can retroactively confirm this press as a tap. */
void find_queued_release(void) {
    for (unsigned i=wait_tail;i!=wait_head;i=next_slot(i)) {
        KeyRecord *event=&waiting[i];
        if (event->input.type && same_key(event,&tapping) && !event->input.pressed && in_window(event)) {
            first_tap(&tapping);
            first_tap(event);
            dispatch_action(&tapping);
            observe_queue();
            return;
        }
    }
}
static bool defer_other_release(const KeyRecord *event) {
    for (unsigned i=wait_tail;i!=wait_head;i=next_slot(i))
        if (same_key(event,&waiting[i]) && waiting[i].input.pressed) return true;
    unsigned code=live_action((event->input.row<<8)|event->input.column);
    unsigned kind=(code>>12)&15, key=code&255;
    if (kind==10 || kind==11)
        return key<0xf0 || (key>=0xf1 && key<=0xf3);
    if (kind>3) return false;
    if (key>=0xe0 && key<=0xe7) return true;
    return (code&0xf00) && (kind<2 ? !key : !(event->tap&COUNT_MASK));
}
static void inherit_tap(KeyRecord *event) {
    event->tap=(event->tap&~255u)|(uint8_t)tapping.tap;
}
static void confirm_tap(KeyRecord *event) {
    dispatch_action(event);
    tapping=*event;
    observe_record(tapping);
}
static void start_tap(KeyRecord *event,bool first) {
    tapping=*event;
    if (first) begin_tap(&tapping);
    if (!(tapping.tap&COUNT_MASK) && tapping.input.pressed) find_queued_release();
    observe_record(tapping);
}
static void end_tap(void) {
    tapping=(KeyRecord){0};
    observe_record(tapping);
}

/* False means reprocess this event later, even if a pending press just
 * produced output. Type zero is an idle tick that can expire a decision. */
unsigned process_tap(KeyRecord *event) {
    bool down=event->input.pressed;
    if (!tapping.input.type) {
        if (!event->input.type) return true;
        if (down && is_tap_key(event)) start_tap(event,true);
        else dispatch_action(event);
        return true;
    }
    bool same=same_key(&tapping,event), early=in_window(event);
    unsigned count=(tapping.tap&COUNT_MASK)>>4;
    if (!tapping.input.pressed) {
        if (!early) {
            observe_timeout(event->input);
            end_tap();
            return false;
        }
        if (!event->input.type) return true;
        if (!down) dispatch_action(event);
        else if (same) {
            if (!count || (tapping.tap&INTERRUPTED)) tapping=*event;
            else {
                inherit_tap(event);
                if (count<15) event->tap+=0x10;
                confirm_tap(event);
            }
        } else if (is_tap_key(event)) start_tap(event,false);
        else {
            tapping.tap|=INTERRUPTED;
            dispatch_action(event);
        }
        return true;
    }
    if (!count && !early) {
        observe_timeout(event->input);
        dispatch_action(&tapping);
        end_tap();
        return false;
    }
    if (!event->input.type) return true;
    if (!count) {
        if (down) {
            tapping.tap|=INTERRUPTED;
            dispatch_action(&tapping);
            end_tap();
        } else if (same) {
            first_tap(&tapping);
            observe_record(tapping);
            dispatch_action(&tapping);
            inherit_tap(event);
        } else if (!defer_other_release(event)) {
            dispatch_action(event);
            return true;
        }
        return false;
    }
    if (same && !down) {
        inherit_tap(event);
        if (early) confirm_tap(event);
        else {
            dispatch_action(event);
            tapping=(KeyRecord){0};
        }
    } else if (is_tap_key(event) && down) {
        if (count>1) {
            KeyRecord release=tapping;
            release.input.tick=event->input.tick;
            release.input.pressed=0;
            dispatch_action(&release);
        }
        start_tap(event,false);
    } else dispatch_action(event);
    return true;
}
void handle_record(KeyRecord *event) {
    bool consumed=process_tap(event);
    if (event->input.type) {
        if (consumed) observe_record(*event);
        else {
            unsigned next=next_slot(wait_head);
            if (next==wait_tail) {
                clear_input_reports();
                wait_head=wait_tail=0;
                tapping=(KeyRecord){0};
                return;
            }
            waiting[wait_head]=*event;
            wait_head=next;
            observe_queue();
        }
    }
    while (wait_head!=wait_tail && process_tap(&waiting[wait_tail])) {
        observe_record(waiting[wait_tail]);
        wait_tail=next_slot(wait_tail);
    }
}

/* This freestanding target lowers whole-record assignments to memcpy. */
extern void copy_bytes(void *dst,const void *src,unsigned n);
void *memcpy(void *dst,const void *src,size_t n) {
    copy_bytes(dst,src,n);
    return dst;
}
