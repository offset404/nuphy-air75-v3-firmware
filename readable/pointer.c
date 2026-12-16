/* Keyboard-driven cursor, scroll, and the on-board command interpreter.
 * HID usages identify individual command keys. Internal pointer usages range
 * from 0xcd through 0xdf. The two repeat streams share acceleration keys. */
#include "key_devices.h"
#include <stdbool.h>
#include <stddef.h>

typedef struct {
    uint8_t delay_10ms, interval_ms, max_speed, ramp_steps;
} RepeatProfile;
typedef struct {
    RepeatProfile cursor, scroll;
} PointerSettings;
typedef struct {
    uint32_t mode;
    uint8_t selection;
    uint8_t *setting;
} Command;
_Static_assert(sizeof(PointerSettings)==8 && sizeof(PointerState)==8,"pointer layout");
_Static_assert(offsetof(Command,setting)==8,"command layout");
extern PointerSettings pointer_settings;
extern PointerState pointer_state;
extern Command command;
extern uint16_t moved_at, scrolled_at;
extern uint8_t input_flags;
extern uint16_t key_options;

extern void copy_bytes(void *,const void *,unsigned);
extern void submit_pointer(const PointerPayload *);
extern unsigned pointer_changed(const PointerPayload *,const PointerPayload *);
extern uint16_t ticks16(void), elapsed16(uint16_t since);

enum {
    CURSOR_UP=0xcd, CURSOR_DOWN, CURSOR_LEFT, CURSOR_RIGHT, FIRST_BUTTON,
    WHEEL_UP=0xd9, WHEEL_DOWN, PAN_LEFT, PAN_RIGHT, SLOW, MEDIUM, FAST
};

/* Force a fixed fraction of the maximum while an acceleration key is
 * down. Otherwise ramp from the first step to the configured speed. */
static unsigned step(const RepeatProfile *p, unsigned repeat, unsigned unit) {
    unsigned speed=p->max_speed*unit;
    unsigned accel=pointer_state.acceleration;
    if (accel&1) speed/=4;
    else if (accel&2) speed/=2;
    else if (!(accel&4)) {
        if (!repeat) return unit;
        if (repeat<p->ramp_steps) speed=speed*repeat/p->ramp_steps;
    }
    return speed==0 ? 1 : speed>127 ? 127 : speed;
}
unsigned cursor_step(void) {
    return step(&pointer_settings.cursor,pointer_state.cursor_repeat,8);
}
static int wheel_step(void) {
    return step(&pointer_settings.scroll,pointer_state.scroll_repeat,1);
}

void pointer_down(uint8_t key) {
    PointerPayload *p=&pointer_state.held;
    /* A second action during motion accelerates both repeat streams. */
    if (p->dx || p->dy || p->wheel || p->pan) {
        pointer_state.cursor_repeat=8;
        pointer_state.scroll_repeat=1;
    }
    switch (key) {
        case CURSOR_UP:    p->dy=-(int)cursor_step(); break;
        case CURSOR_DOWN:  p->dy=cursor_step();       break;
        case CURSOR_LEFT:  p->dx=-(int)cursor_step(); break;
        case CURSOR_RIGHT: p->dx=cursor_step();       break;
        case WHEEL_UP:     p->wheel=wheel_step();     break;
        case WHEEL_DOWN:   p->wheel=-wheel_step();    break;
        case PAN_LEFT:     p->pan=-wheel_step();      break;
        case PAN_RIGHT:    p->pan=wheel_step();       break;
        default:
            if (key>=FIRST_BUTTON && key<FIRST_BUTTON+8)
                p->buttons|=1u<<(key-FIRST_BUTTON);
            else if (key>=SLOW && key<=FAST)
                pointer_state.acceleration|=1u<<(key-SLOW);
    }
}
static __attribute__((noinline)) void release_direction(int8_t *value, bool positive) {
    if (positive ? *value>0 : *value<0) *value=0;
}
void pointer_up(uint8_t key) {
    PointerPayload *p=&pointer_state.held;
    /* Releasing a direction must not cancel a newer opposite direction. */
    switch (key) {
        case CURSOR_UP:    release_direction(&p->dy,false); break;
        case CURSOR_DOWN:  release_direction(&p->dy,true); break;
        case CURSOR_LEFT:  release_direction(&p->dx,false); break;
        case CURSOR_RIGHT: release_direction(&p->dx,true); break;
        case WHEEL_UP:     release_direction(&p->wheel,true); break;
        case WHEEL_DOWN:   release_direction(&p->wheel,false); break;
        case PAN_LEFT:     release_direction(&p->pan,false); break;
        case PAN_RIGHT:    release_direction(&p->pan,true); break;
        default:
            if (key>=FIRST_BUTTON && key<FIRST_BUTTON+8)
                p->buttons&=~(1u<<(key-FIRST_BUTTON));
            else if (key>=SLOW && key<=FAST)
                pointer_state.acceleration&=~(1u<<(key-SLOW));
    }
    if (!p->dx && !p->dy) pointer_state.cursor_repeat=0;
    if (!p->wheel && !p->pan) pointer_state.scroll_repeat=0;
}

static bool due(const RepeatProfile *p, uint8_t *repeat, uint16_t since) {
    unsigned interval=*repeat ? p->interval_ms : p->delay_10ms*10u;
    if (elapsed16(since)<=interval) return false;
    if (*repeat<255) ++*repeat;
    return true;
}
static int8_t delta(int8_t direction, int amount, bool diagonal) {
    if (!direction) return 0;
    /* Round each diagonal component by the firmware's 181/256 factor. */
    if (diagonal) amount=(amount*181+128)/256;
    return direction<0 ? -amount : amount;
}
void poll_pointer(void) {
    PointerPayload *next=&pointer_state.held;
    PointerPayload prev;
    copy_bytes(&prev,next,sizeof prev);
    next->dx=next->dy=next->wheel=next->pan=0;
    if ((prev.dx || prev.dy) &&
        due(&pointer_settings.cursor,&pointer_state.cursor_repeat,moved_at)) {
        int amount=cursor_step();
        next->dx=delta(prev.dx,amount,prev.dy!=0);
        next->dy=delta(prev.dy,amount,prev.dx!=0);
    }
    if ((prev.wheel || prev.pan) &&
        due(&pointer_settings.scroll,&pointer_state.scroll_repeat,scrolled_at)) {
        int amount=wheel_step();
        next->wheel=delta(prev.wheel,amount,prev.pan!=0);
        next->pan=delta(prev.pan,amount,prev.wheel!=0);
    }
    if (pointer_changed(next,&prev) || next->dx || next->dy || next->wheel || next->pan) {
        uint16_t now=ticks16();
        if (next->dx || next->dy) moved_at=now;
        if (next->wheel || next->pan) scrolled_at=now;
        submit_pointer(next);
    }
    /* A repeat is transient. Keep directions and buttons for the next poll. */
    copy_bytes(next,&prev,sizeof prev);
}

extern uint8_t modifiers(void);
extern unsigned command_hook(uint8_t), console_hook(uint8_t);
extern void clear_input_reports(void), set_layer_bits(uint8_t);
extern void command_reset(void), init_hook(void);

enum { NORMAL, CONSOLE, POINTER_SETUP };
enum {
    KEY_B=5, KEY_C, KEY_D, KEY_E, KEY_H=11, KEY_K=14, KEY_M=16,
    KEY_N, KEY_Q=20, KEY_S=22, KEY_V=25, KEY_X=27,
    KEY_1=30, KEY_0=39, ESCAPE=41, BACKSPACE=42, GRAVE=53, SLASH=56,
    KEY_F1=58, KEY_F10=67, RIGHT=79, LEFT, DOWN, UP
};
static void toggle_channel(uint8_t flag) {
    input_flags^=flag;
    if (input_flags&flag) input_flags|=1;
}
unsigned dispatch_command(uint8_t key) {
    switch (key) {
        case KEY_B: case ESCAPE: command_reset(); break;
        case KEY_C: input_flags&=0xf0; command.mode=CONSOLE; break;
        case KEY_D:
            input_flags^=1;
            if (!(input_flags&1)) input_flags&=0xf0;
            break;
        case KEY_K: toggle_channel(4); break;
        case KEY_M: toggle_channel(8); break;
        case KEY_X: toggle_channel(2); break;
        case KEY_N: clear_input_reports(); key_options^=0x80; break;
        case KEY_E: case KEY_H: case KEY_S: case KEY_V: case SLASH: break;
        case BACKSPACE: init_hook(); break;
        default: {
            unsigned layer;
            if (key>=KEY_1 && key<KEY_0) layer=key-KEY_1+1;
            else if (key>=KEY_F1 && key<KEY_F10) layer=key-KEY_F1+1;
            else if (key==KEY_0 || key==GRAVE || key==KEY_F10) layer=0;
            else return 0;
            set_layer_bits((uint8_t)(1u<<layer));
            clear_input_reports();
        }
    }
    return 1;
}
static void adjust_setting(int delta) {
    if (!command.setting) return;
    int next=*command.setting+delta;
    *command.setting=next<0 ? 0 : next>255 ? 255 : next;
}
static void pointer_setup(uint8_t key) {
    PointerSettings *s=&pointer_settings;
    switch (key) {
        case KEY_D:
            s->cursor.delay_10ms=1;
            s->cursor.interval_ms=20;
            s->cursor.max_speed=10;
            s->cursor.ramp_steps=30;
            s->scroll.max_speed=8;
            s->scroll.ramp_steps=40;
            break;
        case KEY_Q: case ESCAPE:
            if (command.selection) {
                command.selection=0;
                command.setting=NULL;
            }
            break;
        case RIGHT: adjust_setting(10);  break;
        case LEFT:  adjust_setting(-10); break;
        case UP:    adjust_setting(1);   break;
        case DOWN:  adjust_setting(-1);  break;
        default:
            if (key>=KEY_1 && key<=KEY_0) {
                unsigned n=key-KEY_1;
                /* Only six items are editable. An unmapped digit clears
                 * the selector but retains the previous pointer. */
                if (n>=6) {
                    command.selection=0;
                    return;
                }
                command.selection=n+1;
                command.setting=(uint8_t *)s+(n<4 ? n:n+2);
            }
    }
}
unsigned handle_command(uint8_t key) {
    if (command.mode==POINTER_SETUP) {
        pointer_setup(key);
        return 1;
    }
    if (command.mode>POINTER_SETUP) {
        command.mode=NORMAL;
        return 0;
    }
    if (modifiers()==0x22) { /* both Shift keys */
        unsigned handled=command_hook(key);
        return handled ? handled : dispatch_command(key);
    }
    if (command.mode!=CONSOLE) return 0;
    unsigned handled=console_hook(key);
    if (handled) return handled;
    switch (key) {
        case KEY_H: case SLASH: return 1;
        case KEY_M: command.mode=POINTER_SETUP; return 1;
        case KEY_Q: case ESCAPE: command.mode=NORMAL; break;
    }
    return 0;
}

/* The stripped transport removes the bitmap ID elsewhere. It preserves the
 * mouse ID on channel 2 because control reports use this channel as well. */
extern int stripped_enqueue(unsigned channel,const void *packet,unsigned size);
int radio_stripped_pointer(const PointerPayload *mouse) {
    enum { SHARED_CHANNEL=2 };
    uint8_t packet[1+sizeof(*mouse)];
    packet[0]=REPORT_MOUSE;
    copy_bytes(packet+1,mouse,sizeof(*mouse));
    return stripped_enqueue(SHARED_CHANNEL,packet,sizeof packet);
}
