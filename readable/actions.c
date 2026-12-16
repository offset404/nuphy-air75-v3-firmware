/* Air75 action words. The high nibble selects a family. Bits 11..8
 * carry modifiers or layer parameters; bits 7..0 usually hold a key.
 * Special actions may consume all twelve payload bits. */
#include <stdbool.h>
#include "input.h"

extern uint16_t key_options;
extern uint8_t base_layers;
extern const uint16_t action_system[3], action_media[27];
extern const char tap_message[];
extern unsigned remap_modifier_bits(unsigned mask);
extern unsigned resolve_action(unsigned pressed,uint32_t position);
extern unsigned select_layer(uint32_t pos);
extern unsigned layer_action(unsigned layer,uint32_t pos);
extern unsigned allow_action(KeyRecord *event);
extern void finish_action(KeyRecord *event);
extern void pre_action(void), pre_layer(void);
extern unsigned has_layer_flags(void), layer_index(void), layer_flags(void);
extern void clear_layer_flags(unsigned flags), arm_layer(unsigned layer,unsigned flags);
extern void key_down(uint8_t key), key_up(uint8_t key), flush_keys(void);
extern void add_modifiers(uint8_t mask),remove_modifiers(uint8_t mask);
extern void add_extra_modifiers(uint8_t mask),remove_extra_modifiers(uint8_t mask);
extern void mods_down(unsigned mask),mods_up(unsigned mask);
extern void unlatch_a(uint8_t mask),latch_b(uint8_t mask),unlatch_b(uint8_t mask);
extern void repeat_delay(unsigned duration), log_tap(const char *text,...);
extern void pointer_down(uint8_t key),pointer_up(uint8_t key),send_pointer(void);
extern void submit_system(uint16_t usage),submit_consumer(uint16_t usage);
extern void set_layer_bits(uint8_t mask);
extern void set_active_bits(uint8_t mask),enable_key_bits(uint8_t mask);
extern void retain_key_bits(uint8_t mask),toggle_key_bits(uint8_t mask);
extern void reset_layers(void), select_only_layer(unsigned layer);
extern uint8_t current_leds(void);
extern void refresh_lights(uint8_t leds);

enum {
    ESC=0x29, BACKSPACE=0x2a, BACKSLASH=0x31, GRAVE=0x35, CAPS=0x39,
    LOCK_CAPS=0x82, LCTL=0xe0, LALT=0xe2, LGUI=0xe3,
    RCTL=0xe4, RALT=0xe6, RGUI=0xe7
};
#include "key_options.h"

unsigned remap_key(uint16_t key) {
    unsigned f=key_options;
    unsigned left=(f&DISABLE_GUI) ? 0:LGUI, right=(f&DISABLE_GUI) ? 0:RGUI;
    switch (key) {
    case ESC: return f&ESC_GRAVE ? GRAVE : f&ESC_CAPS ? CAPS : ESC;
    case GRAVE: return f&ESC_GRAVE ? ESC : GRAVE;
    case BACKSPACE: return f&BACKSPACE_SLASH ? BACKSLASH : BACKSPACE;
    case BACKSLASH: return f&BACKSPACE_SLASH ? BACKSPACE : BACKSLASH;
    case CAPS: case LOCK_CAPS:
        return f&(CTRL_CAPS|CAPS_AS_CTRL) ? LCTL : f&ESC_CAPS ? ESC : key;
    case LCTL: return f&CTRL_CAPS ? CAPS : f&SWAP_LCTL ? left : LCTL;
    case RCTL: return f&SWAP_RCTL ? right : RCTL;
    case LALT: return f&SWAP_LALT ? left : LALT;
    case RALT: return f&SWAP_RALT ? right : RALT;
    case LGUI: return f&SWAP_LALT ? LALT : f&SWAP_LCTL ? LCTL : left;
    case RGUI: return f&SWAP_RALT ? RALT : f&SWAP_RCTL ? RCTL : right;
    default: return key;
    }
}
static unsigned layer_bit_field(unsigned layer) {
    return ((layer&28)<<3) | (1u<<(layer&3));
}
unsigned translate_action(uint16_t raw) {
    unsigned key=remap_key(raw);
    if (key<0x100) {
        if (key<=0xa4) return key==1 || key>=4 ? key : 0;
        if (key<=0xa7) return 0x4000 | action_system[key-0xa5];
        if (key<=0xc2) return 0x4400 | action_media[key-0xa8];
        if (key<0xcd) return 0;
        if (key<LCTL) return 0x5000 | key;
        return key<=RGUI ? key : 0;
    }
    if (key<0x4000) {
        unsigned mods=remap_modifier_bits((key>>8)&31);
        return (key&0x2000) | ((mods&31)<<8) | remap_key(key&255);
    }
    if (key<0x5000) return 0xa000 | (key&0xf00) | remap_key(key&255);
    if (key<0x5200) {
        unsigned mods=remap_modifier_bits(key&31);
        if (mods&16) mods<<=4;
        return 0x9000 | (((key>>5)&15)<<8) | mods;
    }
    unsigned layer=key&31;
    switch (key>>5) {
    case 0x5200>>5:return 0x8d00 | layer_bit_field(layer);
    case 0x5220>>5:return 0xa0f1 | (layer<<8);
    case 0x5240>>5:return 0x8c00 | layer_bit_field(layer);
    case 0x5260>>5:return 0x8a00 | layer_bit_field(layer);
    case 0x5280>>5:return 0xa0f4 | (layer<<8);
    case 0x52a0>>5:return 0x2000 | ((remap_modifier_bits(layer)&31)<<8);
    case 0x52c0>>5:return 0xa0f0 | (layer<<8);
    default:return 0;
    }
}
unsigned live_action(uint32_t position) {
    unsigned layer=select_layer(position);
    return layer_action(layer,position);
}
static inline unsigned position_of(const KeyRecord *e) {
    return e->input.row*256u+e->input.column;
}
unsigned is_tap_key(const KeyRecord *e) {
    if (!e->input.type) return 0;
    unsigned action=live_action(position_of(e));
    uint8_t key=action;
    switch ((action>>12)&15) {
    case 2: case 3: case 10: case 11:return key<0xe8 || key==0xf0 || key==0xf4;
    case 6:return key<0xe8 || key==0xf1;
    default:return 0;
    }
}
void add_base(uint8_t mask) { set_layer_bits(base_layers|mask); }
void retain_base(uint8_t mask) { set_layer_bits(base_layers&mask); }
void toggle_base(uint8_t mask) { set_layer_bits(base_layers^mask); }
void activate_layer(unsigned layer) { enable_key_bits(1u<<(layer&31)); }
void deactivate_layer(unsigned layer) { retain_key_bits(~(1u<<(layer&31))); }
void toggle_layer(unsigned layer) { toggle_key_bits(1u<<(layer&31)); }

static bool is_modifier(uint8_t key) { return key>=LCTL && key<=RGUI; }
static void basic_action(bool down,uint8_t key,uint8_t mods) {
    if (!down) key_up(key);
    if (mods) {
        if (!key || is_modifier(key)) {
            if (down) add_modifiers(mods); else remove_modifiers(mods);
        } else {
            if (down) add_extra_modifiers(mods); else remove_extra_modifiers(mods);
        }
        flush_keys();
    }
    if (down) key_down(key);
}
static void release_tap(uint8_t key) {
    repeat_delay(key==CAPS ? 80:0);
    key_up(key);
}
static void mod_tap(KeyRecord *e,unsigned count,bool down,uint8_t key,uint8_t mods) {
    if (key==0) {
        if (!(key_options&ONE_SHOT)) basic_action(down,0,mods);
        else if (down) {
            if (!count) mods_down(mods);
            else if (count==1) latch_b(mods);
        } else if (!count) {
            mods_up(mods);
            unlatch_b(mods);
            unlatch_a(mods);
        }
    } else if (key==1) {
        if (down && count<6) mods_down(mods);
        if (!down && count<5) mods_up(mods);
    } else if (down) {
        if (count && !(e->tap&1)) key_down(key);
        else {
            if (count) e->tap&=~0xf0u;
            mods_down(mods);
        }
    } else if (count) release_tap(key);
    else mods_up(mods);
}
static void layer_bits(unsigned action,bool down) {
    unsigned edges=(action>>8)&3;
    if (!edges ? down : !(edges&(down?1:2))) return;
    unsigned shift=((action>>5)&7)*4;
    uint8_t mask=(action&15u)<<shift;
    if (action&16) mask|=~(15u<<shift);
    switch ((action>>10)&3) {
    case 0: if (edges) retain_key_bits(mask); else retain_base(mask); break;
    case 1: if (edges) enable_key_bits(mask); else add_base(mask); break;
    case 2: if (edges) toggle_key_bits(mask); else toggle_base(mask); break;
    case 3: if (edges) set_active_bits(mask); else set_layer_bits(mask); break;
    }
}
static void layer_tap(unsigned layer,unsigned count,bool down,uint8_t key) {
    switch (key) {
    case 0xf0:
        if (count<(down?5u:6u)) toggle_layer(layer);
        break;
    case 0xf2:
        if (down) deactivate_layer(layer); else activate_layer(layer);
        break;
    case 0xf3:
        if (down) select_only_layer(layer); else reset_layers();
        break;
    case 0xf4:
        if (key_options&ONE_SHOT) {
            if (down) {
                activate_layer(layer);
                arm_layer(layer,3);
            } else {
                clear_layer_flags(1);
                if (count>1) clear_layer_flags(2);
            }
            break;
        }
        /* fall through */
    case 0xf1:
        if (down) activate_layer(layer); else deactivate_layer(layer);
        break;
    default:
        if (!count) {
            if (down) activate_layer(layer); else deactivate_layer(layer);
        } else if (down) key_down(key);
        else {
            log_tap(tap_message);
            release_tap(key);
        }
    }
}
void dispatch_action(KeyRecord *event) {
    if (!event->input.type) return;
    if (!allow_action(event)) {
        if (has_layer_flags() && event->input.pressed && (key_options&ONE_SHOT))
            clear_layer_flags(2);
        return;
    }
    unsigned action=resolve_action(event->input.pressed,position_of(event))&0xffff;
    pre_action();
    pre_layer();
    unsigned kind=action>>12, count=(event->tap>>4)&15;
    uint8_t key=action,mods=((action>>8)&15)<<(kind&1 ? 4:0);
    bool down=event->input.pressed, synthesize_release=false;
    if (has_layer_flags() && down && (key_options&ONE_SHOT)) {
        bool keep=is_modifier(key) || ((kind==2 || kind==3) && (key<2 || !count));
        if (kind==4 || !keep) {
            clear_layer_flags(2);
            synthesize_release=!has_layer_flags();
        }
    }
    switch (kind) {
    case 0: case 1: basic_action(down,key,mods);break;
    case 2: case 3: mod_tap(event,count,down,key,mods);break;
    case 4: {
        unsigned usage=down ? action&1023:0;
        if ((action&0xc00)==0) submit_system(usage);
        if ((action&0xc00)==0x400) submit_consumer(usage);
        break;
    }
    case 5:
        if (down) pointer_down(key); else pointer_up(key);
        send_pointer();
        break;
    case 8: layer_bits(action,down);break;
    case 9: {
        unsigned layer=(action>>8)&15;
        if (down) {activate_layer(layer);mods_down(key);}
        else {mods_up(key);deactivate_layer(layer);}
        break;
    }
    case 10: case 11: layer_tap((action>>8)&31,count,down,key); break;
    }
    if (kind>=8 && kind<=11) refresh_lights(current_leds());
    if (synthesize_release && !(layer_flags()&1)) {
        event->input.pressed=0;
        activate_layer(layer_index());
        dispatch_action(event);
        deactivate_layer(layer_index());
    }
    finish_action(event);
}

/* One-shot modifiers, action guards and built-in keyboard controls. */
extern uint16_t key_options;
extern uint8_t latched,held,additional;
extern uint8_t bypass_layer_cache,input_flags;
extern void latch_changed(uint8_t bits);
extern unsigned occupied_bytes(void);
extern void save_key_options(uint16_t options),clear_layer_flags(unsigned flags);
enum { ALT_KEYS=0x44 };
static __attribute__((noinline)) void change_latch(uint8_t mask) {
    latched|=mask;
    latch_changed(mask);
}
void latch_b(uint8_t mask) {
    if ((latched&mask)!=mask) {
        change_latch(mask);
    }
}
static __attribute__((noinline)) void consume_latch(void) {
    if (occupied_bytes() && latched) {
        latched=0; latch_changed(0);
    }
}
unsigned active_alt(void) {
    unsigned value=held|additional|latched;
    if (latched) consume_latch();
    return value&ALT_KEYS;
}
void toggle_one_shot(void) {
    key_options^=ONE_SHOT;
    save_key_options(key_options);
    clear_layer_flags(2);
}
void enable_one_shot(void) {
    if (!(key_options&ONE_SHOT)) toggle_one_shot();
}
void disable_one_shot(void) {
    if (key_options&ONE_SHOT) toggle_one_shot();
}

extern unsigned remembered_layer(uint32_t pos),select_layer(uint32_t pos);
extern void remember_layer(uint32_t pos,uint8_t layer);
extern uint16_t profile_keycode(unsigned layer,uint32_t pos);
extern void after_key(unsigned code,KeyRecord *event);
extern unsigned macro_key(unsigned code,KeyRecord *event);
extern unsigned device_key(unsigned code,KeyRecord *event);
extern unsigned extension_7f40(unsigned code,KeyRecord *event);
extern unsigned extension_7f80(unsigned code,KeyRecord *event);
extern unsigned option_key(unsigned code,KeyRecord *event);
extern unsigned lighting_key(unsigned code,KeyRecord *event);
extern unsigned final_filter(KeyRecord *event);
extern void reset_options(void),clear_input_reports(void);
extern void prepare_reset(unsigned boot),repeat_delay(unsigned ticks);
extern void restart_to_loader(void),restart_device(void);
static __attribute__((noinline)) unsigned previous_key(KeyRecord *event) {
    unsigned pos=position_of(event);
    unsigned layer=bypass_layer_cache?select_layer(pos):remembered_layer(pos);
    return profile_keycode(layer,pos);
}
void finish_action(KeyRecord *event) {
    after_key(previous_key(event),event);
}
enum {
    BOOT=0x7c00, REBOOT=0x7c01, DEBUG_TOGGLE=0x7c02, ERASE=0x7c03,
    ONE_SHOT_ON=0x7c5a, ONE_SHOT_OFF=0x7c5b, ONE_SHOT_TOGGLE=0x7c5c
};
static void restart(unsigned code) {
    clear_input_reports();
    prepare_reset(code==BOOT);
    repeat_delay(250);
    if (code==BOOT) restart_to_loader(); else restart_device();
}
static __attribute__((noinline)) unsigned current_key(KeyRecord *event) {
    unsigned pos=position_of(event),layer;
    if (bypass_layer_cache) layer=select_layer(pos);
    else if (event->input.pressed) {
        layer=select_layer(pos);
        remember_layer(pos,layer);
    } else layer=remembered_layer(pos);
    return profile_keycode(layer,pos);
}
unsigned allow_action(KeyRecord *event) {
    unsigned code=current_key(event);
    if (!macro_key(code,event) || !device_key(code,event) ||
        !extension_7f40(code,event) || !extension_7f80(code,event) ||
        !option_key(code,event) || !lighting_key(code,event)) return 0;
    if (event->input.pressed) {
        switch (code) {
        case ERASE:
            reset_options();
            /* fall through */
        case BOOT: case REBOOT:
            restart(code);
            return 0;
        case DEBUG_TOGGLE:
            input_flags^=1;
            return 0;
        case ONE_SHOT_ON: enable_one_shot();break;
        case ONE_SHOT_OFF: disable_one_shot();break;
        case ONE_SHOT_TOGGLE: toggle_one_shot();break;
        }
    }
    return final_filter(event);
}
