/* Lifted keyboard usages, modifier latches and report selection. */
#include "report_transport.h"
#include <stdbool.h>

enum { KEY_FIRST=4, KEY_LAST=0xa4, SYSTEM_FIRST=0xa5, MEDIA_FIRST=0xa8,
       MEDIA_COUNT=27, POINTER_FIRST=0xcd, MOD_FIRST=0xe0, NKRO_FLAG=0x80 };
extern SixKeyReport *primary, prior_primary;
extern BitmapReport *bitmap, prior_bitmap;
extern uint8_t protocol_enabled, force_primary_a, force_primary_b;
extern uint16_t key_options;
extern uint8_t latched, held, additional;
extern const uint16_t system_usages[3], media_usages[MEDIA_COUNT];
extern int equal_bytes(const void *,const void *,unsigned);
extern void copy_bytes(void *,const void *,unsigned);
extern void submit_primary(const SixKeyReport *p);
extern void submit_bitmap(const BitmapReport *p);
extern void submit_system(uint16_t usage), submit_consumer(uint16_t usage);
extern void add_modifiers(uint8_t bits), remove_modifiers(uint8_t bits);
extern void latch_changed(uint8_t bits);
extern unsigned handle_command(uint8_t key);
extern void pointer_down(uint8_t key), pointer_up(uint8_t key), send_pointer(void);
extern void six_remove(SixKeyReport *p,uint8_t key);

static bool bitmap_selected(void) {
    return protocol_enabled && (key_options & NKRO_FLAG);
}
/* Two overrides affect updates and transmission. Lookup and latch consumption
 * test the selection alone, including while an override is active. */
static bool bitmap_enabled(void) {
    return !force_primary_a && !force_primary_b && bitmap_selected();
}
unsigned occupied_bytes(void) {
    bool nkro=bitmap_selected();
    const uint8_t *data=nkro ? bitmap->bitmap : primary->keys;
    unsigned count=0;
    for (unsigned i=0; i<(nkro ? 18u : 6u); ++i) count+=data[i]!=0;
    return count;
}
unsigned key_held(uint8_t key) {
    if (!key) return 0;
    if (bitmap_selected())
        return key<144 && (bitmap->bitmap[key/8] & (1u<<(key&7)));
    for (unsigned i=0;i<6;i++) if (primary->keys[i]==key) return 1;
    return 0;
}
void six_insert(SixKeyReport *report, uint8_t key) {
    unsigned empty=6;
    for (unsigned i=0;i<6;i++) {
        if (report->keys[i]==key) return;
        if (empty==6 && !report->keys[i]) empty=i;
    }
    if (empty<6) report->keys[empty]=key;
}
void include_key(uint8_t key) {
    if (!bitmap_enabled()) six_insert(primary,key);
    else if (key<144) bitmap->bitmap[key/8]|=1u<<(key&7);
}
void exclude_key(uint8_t key) {
    if (!bitmap_enabled()) six_remove(primary,key);
    else if (key<144) bitmap->bitmap[key/8]&=~(1u<<(key&7));
}

static uint8_t effective_modifiers(void) {
    uint8_t bits=held|additional|latched;
    if (latched && occupied_bytes()) {
        latched=0;
        latch_changed(0);
    }
    return bits;
}
void flush_primary(void) {
    primary->modifier=effective_modifiers();
    if (equal_bytes(primary,&prior_primary,sizeof prior_primary)) return;
    copy_bytes(&prior_primary,primary,sizeof prior_primary);
    submit_primary(primary);
}
void flush_keys(void) {
    if (!bitmap_enabled()) {
        flush_primary();
        return;
    }
    bitmap->modifier=effective_modifiers();
    if (equal_bytes(bitmap,&prior_bitmap,sizeof prior_bitmap)) return;
    copy_bytes(&prior_bitmap,bitmap,sizeof prior_bitmap);
    submit_bitmap(bitmap);
}

/* A repeated key press is explicitly separated by a release report. */
void key_down(uint8_t key) {
    if (key>=KEY_FIRST && key<=KEY_LAST) {
        if (handle_command(key)) return;
        if (key_held(key)) {
            exclude_key(key);
            flush_keys();
        }
        include_key(key);
        flush_keys();
    } else if (key>=MOD_FIRST && key<MOD_FIRST+8) {
        add_modifiers(1u<<(key-MOD_FIRST));
        flush_keys();
    } else if (key>=SYSTEM_FIRST && key<MEDIA_FIRST) {
        submit_system(system_usages[key-SYSTEM_FIRST]);
    } else if (key>=MEDIA_FIRST && key<MEDIA_FIRST+MEDIA_COUNT) {
        submit_consumer(media_usages[key-MEDIA_FIRST]);
    } else if (key>=POINTER_FIRST && key<MOD_FIRST) {
        pointer_down(key);
        send_pointer();
    }
}
void key_up(uint8_t key) {
    if (key>=KEY_FIRST && key<=KEY_LAST) {
        exclude_key(key);
        flush_keys();
    } else if (key>=MOD_FIRST && key<MOD_FIRST+8) {
        remove_modifiers(1u<<(key-MOD_FIRST));
        flush_keys();
    } else if (key>=SYSTEM_FIRST && key<MEDIA_FIRST) {
        submit_system(0);
    } else if (key>=MEDIA_FIRST && key<MEDIA_FIRST+MEDIA_COUNT) {
        submit_consumer(0);
    } else if (key>=POINTER_FIRST && key<MOD_FIRST) {
        pointer_up(key);
        send_pointer();
    }
}
