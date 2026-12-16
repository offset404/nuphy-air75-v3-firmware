/* Nonvolatile option words use the target's native byte order. Dynamic
 * keycodes use a different big-endian representation in profile_defaults.c. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

extern void read_nv(void *,unsigned,unsigned),write_nv(const void *,unsigned,unsigned);
extern int equal_bytes(const void *,const void *,unsigned);
extern void *memset(void *,int,size_t), *cfg_allocate(unsigned);
extern void low_fill(void *,unsigned,unsigned);
extern unsigned cfg_release(void *);
extern void erase_settings(void),initialize_settings(void);

enum {
    MAGIC=0, FLAGS=2, LAYERS=3, KEY_OPTIONS=4, OPTION_14=14, LAYOUT_SIZE=19,
    LAYOUT=1061, SIGNATURE=1181, MACROS=0xac1, PAIRS=0x1ac1,
    ACTIONS=0x1bc1, SLOTS=0x1dc1,
    PROFILE_MAGIC=0xfee6, SIG0=38, SIG1=16, SIG2=8
};

uint8_t read_item_u8(unsigned offset)
{
    uint8_t value=0;
    read_nv(&value,offset,sizeof value);
    return value;
}
uint16_t read_item_u16(unsigned offset)
{
    uint16_t value=0;
    read_nv(&value,offset,sizeof value);
    return value;
}
uint32_t read_item_u32(unsigned offset)
{
    uint32_t value=0;
    read_nv(&value,offset,sizeof value);
    return value;
}

/* Avoid rewriting unchanged settings. A single mismatch commits the entire
 * region, even when it occurs in the last partial comparison block. */
void update_changed_region(const uint8_t *source,unsigned address,unsigned length)
{
    uint8_t prior[32];
    for (unsigned pos=0;pos<length;) {
        unsigned count=length-pos;
        if (count>sizeof prior) count=sizeof prior;
        read_nv(prior,address+pos,count);
        if (!equal_bytes(source+pos,prior,count)) {
            write_nv(source,address,length);
            return;
        }
        pos+=count;
    }
}
void update_nv_byte(unsigned address,uint8_t value)
{
    uint8_t old=0;
    read_nv(&old,address,sizeof old);
    if (value!=old) {
        old=value;
        write_nv(&old,address,sizeof old);
    }
}
void update_nv_half(unsigned address,uint16_t value)
{
    uint16_t old=0;
    read_nv(&old,address,sizeof old);
    if (value!=old) {
        old=value;
        write_nv(&old,address,sizeof old);
    }
}
void update_nv_word(unsigned address,uint32_t value)
{
    uint32_t old=0;
    read_nv(&old,address,sizeof old);
    if (value!=old) {
        old=value;
        write_nv(&old,address,sizeof old);
    }
}

/* The protocol passes a bounded offset and size. The stock comparison
 * evaluates their sum as signed after the 32-bit addition. */
static inline void save_window(unsigned base,int32_t limit,unsigned offset,unsigned size,uint8_t *data)
{
    if ((int32_t)(offset+size)<=limit) write_nv(data,base+offset,size);
}
void cfg_macro_write(unsigned offset,unsigned size,uint8_t *data)
{
    save_window(MACROS,4096,offset,size,data);
}
void cfg_save_pairs(unsigned offset,unsigned size,uint8_t *data)
{
    save_window(PAIRS,256,offset,size,data);
}
void cfg_save_actions(unsigned offset,unsigned size,uint8_t *data)
{
    save_window(ACTIONS,512,offset,size,data);
}
void cfg_save_slots(unsigned offset,unsigned size,uint8_t *data)
{
    save_window(SLOTS,128,offset,size,data);
}

/* The factory clear handlers test the low two bits of their argument.
 * The EP4 dispatcher's argument is the address of packet[8], not its first
 * byte. Preserve this observable distinction, including aligned buffers. */
static inline void clear_halves(unsigned base,unsigned size,uintptr_t mask)
{
    uint8_t *blank=cfg_allocate(size);
    if (!blank) return;
    low_fill(blank,0,size);
    if (mask&1) write_nv(blank,base,size);
    if (mask&2) write_nv(blank,base+size,size);
    cfg_release(blank);
}
void cfg_clear_pairs(uint8_t *data)
{
    clear_halves(PAIRS,128,(uintptr_t)data);
}
void cfg_clear_actions(uint8_t *data)
{
    clear_halves(ACTIONS,256,(uintptr_t)data);
}
void cfg_clear_slots(uint8_t *data)
{
    clear_halves(SLOTS,64,(uintptr_t)data);
}

int profile_signature_valid(void)
{
    return read_item_u8(SIGNATURE)==SIG0 &&
           read_item_u8(SIGNATURE+1)==SIG1 &&
           read_item_u8(SIGNATURE+2)==SIG2;
}
void set_profile_signature(unsigned valid)
{
    update_nv_byte(SIGNATURE,valid ? SIG0 : 255);
    update_nv_byte(SIGNATURE+1,valid ? SIG1 : 255);
    update_nv_byte(SIGNATURE+2,valid ? SIG2 : 255);
}
int profile_probe(void)
{
    if (read_item_u16(MAGIC)!=PROFILE_MAGIC) return 0;
    return profile_signature_valid();
}
void reset_options(void)
{
    erase_settings();
    update_nv_half(MAGIC,0xffff);
}
uint8_t read_input_flags(void) { return read_item_u8(FLAGS); }
uint8_t read_base_layers(void) { return read_item_u8(LAYERS); }
uint16_t read_key_options(void) { return read_item_u16(KEY_OPTIONS); }
void save_key_options(uint16_t value)
{
    update_nv_half(KEY_OPTIONS,value);
}
void save_option_14(uint8_t value)
{
    update_nv_byte(OPTION_14,value);
}
void clear_layout(void)
{
    uint8_t blank[SIGNATURE-LAYOUT];
    memset(blank,0,sizeof blank);
    update_nv_word(LAYOUT_SIZE,sizeof blank);
    update_changed_region(blank,LAYOUT,sizeof blank);
}
void init_hook(void) { initialize_settings(); }

extern const uint16_t factory_layout[8][6][16], factory_knob[8][2];
unsigned factory_keycode(unsigned layer,uint8_t row,uint8_t col)
{
    if (layer>=8 || row>=6 || col>=16) return 1;
    return factory_layout[layer][row][col];
}
unsigned factory_encoder(unsigned layer,uint8_t knob,bool clockwise)
{
    if (layer>=8 || knob!=0) return 1;
    return factory_knob[layer][!clockwise];
}
typedef unsigned (*KeyTable)(void);
extern KeyTable selected_key_table;
static __attribute__((noinline)) void apply_set_key_table(KeyTable table)
{
    selected_key_table=table;
}
void set_key_table(KeyTable table)
{
    apply_set_key_table(table);
}
