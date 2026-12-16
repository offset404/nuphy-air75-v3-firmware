/* Active profile and press-time layer tracking. A position packs column
 * into the low byte and row into the next byte. Higher bits may hold time. */
#include <stdint.h>
#include <stddef.h>
#include "input.h"
enum { LAYERS=8, ROWS=6, COLS=16, ENCODER_B=0xfc, ENCODER_A=0xfd, TRANSPARENT=1 };
extern uint8_t matrix_layers[12][3], encoder_layers[3];
extern uint8_t base_layers, active_layers, bypass_layer_cache;
extern uint8_t read_item_u8(unsigned address);
extern unsigned translate_action(uint16_t code);
extern unsigned validate_input(uint16_t code,void *record);

static uint16_t read_code(unsigned offset) {
    unsigned high=read_item_u8(offset);
    return high<<8 | read_item_u8(offset+1);
}
uint16_t matrix_keycode(unsigned layer,unsigned row,unsigned col) {
    if (layer>=LAYERS || row>=ROWS || col>=COLS) return 0;
    return read_code(0x4a1+2*((layer*ROWS+row)*COLS+col));
}
uint16_t encoder_keycode(unsigned layer,unsigned index,unsigned direction) {
    if (layer>=LAYERS || index) return 0;
    return read_code(0xaa1+4*layer+(direction ? 0:2));
}
uint16_t profile_keycode(unsigned layer,uint32_t position) {
    uint16_t pos=position;
    unsigned row=pos>>8, col=pos&255;
    if (row<ROWS) return matrix_keycode(layer,row,col);
    if (row==ENCODER_A || row==ENCODER_B)
        return encoder_keycode(layer,col,row==ENCODER_A);
    return 0;
}
unsigned layer_action(unsigned layer,uint32_t position) {
    uint16_t pos=position;
    return translate_action(profile_keycode(layer,pos));
}
/* Eight positions share three bit planes, one for each bit of a layer. */
static uint8_t *plane_group(uint16_t pos) {
    unsigned row=pos>>8, col=pos&255;
    if (row<ROWS && col<COLS) return matrix_layers[row*2+col/8];
    if ((row==ENCODER_A || row==ENCODER_B) && col==0) return encoder_layers;
    return NULL;
}
void remember_layer(uint32_t position,uint8_t layer) {
    uint16_t pos=position;
    uint8_t *planes=plane_group(pos);
    if (!planes) return;
    uint8_t mask=1u<<(pos&7);
    for (unsigned bit=0;bit<3;bit++) {
        if (layer&(1u<<bit)) planes[bit]|=mask;
        else planes[bit]&=~mask;
    }
}
unsigned remembered_layer(uint32_t position) {
    uint16_t pos=position;
    uint8_t *planes=plane_group(pos);
    if (!planes) return 0;
    unsigned layer=0;
    for (unsigned bit=0;bit<3;bit++)
        layer|=((planes[bit]>>(pos&7))&1u)<<bit;
    return layer;
}
unsigned select_layer(uint32_t position) {
    uint16_t pos=position;
    unsigned mask=base_layers|active_layers;
    for (int i=LAYERS-1;i>=0;i--)
        if ((mask & (1u<<i)) && layer_action(i,pos)!=TRANSPARENT) return i;
    return 0;
}
static unsigned event_layer(unsigned pressed,uint16_t pos) {
    if (bypass_layer_cache) return select_layer(pos);
    if (!pressed) return remembered_layer(pos);
    unsigned layer=select_layer(pos);
    remember_layer(pos,layer);
    return layer;
}
unsigned resolve_action(unsigned pressed,uint32_t position) {
    uint16_t pos=position;
    return layer_action(event_layer(pressed,pos),pos);
}
unsigned filter_record(KeyRecord *record) {
    uint16_t pos=record->input.column | (record->input.row<<8);
    unsigned layer=event_layer(record->input.pressed,pos);
    return validate_input(profile_keycode(layer,pos),record);
}
