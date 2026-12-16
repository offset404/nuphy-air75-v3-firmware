/* Dynamic keymap persistence. Storage offsets in this module are relative
 * to the settings area. Matrix and encoder keycodes are big-endian. */
#include <stdint.h>
#include <stdbool.h>

enum {
    AREA_BASE=0x5000, AREA_SIZE=0x2000, PAGE=256,
    ERASE=9, PROGRAM=10, READ=11,
    SIGNATURE=0x49d, OPTIONS=0x4a0, MATRIX=0x4a1, ENCODER=0xaa1,
    LAYERS=8, ROWS=6, COLS=16, LAYER_BYTES=2*ROWS*COLS
};
extern unsigned storage_command(unsigned op,unsigned address,void *buffer,unsigned size);
extern void copy_bytes(void *dst,const void *src,unsigned count);
extern uint8_t read_item_u8(unsigned address);
extern void update_nv_byte(unsigned address,uint8_t value);
extern unsigned factory_keycode(unsigned layer,uint8_t row,uint8_t col);
extern unsigned factory_encoder(unsigned layer,uint8_t encoder,bool clockwise);
extern void profile_begin(void),profile_options(uint8_t options);
extern void log_profile(const char *format,...);
extern const char keycode_message[];

static unsigned available(unsigned start,unsigned size) {
    if (start>=AREA_SIZE) return 0;
    return size<AREA_SIZE-start ? size : AREA_SIZE-start;
}
static __attribute__((noinline)) void read_storage(void *dst,unsigned offset,unsigned size) {
    storage_command(READ,AREA_BASE+offset,dst,size);
}
void read_nv(void *destination,unsigned offset,unsigned size) {
    size=available(offset,size);
    if (!size) return;
    uint8_t *dst=destination;
    if (!((uintptr_t)dst&3)) {
        read_storage(dst,offset,size);
        return;
    }
    /* Use aligned scratch space for destinations such as single-byte items. */
    _Alignas(4) uint8_t tmp[32];
    while (size) {
        unsigned n=size<sizeof tmp ? size : sizeof tmp;
        read_storage(tmp,offset,n);
        copy_bytes(dst,tmp,n);
        size-=n;
        dst+=n;
        offset+=n;
    }
}
void write_nv(const void *source,unsigned offset,unsigned size) {
    size=available(offset,size);
    const uint8_t *src=source;
    _Alignas(4) uint8_t page[PAGE];
    while (size) {
        unsigned pos=offset%PAGE;
        unsigned base=AREA_BASE+offset-pos;
        unsigned n=size<PAGE-pos ? size : PAGE-pos;
        storage_command(READ,base,page,PAGE);
        unsigned i=0;
        while (i<n && page[pos+i]==0xff) ++i;
        if (i==n) {
            /* An erased range can be programmed without disturbing its neighbors. */
            copy_bytes(page,src,n);
            storage_command(PROGRAM,base+pos,page,n);
        } else {
            copy_bytes(page+pos,src,n);
            storage_command(ERASE,base,0,PAGE);
            storage_command(PROGRAM,base,page,PAGE);
        }
        size-=n;
        src+=n;
        offset+=n;
    }
}
static void update_code(unsigned address,uint16_t code) {
    update_nv_byte(address,code>>8);
    update_nv_byte(address+1,code);
}
static void restore_encoder(unsigned layer) {
    unsigned address=ENCODER+4*layer;
    update_code(address,factory_encoder(layer,0,true));
    update_code(address+2,factory_encoder(layer,0,false));
}
void initialize_keymap(void) {
    uint8_t keys[LAYER_BYTES];
    for (unsigned layer=0; layer<LAYERS; ++layer) {
        uint8_t *p=keys;
        for (unsigned row=0; row<ROWS; ++row)
            for (unsigned col=0; col<COLS; ++col) {
                unsigned code=factory_keycode(layer,row,col);
                *p++=code>>8;
                *p++=code;
            }
        write_nv(keys,MATRIX+LAYER_BYTES*layer,sizeof keys);
    }
    for (unsigned layer=0; layer<LAYERS; ++layer) restore_encoder(layer);
}
void restore_keymap(void) {
    unsigned address=MATRIX;
    for (unsigned layer=0; layer<LAYERS; ++layer) {
        for (unsigned row=0; row<ROWS; ++row)
            for (unsigned col=0; col<COLS; ++col,address+=2) {
                unsigned high=read_item_u8(address);
                unsigned current=(high<<8)|read_item_u8(address+1);
                unsigned code=factory_keycode(layer,row,col);
                if (code!=current) {
                    log_profile(keycode_message,current,code);
                    update_code(address,code);
                }
            }
        restore_encoder(layer);
    }
}
enum { SIG0=0x26, SIG1=0x10, SIG2=0x08 };
static void restore_profile(bool fresh) {
    /* Invalidate the three-byte signature before touching the map. */
    for (unsigned i=0; i<3; ++i) update_nv_byte(SIGNATURE+i,0xff);
    profile_options(0);
    update_nv_byte(OPTIONS,0);
    if (fresh) initialize_keymap();
    else restore_keymap();
    update_nv_byte(SIGNATURE,SIG0);
    update_nv_byte(SIGNATURE+1,SIG1);
    update_nv_byte(SIGNATURE+2,SIG2);
}
void reset_profile(void) {
    restore_profile(false);
}
void load_profile(void) {
    profile_begin();
    profile_options(read_item_u8(OPTIONS));
    if (read_item_u8(SIGNATURE)!=SIG0 ||
        read_item_u8(SIGNATURE+1)!=SIG1 ||
        read_item_u8(SIGNATURE+2)!=SIG2)
        restore_profile(true);
}

/* Host transfer format interleaves the matrix and both encoder directions
 * per layer. Persistent storage groups all matrices, then all encoders.
 * Even a short last chunk transfers its final key as a complete byte pair. */
enum { WIRE_LAYER = LAYER_BYTES + 4 };

static unsigned chunk_size(unsigned within, unsigned left)
{
    unsigned room = WIRE_LAYER - within;
    return left < room ? left : room;
}

void read_factory_layers(uint16_t offset, uint16_t length, uint8_t *out)
{
    while (length) {
        unsigned pos = offset % WIRE_LAYER;
        unsigned n = chunk_size(pos, length);
        uint8_t layer = offset / WIRE_LAYER;
        for (unsigned i = pos; i < pos + n; i += 2) {
            unsigned key = i < LAYER_BYTES
                ? factory_keycode(layer, i / (COLS * 2), (i / 2) % COLS)
                : factory_encoder(layer, 0, !(i & 2));
            *out++ = key >> 8;
            *out++ = key;
        }
        offset += n;
        length -= n;
    }
}

/* Preserve two asymmetries in the original. Matrix addressing uses the full
 * layer number, while encoder slots wrap to eight bits. Unavailable encoder
 * slots return zeros and ignore writes. */
static unsigned storage_pair(unsigned layer, unsigned pos)
{
    if (pos < LAYER_BYTES) return MATRIX + layer * LAYER_BYTES + pos;
    if ((uint8_t)layer >= LAYERS) return 0;
    return ENCODER + (uint8_t)layer * 4 + (pos & 2);
}

void write_saved_layers(uint16_t offset, uint16_t length, const uint8_t *in)
{
    while (length) {
        unsigned pos = offset % WIRE_LAYER;
        unsigned n = chunk_size(pos, length);
        for (unsigned i = pos; i < pos + n; i += 2, in += 2) {
            unsigned addr = storage_pair(offset / WIRE_LAYER, i);
            if (!addr) continue;
            update_nv_byte(addr, in[0]);
            update_nv_byte(addr + 1, in[1]);
        }
        offset += n;
        length -= n;
    }
}

void read_saved_layers(uint16_t offset, uint16_t length, uint8_t *out)
{
    while (length) {
        unsigned pos = offset % WIRE_LAYER;
        unsigned n = chunk_size(pos, length);
        for (unsigned i = pos; i < pos + n; i += 2) {
            unsigned addr = storage_pair(offset / WIRE_LAYER, i);
            *out++ = addr ? read_item_u8(addr) : 0;
            *out++ = addr ? read_item_u8(addr + 1) : 0;
        }
        offset += n;
        length -= n;
    }
}

void reset_layer_range(unsigned first, unsigned count)
{
    unsigned end = first + count;
    if ((int32_t)first >= (int32_t)end) return;
    for (; first != end; ++first) {
        uint8_t layer = first;
        unsigned address = MATRIX + LAYER_BYTES * layer;
        for (unsigned row = 0; row < ROWS; ++row)
            for (unsigned col = 0; col < COLS; ++col, address += 2) {
                unsigned key = factory_keycode(layer, row, col);
                if (layer < LAYERS) update_code(address, key);
            }
        if (layer < LAYERS) restore_encoder(layer);
        else {
            factory_encoder(layer, 0, true);
            factory_encoder(layer, 0, false);
        }
    }
}
