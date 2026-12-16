/* EP4 configuration protocol. Offsets and counts refer to the selected bank.
 * The host supplies a complete 64-byte report buffer, even for short transfers.
 * Only bytes [4, length) are covered by the additive checksum and XOR mask. */
#include <stdint.h>
#include <stdbool.h>

typedef uint8_t Byte;
typedef struct { Byte report_keys, pending, mask; } Protocol;
typedef struct { Byte green, red, blue; } Pixel;
typedef struct {
    Byte signature, brightness, level, speed, reverse, white, options[4];
    Byte side_rgb[3], group, foreground[3], tail;
} LightProfile;
_Static_assert(sizeof(LightProfile)==18, "lighting record size");
extern LightProfile cfg_light;
extern Byte cfg_report[22], cfg_driver[16];
extern union { Byte bytes[2]; uint16_t pair; } cfg_marker;
extern Byte cfg_options[6], cfg_debounce[4], mid_lights_on;
extern Byte mid_level_hint, mid_brightness_hint, mid_preview;
extern Protocol cfg_flags;
extern Pixel cfg_pixels_saved[104], cfg_pixels_live[104];
typedef struct { Byte live, cached, slot; } PixelBanks;
typedef struct { volatile Byte dirty; Byte reserved; uint16_t sequence; } PixelCache;
extern PixelBanks cfg_pixel_banks;
extern PixelCache cfg_cache;
extern unsigned cfg_save_time;
extern const char cfg_short[],cfg_bad_header[],cfg_bad_sum[];
extern void high_print(const char *,...), timer_log(const char *,...);
extern unsigned cfg_filter(void), high_profile_bank(void), ticks(void);
extern unsigned usb_ep4(const void *,Byte), page_operation(unsigned,unsigned,void *,unsigned);
extern void repeat_delay(unsigned), copy_bytes(void *,const void *,unsigned);
extern void high_update_region(const Byte *,unsigned,unsigned), read_nv(void *,unsigned,unsigned);
extern void *cfg_allocate(unsigned);
extern unsigned cfg_release(void *);
extern void cfg_forward(Byte *), cfg_record_mode(void);
typedef void Window(unsigned offset,unsigned size,Byte *data);
extern void read_factory_layers(uint16_t, uint16_t, Byte *);
extern void read_saved_layers(uint16_t, uint16_t, Byte *);
extern void write_saved_layers(uint16_t, uint16_t, const Byte *);
extern Window read_macro_region, cfg_macro_write;
extern Window cfg_save_pairs, cfg_save_actions, cfg_save_slots, cfg_record_read, cfg_record_write;
extern void read_priority_region(unsigned,uint16_t,Byte *), read_action_region(unsigned,uint16_t,Byte *);
extern void read_slot_window(unsigned,uint16_t,Byte *);
extern void cfg_clear_pairs(Byte *), cfg_clear_actions(Byte *), cfg_clear_slots(Byte *);
extern void reset_layer_range(unsigned,unsigned), clear_macro_banks(void), cfg_effect_read(Byte *,unsigned,unsigned);
extern unsigned cfg_other_lighting(Byte *,unsigned);
extern void cfg_set_lighting(unsigned,unsigned,Byte *,unsigned);
extern unsigned cfg_record_size(void), cfg_get_option(void), cfg_request(unsigned,unsigned);
extern unsigned cfg_load_record(void *);
extern void cfg_set_option(unsigned);
extern unsigned cfg_link_set(unsigned), cfg_link_status(Byte *,Byte *,Byte *);
extern unsigned wireless_status(Byte *,unsigned), cfg_link_elapsed(void);
extern void cfg_save_irq(unsigned *), cfg_restore_irq(unsigned);
extern unsigned cfg_load_pixels(unsigned), cfg_store_pixels(unsigned), cfg_sync_pixels(void);
extern unsigned cfg_rgb_level(void), cfg_get_value(void);
extern int cfg_get_speed(void);
extern void read_rgb(Byte *), cfg_primary_color(Byte *);

void reset_custom_lighting(void)
{
    unsigned irq;
    cfg_save_irq(&irq);
    if (!page_operation(9,0x4700,0,0x800)) {
        for (unsigned i=0;i<104;i++) cfg_pixels_live[i]=(Pixel){0,0,0};
        cfg_pixel_banks.live=cfg_pixel_banks.cached=cfg_pixel_banks.slot=255;
        cfg_cache.sequence=0;
        cfg_cache.dirty=0;
    }
    cfg_restore_irq(irq);
}

static __attribute__((noinline)) void transfer_marker(unsigned operation)
{
    page_operation(operation,4,&cfg_marker,2);
}

void load_config_marker(void)
{
    transfer_marker(11);
    if (cfg_marker.bytes[0]!=0xaa) {
        cfg_marker.pair=0xaa;
        transfer_marker(10);
    }
    cfg_marker.bytes[1]=0;
}

void before_change(unsigned row,unsigned col,unsigned pressed)
{
    if (!cfg_flags.report_keys) return;
    Byte report[64]={0xc1,row,col,pressed};
    usb_ep4(report,sizeof report);
    repeat_delay(2);
}

/* Validate the complete list before switching the scratch bank. The host
 * sends index/R/G/B, but both the cached and displayed arrays use GRB. */
void set_custom_pixels(const Byte *list,unsigned count,unsigned bank)
{
    if (!list || !count || count%4 || bank>1) return;
    for (unsigned i=0;i<count;i+=4) if (list[i]>=104) return;
    bool active=bank==high_profile_bank();
    if (active && cfg_pixel_banks.live!=bank && !cfg_sync_pixels()) return;
    if (cfg_pixel_banks.cached!=bank) {
        if (cfg_cache.dirty) {
            if (!cfg_store_pixels(cfg_pixel_banks.cached)) return;
            cfg_cache.dirty=0;
        }
        if (!cfg_load_pixels(bank)) return;
        cfg_pixel_banks.cached=bank;
    }
    bool changed=false;
    for (unsigned i=0;i<count;i+=4) {
        unsigned index=list[i];
        Pixel *old=&cfg_pixels_saved[index];
        Pixel color={list[i+2],list[i+1],list[i+3]};
        if (old->green==color.green && old->red==color.red && old->blue==color.blue) continue;
        *old=color;
        if (active) cfg_pixels_live[index]=color;
        changed=true;
    }
    if (changed) {
        cfg_cache.dirty=1;
        cfg_save_time=ticks();
        if (active) cfg_pixel_banks.live=bank;
    }
}

static unsigned light_address(unsigned bank) { return bank ? 0x47f : 0x443; }
static void persist_cfg_lighting(void)
{
    high_update_region((const Byte *)&cfg_light,light_address(high_profile_bank()),18);
}

static __attribute__((noinline)) void profile_heading(Byte *out,const LightProfile *saved,const Byte *driver)
{
    out[0]=driver[0]>>2;
    out[1]=saved->brightness;
    out[2]=saved->speed;
    out[3]=saved->reverse;
    out[4]=saved->white;
}

static __attribute__((noinline)) void profile_group(Byte *out,const LightProfile *saved)
{
    out[5]=out[17]=saved->group;
    for (unsigned i=0;i<3;i++) out[18+i]=saved->foreground[i];
    out[21]=saved->tail;
}

void snapshot_lighting(const Byte driver[16])
{
    Byte *out=cfg_report;
    profile_heading(out,&cfg_light,driver);
    if (!mid_brightness_hint && !mid_preview) {
        read_rgb(cfg_light.side_rgb);
        persist_cfg_lighting();
    }
    copy_bytes(out+6,cfg_light.side_rgb,3);
    out[9]=driver[9];
    profile_group(out,&cfg_light);
    if (!mid_level_hint) cfg_light.level=cfg_rgb_level();
    out[11]=driver[11];
    out[12]=driver[12];
    out[10]=cfg_light.level;
    cfg_primary_color(out+14);
}

static void refresh_report(void)
{
    Byte current[16];
    if (cfg_light.group>=8) cfg_light.group=0;
    for (unsigned i=0;i<16;i++) current[i]=cfg_driver[i];
    snapshot_lighting(current);
}

void load_lighting_profile(void)
{
    cfg_sync_pixels();
    read_nv(&cfg_light,light_address(high_profile_bank()),18);
    if (cfg_light.signature!=0xa5) {
        cfg_light.signature=0xa5;
        cfg_light.brightness=cfg_get_value()>>1;
        cfg_light.level=cfg_rgb_level();
        cfg_light.speed=4-(cfg_get_speed()+1)/64;
        cfg_light.reverse=0;
        cfg_light.white=1;
        cfg_light.options[0]=1;
        cfg_light.options[1]=cfg_light.options[2]=cfg_light.options[3]=255;
        for (unsigned i=0;i<3;i++) cfg_light.side_rgb[i]=255;
        cfg_light.group=0;
        cfg_light.foreground[0]=255;
        cfg_light.foreground[1]=cfg_light.foreground[2]=0;
        cfg_light.tail=2;
        persist_cfg_lighting();
    }
    refresh_report();
}

typedef struct {
    Byte prefix[20];
    uint32_t serial;
    Byte family, reserved, revision, extra, label[20];
} DeviceRecord;
_Static_assert(sizeof(DeviceRecord)==48, "factory record size");

static void identify(Byte *out,bool extended)
{
    DeviceRecord record={0};
    cfg_load_record(&record);
    bool valid=record.serial!=UINT32_MAX;
    if (extended) {
        out[0]=out[1]=1;
        out[2]=valid && record.family!=255;
        out[3]=record.revision;
        out[4]=record.family;
        copy_bytes(out+5,&record.serial,4);
        out[9]=6;
        out[10]=0;
        out[11]=record.prefix[0];
        copy_bytes(out+12,record.label,20);
    } else {
        out[0]=valid;
        if (valid) copy_bytes(out+1,record.label,20);
    }
}

static bool link_command(Byte *data,unsigned size,unsigned length)
{
    if (length<10) return false;
    unsigned command=data[0], value=data[1];
    if (command==6) return size==1 && length>=64 && wireless_status(data,(Byte)(length-8));
    if (command!=4 && command!=5) {
        data[0]=cfg_request(command,value)!=0;
        return true;
    }
    if (length<13) return false;
    data[0]=0;
    data[1]=data[2]=data[3]=255;
    data[4]=command;
    if (size!=(command==4 ? 2u : 1u)) return true;
    bool accepted=command==5 || cfg_link_set(value);
    unsigned status=cfg_link_status(data+1,data+2,data+3);
    data[0]=accepted && status;
    if (length>=18) {
        unsigned elapsed=cfg_link_elapsed();
        data[5]=0xa1;
        for (unsigned i=0;i<4;i++) data[6+i]=elapsed>>(i*8);
    }
    return true;
}

void accept_configuration_packet(Byte *packet,unsigned length)
{
    if (length<8) { high_print(cfg_short); return; }
    if (packet[0]!=0x55) return;
    packet[0]=0xaa;
    Byte command=packet[1], sum=0;
    Byte *data=packet+8;
    if (command==0xee) {
        if (cfg_filter()) return;
        cfg_flags.mask=packet[28];
    } else {
        for (unsigned i=4;i<length;i++) {
            sum+=packet[i];
            packet[i]^=cfg_flags.mask;
        }
        if (packet[3]!=sum) {
            timer_log(cfg_bad_header,packet[0],command,packet[2],packet[3],packet[4],packet[5]);
            timer_log(cfg_bad_sum,sum,packet[3]);
            return;
        }
        unsigned n=packet[4], offset=packet[5]+256u*packet[6], bank=packet[7];
        if (cfg_filter()) return;
        unsigned address=bank ? 0x493 : 0x457;
        switch (command) {
        case 0x2f: identify(data,false); break;
        case 0xa0:
            data[0]=high_profile_bank();
            data[1]=8; data[2]=4; data[3]=6; data[4]=16; data[5]=130;
            break;
        case 0xa1:
            data[0]=23; data[1]=0; data[2]=1; data[3]=0xaa; data[4]=6; data[5]=0;
            break;
        case 0xb1: read_factory_layers(offset,n,data); break;
        case 0xb2: read_saved_layers(offset,n,data); break;
        case 0xb3: write_saved_layers(offset,n,data); break;
        case 0xb4: reset_layer_range(offset,n); break;
        case 0xb5: read_priority_region(offset,n,data); break;
        case 0xb6: cfg_save_pairs(offset,n,data); break;
        case 0xb7: cfg_clear_pairs(data); break;
        case 0xb8: read_action_region(offset,n,data); break;
        case 0xb9: cfg_save_actions(offset,n,data); break;
        case 0xba: cfg_clear_actions(data); break;
        case 0xbb: read_slot_window(offset,n,data); break;
        case 0xbc: cfg_save_slots(offset,n,data); break;
        case 0xbd: cfg_clear_slots(data); break;
        case 0xc1: cfg_flags.report_keys=data[0]; break;
        case 0xc2: read_macro_region(offset,n,data); break;
        case 0xc3: cfg_macro_write(offset,n,data); break;
        case 0xc4: clear_macro_banks(); break;
        case 0xd1: data[0]=104; break;
        case 0xd2: cfg_effect_read(data,offset,n); break;
        case 0xd5:
            if (bank==high_profile_bank()) {
                refresh_report();
                copy_bytes(data,cfg_report,22);
            } else cfg_other_lighting(data,bank);
            break;
        case 0xd6: if (mid_lights_on==1) cfg_set_lighting(offset,n,data,bank); break;
        case 0xd8: if (length-7>n) set_custom_pixels(data,n,bank); break;
        case 0xe1:
            if (bank==high_profile_bank()) {
                for (unsigned i=0;i<4;i++) data[i]=cfg_debounce[i];
            } else {
                Byte *buffer=cfg_allocate(4);
                read_nv(buffer,address,4);
                copy_bytes(data,buffer,4);
                cfg_release(buffer);
            }
            break;
        case 0xe2:
            if (bank==high_profile_bank()) {
                copy_bytes(cfg_debounce+offset,data,n);
                high_update_region(cfg_debounce,address,4);
            } else high_update_region(data,address+offset,n);
            break;
        case 0xe3: case 0xe5: case 0xe6: break;
        case 0xe4: if (packet[5]) { cfg_forward(packet+4); return; } break;
        case 0xef: cfg_record_mode(); break;
        case 0xf1: cfg_flags.pending=1; break;
        case 0xf3:
            data[0]=cfg_get_option();
            for (unsigned i=1;i<4;i++) data[i]=cfg_options[i];
            break;
        case 0xf4: cfg_set_option(data[0]); break;
        case 0xf5:
            offset=(Byte)offset;
            if (offset+n<=6) {
                if (!offset) cfg_set_option(data[0]);
                copy_bytes(cfg_options+offset+1,data+1,(Byte)(n-1));
                high_update_region(cfg_options,0x25,6);
            }
            break;
        case 0xf8: if (!link_command(data,n,length)) packet[2]=255; break;
        case 0xf9: identify(data,true); break;
        case 0xfa: {
            unsigned size=cfg_record_size();
            data[0]=size>>8;
            data[1]=size;
            break;
        }
        case 0xfb: cfg_record_read(offset,n,data); break;
        case 0xfc: cfg_record_write(offset,n,data); break;
        case 0xfd: data[0]=cfg_marker.bytes[1]; break;
        case 0xfe:
            cfg_marker.bytes[1]=data[0];
            transfer_marker(10);
            break;
        default: packet[2]=255; break;
        }
    }
    sum=0;
    for (unsigned i=4;i<length;i++) {
        packet[i]^=cfg_flags.mask;
        sum+=packet[i];
    }
    packet[3]=sum;
    usb_ep4(packet,length);
}

/* Inactive profiles are stored in two separate records, one for the
 * application and one for the light driver. The conversions below are
 * asymmetric in the vendor protocol. In particular the inactive writer
 * divides byte 11 by 20, while the reader multiplies byte 10 by 20. */
extern const char cfg_no_memory[],cfg_no_space[];
extern void cfg_side_rgb(Byte *,unsigned,unsigned), cfg_group_rgb(Byte *,unsigned,unsigned);
extern void cfg_set_level(unsigned), io_save_brightness(unsigned), cfg_side_off(void);
extern void side_enable(void), side_set_intensity(unsigned), select_effect(unsigned);
extern void cfg_set_pattern(unsigned), cfg_set_step(unsigned), cfg_set_option_led(unsigned);
extern void cfg_group_set(Byte *), load_rgb(const Byte *), update_rgb(const Byte *,Byte *);
extern void select_hsv(Byte,Byte,unsigned);
extern unsigned cfg_hue(void), cfg_saturation(void);
extern Byte mid_save_levels, transient_indicator, mid_value_hint;

static unsigned driver_address(unsigned bank) { return bank ? 0x461 : 0x425; }

typedef union { Byte field[16]; unsigned word[4]; } DriverSettings;

unsigned cfg_other_lighting(Byte *out,unsigned bank)
{
    Byte *report=cfg_allocate(22);
    LightProfile *saved=cfg_allocate(22);
    DriverSettings *driver=cfg_allocate(16);
    if (!report || !saved || !driver) {
        /* The stock reader returns immediately (unlike the writer). */
        high_print(cfg_no_memory);
        return 0;
    }
    read_nv(saved,light_address(bank),18);
    read_nv(driver,driver_address(bank),16);
    profile_heading(report,saved,driver->field);
    cfg_side_rgb(report+6,driver->word[0],driver->word[1]);
    profile_group(report,saved);
    report[9]=driver->field[9];
    report[10]=driver->field[10]*20;
    report[11]=driver->field[11];
    report[12]=driver->field[12];
    /* Byte 13 is left as supplied by the allocator. */
    cfg_group_rgb(report+14,driver->word[2],driver->word[3]);
    copy_bytes(out,report,22);
    cfg_release(report);
    cfg_release(saved);
    return cfg_release(driver);
}

void cfg_store_lighting(unsigned offset,unsigned length,Byte *data,unsigned bank)
{
    Byte *saved=cfg_allocate(22);
    Byte *driver=cfg_allocate(16);
    if (!saved || !driver) {
        high_print(cfg_no_space);
    } else {
        read_nv(saved,light_address(bank),18);
        read_nv(driver,driver_address(bank),16);
        for (unsigned i=0;i<length;i++) {
            unsigned field=(uint16_t)(offset+i);
            Byte value=data[i];
            switch (field) {
            case 0: driver[0]=(driver[0]&3)|(value<<2); break;
            case 1: saved[1]=value; driver[3]=value*2; break;
            case 2: saved[3]=value; driver[4]=252-63*value; break;
            case 3: case 4: saved[field+1]=value; break;
            case 6: update_rgb(data+i,driver); i+=2; break;
            case 9: case 10: case 12: driver[field]=value; break;
            case 11: saved[2]=value; driver[11]=value/20; break;
            case 14: copy_bytes(saved+7,data+i,3); driver[15]=1; i+=2; break;
            case 17: saved[13]=value&7; break;
            case 18: case 19: case 20: case 21: saved[field-4]=value; break;
            }
        }
        high_update_region(saved,light_address(bank),18);
        high_update_region(driver,driver_address(bank),16);
    }
    if (saved) cfg_release(saved);
    if (driver) cfg_release(driver);
}

static void save_light_field(unsigned index,Byte value)
{
    Byte *field=(Byte *)&cfg_light+index;
    *field=value;
    high_update_region(field,light_address(high_profile_bank())+index,1);
}

void set_lighting_level(unsigned side,unsigned value)
{
    if (!side) {
        cfg_set_level(value);
        save_light_field(2,value);
        return;
    }
    if (!value && mid_save_levels==1) {
        mid_preview=1;
        mid_save_levels=0;
        io_save_brightness(0);
    } else if (value && !mid_save_levels) {
        mid_save_levels=1;
        io_save_brightness(1);
    }
    unsigned hue=cfg_hue();
    unsigned saturation=cfg_saturation();
    unsigned scaled=(value&127)*2;
    select_hsv(hue,saturation,scaled>200 ? 200 : scaled);
    save_light_field(1,value);
}

void cfg_set_lighting(unsigned offset,unsigned length,Byte *data,unsigned bank)
{
    if (!transient_indicator) transient_indicator=1;
    if (bank!=high_profile_bank()) {
        cfg_store_lighting(offset,length,data,bank);
        return;
    }
    for (unsigned i=0;i<length;i++) {
        unsigned field=(uint16_t)(offset+i);
        Byte value=data[i];
        switch (field) {
        case 0:
            if (!value) cfg_side_off();
            else { side_enable(); select_effect(value); }
            break;
        case 1:
            if (!mid_value_hint) mid_value_hint=1;
            set_lighting_level(1,value);
            break;
        case 2:
            if (value<5) {
                static const Byte intensity[5]={255,191,127,63,0};
                side_set_intensity(intensity[value]);
                save_light_field(3,value);
            }
            break;
        case 3: case 4:
            cfg_report[field]=value;
            save_light_field(field+1,value);
            break;
        case 6:
            load_rgb(data+i);
            copy_bytes(cfg_light.side_rgb,data+i,3);
            copy_bytes(cfg_report+6,data+i,3);
            persist_cfg_lighting();
            i+=2;
            break;
        case 9: cfg_set_pattern(value); break;
        case 10:
            if (!mid_level_hint) mid_level_hint=1;
            set_lighting_level(0,value);
            break;
        case 11: cfg_set_step(value); break;
        case 12: cfg_set_option_led(value); break;
        case 14: cfg_group_set(data+i); i+=2; break;
        case 17:
            value&=7;
            cfg_report[5]=cfg_report[17]=value;
            save_light_field(13,value);
            break;
        case 18: case 19: case 20: case 21:
            cfg_report[field]=value;
            save_light_field(field-4,value);
            break;
        }
    }
}

void notify_lighting(const Byte driver[16])
{
    if (transient_indicator==1) return;
    Byte report[64]={0xd7};
    snapshot_lighting(driver);
    copy_bytes(report+1,cfg_report,22);
    usb_ep4(report,sizeof report);
}

/* Two alternating 512-byte NRGB records per bank. Version 1 only describes
 * bank 0. Version 2 inserts the bank number before the RGB triples. */
enum { PIXELS=104, PAGE_BYTES=512, HALF_PAGE=256, V1_HEADER=10, V2_HEADER=11 };
extern void *cfg_pixel_copy(void *,const void *,unsigned);
extern void *memset(void *,int,unsigned);
extern unsigned elapsed_ticks(unsigned);

static unsigned pixel_address(unsigned bank,unsigned slot)
{
    return (bank ? 0x4700 : 0x4b00)+slot*PAGE_BYTES;
}

static uint16_t little16(const Byte *p)
{
    return p[0]|(p[1]<<8);
}

static uint16_t pixel_crc(const Byte *page,unsigned used)
{
    uint16_t crc=0xffff;
    for (unsigned i=0;i<used;i++) {
        if (i==8 || i==9) continue;
        crc^=(uint16_t)page[i]<<8;
        for (unsigned bit=0;bit<8;bit++)
            crc=(crc<<1)^((crc&0x8000) ? 0x1021 : 0);
    }
    return crc;
}

unsigned cfg_load_pixels(unsigned bank)
{
    Byte page[PAGE_BYTES];
    cfg_pixel_banks.slot=255;
    cfg_cache.sequence=0;
    for (unsigned i=0;i<PIXELS;i++) cfg_pixels_saved[i]=(Pixel){0,0,0};
    for (unsigned slot=0;slot<2;slot++) {
        if (page_operation(11,pixel_address(bank,slot),page,PAGE_BYTES)) return 0;
        if (page[0]!='N' || page[1]!='R' || page[2]!='G' || page[3]!='B' || page[5]!=PIXELS)
            continue;
        unsigned header;
        if (page[4]==2 && page[10]==bank) header=V2_HEADER;
        else if (page[4]==1 && !bank) header=V1_HEADER;
        else continue;
        if (little16(page+8)!=pixel_crc(page,header+3*PIXELS)) continue;
        uint16_t sequence=little16(page+6);
        /* Sequence comparisons use the shortest signed distance modulo 65536. */
        uint16_t delta=sequence-cfg_cache.sequence;
        if (cfg_pixel_banks.slot!=255 && (!delta || delta>=0x8000)) continue;
        const Byte *rgb=page+header;
        for (unsigned i=0;i<PIXELS;i++,rgb+=3)
            cfg_pixels_saved[i]=(Pixel){rgb[1],rgb[0],rgb[2]};
        cfg_pixel_banks.slot=slot;
        cfg_cache.sequence=sequence;
    }
    /* No valid slots is still a successful read with a black palette. */
    return 1;
}

unsigned cfg_store_pixels(unsigned bank)
{
    Byte page[PAGE_BYTES];
    memset(page,255,sizeof page);
    page[0]='N'; page[1]='R'; page[2]='G'; page[3]='B';
    page[4]=2;
    page[5]=PIXELS;
    uint16_t sequence=cfg_cache.sequence+1;
    page[6]=sequence;
    page[7]=sequence>>8;
    page[10]=bank;
    Byte *rgb=page+V2_HEADER;
    for (unsigned i=0;i<PIXELS;i++,rgb+=3) {
        rgb[0]=cfg_pixels_saved[i].red;
        rgb[1]=cfg_pixels_saved[i].green;
        rgb[2]=cfg_pixels_saved[i].blue;
    }
    uint16_t crc=pixel_crc(page,V2_HEADER+3*PIXELS);
    page[8]=crc;
    page[9]=crc>>8;
    unsigned slot=cfg_pixel_banks.slot==0;
    unsigned address=pixel_address(bank,slot);
    if (page_operation(9,address,0,PAGE_BYTES) ||
        page_operation(10,address,page,HALF_PAGE) ||
        page_operation(10,address+HALF_PAGE,page+HALF_PAGE,HALF_PAGE)) return 0;
    cfg_cache.sequence=sequence;
    cfg_pixel_banks.slot=slot;
    return 1;
}

unsigned cfg_sync_pixels(void)
{
    unsigned irq,success=0;
    cfg_save_irq(&irq);
    Byte bank=high_profile_bank();
    if (bank>1) goto finish;
    if (bank!=cfg_pixel_banks.live) {
        if (cfg_cache.dirty && cfg_pixel_banks.live==cfg_pixel_banks.cached) {
            if (!cfg_store_pixels(cfg_pixel_banks.live)) goto finish;
            cfg_cache.dirty=0;
        }
        if (bank!=cfg_pixel_banks.cached) {
            if (!cfg_load_pixels(bank)) goto finish;
            cfg_pixel_banks.cached=bank;
        }
        cfg_pixel_copy(cfg_pixels_live,cfg_pixels_saved,sizeof cfg_pixels_live);
        cfg_pixel_banks.live=bank;
    }
    success=1;
finish:
    cfg_restore_irq(irq);
    return success;
}

static __attribute__((noinline)) bool ready_to_flush(void)
{
    return cfg_cache.dirty && elapsed_ticks(cfg_save_time)>=1000;
}

void cfg_flush_pixels(void)
{
    if (!ready_to_flush()) return;
    unsigned irq;
    cfg_save_irq(&irq);
    /* Recheck both age and dirty flag inside the critical section. */
    if (ready_to_flush() && cfg_cache.dirty) {
        if (cfg_store_pixels(cfg_pixel_banks.cached)) cfg_cache.dirty=0;
        else cfg_save_time=ticks();
    }
    cfg_restore_irq(irq);
}
