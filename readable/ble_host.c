/* BLE controller entry points invoked by the HCI wrappers. Many commands
 * deliberately record partial changes even when later validation fails. */
#include "ble_host.h"
#include "radio_abi.h"
#include "radio_hw.h"

enum {
    SUCCESS=0, UNKNOWN_COMMAND=1, UNKNOWN_LINK=2, HARDWARE_FAILURE=3,
    NO_MEMORY=7, DISALLOWED=12, UNSUPPORTED=17, INVALID=18,
    PEER_UNSUPPORTED=26, NO_SET=0x42, TOO_LONG=0x45
};
enum { LEGACY=16, DIRECTED=4, ANONYMOUS=32, LEGACY_HANDLE=240 };
enum { PERIODIC_READY=2, PERIODIC_ON=4, CTE_ON=512, INCLUDE_ID=1024,
       INCOMPLETE_DATA=1u<<24, INCOMPLETE_SCAN=1u<<25,
       USING_LEGACY=1u<<26, USING_EXTENDED=1u<<27 };
typedef struct {
    uint16_t page_size;
    uint8_t page_count,buffers;
    uint16_t packet_size;
    uint8_t tx_packets_per_event,rx_packets_per_event,tx_power_code;
    uint8_t wake_lead_ticks,clock_select,packed_links;
} BufferLimits;
/* ble_buffer_limits is an interior symbol, not a separate allocation. */
_Static_assert(sizeof(BufferLimits)==12 && offsetof(RadioConfig,page_size)==12 &&
               offsetof(BufferLimits,buffers)+12==offsetof(RadioConfig,buffers) &&
               offsetof(BufferLimits,packet_size)+12==offsetof(RadioConfig,packet_size) &&
               offsetof(BufferLimits,packed_links)+12==offsetof(RadioConfig,packed_links),
               "HCI buffer query and peripheral limit");
extern BufferLimits ble_buffer_limits;
extern uint8_t ble_next_fragment,radio_drive;
extern Connection *ble_find_connection(unsigned handle);
extern uint8_t *ble_find_iso(unsigned handle);
extern unsigned ble_run_command(Connection *,unsigned);
extern unsigned radio_power_code(int);
extern int radio_power_level(unsigned);
extern uint32_t radio_new_address(void);
extern int radio_scan_channels(int,uint8_t *);
extern unsigned ble_channel_count(const uint8_t *);
extern Advertiser *ble_find_advertiser(unsigned);
extern void ble_stop_advertiser(Advertiser *),ble_reschedule_adv(void);
extern unsigned ble_peripheral_count(void),ble_largest_block(void);
extern void ble_cancel_initiator(unsigned);
extern void ble_fit_interval(unsigned,uint16_t *),ble_prepare_update(Connection *);
extern unsigned ble_store_identity(const Identity *);
extern void ble_remove_identities(void),ble_refresh_identity(unsigned);
extern unsigned random_range8(unsigned,unsigned),random_range16(unsigned,unsigned);
extern unsigned random_range32(unsigned,unsigned),ble_all_equal(const void *,unsigned,unsigned);
extern unsigned cancel_work(unsigned),change_delay(unsigned,unsigned),set_task_events(unsigned,unsigned);
extern void radio_stop_scan(void),scan_forget_all(void);
extern unsigned scan_remember(const void *);
extern void copy_bytes(void *,const void *,unsigned),low_fill(void *,unsigned,unsigned);
extern void *pool_reserve(unsigned,unsigned);
extern void pool_release(void *);
extern Packet *find_rx_slot(unsigned);
extern void (*pool_error)(unsigned,unsigned);

unsigned rf_apply_power(unsigned level)
{
    if (level>=64) return INVALID;
    radio_drive=level;
    radio_modem->flags=(radio_modem->flags & 0x81ffffffu) | (level<<25);
    volatile uint8_t *unlock=(volatile uint8_t *)0x40001040;
    volatile uint16_t *control=(volatile uint16_t *)0x40001022;
    *unlock=0x57;
    *unlock=0xa8;
    if (radio_drive<14) *control &= ~16u;
    else *control |= 16;
    volatile uint32_t *drive=&radio_bank->reserved10[0];
    if (*drive & (1u<<17))
        *drive=(*drive & ~0x3f00u) | ((radio_drive & 63u)<<8);
    return SUCCESS;
}

static __attribute__((noinline)) unsigned disconnect_iso(unsigned handle)
{
    uint8_t *state=ble_find_iso(handle);
    if (!state) return UNKNOWN_LINK;
    if (*state!=4) return DISALLOWED;
    *state=5;
    return INVALID;
}
unsigned ble_disconnect(unsigned handle,unsigned reason)
{
    if (handle&0x800) return disconnect_iso(handle);
    Connection *c=ble_find_connection(handle);
    if (!c || !(c->features&16)) return INVALID;
    c->reason=reason;
    c->state=c->role ? 0x1b : 0x1a;
    return SUCCESS;
}
unsigned ble_link_command(unsigned handle,unsigned op)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return INVALID;
    c->error=ble_run_command(c,op);
    return SUCCESS;
}
unsigned ble_read_address(uint8_t *address)
{
    for (unsigned i=0;i<6;++i) address[i]=ble_host.public_address[i];
    return SUCCESS;
}
unsigned ble_read_limits(uint8_t *out)
{
    out[0]=ble_buffer_limits.packet_size;
    out[1]=ble_buffer_limits.packet_size>>8;
    out[2]=ble_buffer_limits.buffers;
    return SUCCESS;
}

static int busy(void)
{
    return (ble_host.current && ble_host.current->active) ||
           (ble_host.scan && ble_host.scan->active) ||
           (ble_host.initiator && ble_host.initiator->active);
}
unsigned ble_set_random_address(const uint8_t *address)
{
    if (!address) return INVALID;
    if (busy()) return DISALLOWED;
    ble_host.random_set=1;
    copy_bytes(ble_host.random,address,6);
    uint8_t *destination;
    switch (address[5]>>6) {
    case 3: destination=ble_host.fixed; break;
    case 0: destination=ble_host.non_resolvable; break;
    case 1: destination=ble_host.resolvable; break;
    default: return INVALID;
    }
    copy_bytes(destination,address,6);
    return SUCCESS;
}
unsigned ble_advertising_enable(unsigned enable)
{
    Advertiser *a=ble_host.current;
    if (a && (a->flags & USING_EXTENDED)) return DISALLOWED;
    if (!ble_host.create_advertiser) return INVALID;
    if (enable==0) {
        a=ble_find_advertiser(LEGACY_HANDLE);
        if (!a || !a->active) return INVALID;
        ble_stop_advertiser(a);
        return SUCCESS;
    }
    if (enable!=1) return INVALID;
    if (!a) {
        a=ble_host.create_advertiser(0);
        if (!a) return NO_MEMORY;
        a->interval=0x800;
        a->type=0;
        a->channels=7;
        a->channel_count=3;
        a->own_type=0;
        copy_bytes(a->address,ble_host.public_address,6);
    }
    if (a->active==1) return INVALID;
    if (!(a->type & 14) && ble_peripheral_count()==(ble_buffer_limits.packed_links & 3u))
        return INVALID;
    if (a->type==1) a->interval=2;
    else if (a->interval<32) a->interval=32;
    else if (a->interval>0x4000) a->interval=0x4000;
    return ble_host.start_advertiser(LEGACY_HANDLE);
}
unsigned ble_cancel_connection(void)
{
    if (!ble_host.initiator || !ble_host.initiator->active) return DISALLOWED;
    ble_cancel_initiator(DISALLOWED);
    return SUCCESS;
}

static int invalid_interval(unsigned lo,unsigned hi,unsigned latency,unsigned timeout)
{
    return lo<6 || lo>hi || hi>3200 || latency>=500 || timeout>3200;
}
static void pick_interval(Connection *c,unsigned lo,unsigned hi)
{
    c->new_interval=random_range16(lo,(lo+hi)/2);
    ble_fit_interval(hi,&c->new_interval);
}
static void prepare_update(Connection *c)
{
    c->window=ble_host.window<4 ? ble_host.window+1 : 4;
    ble_prepare_update(c);
    c->update_event=c->event_counter+10;
    c->requests|=1;
}
unsigned ble_parameters_reply(unsigned handle,unsigned lo,unsigned hi,unsigned latency,
                              unsigned timeout,unsigned min_ce,unsigned max_ce)
{
    Connection *c=ble_find_connection(handle);
    if (!c || invalid_interval(lo,hi,latency,timeout) || (latency+1)*hi*2>=timeout*8)
        return INVALID;
    if (c->flags&4) {
        c->flags&=~4u;
        c->interval_min=lo;
        c->interval_max=hi;
        if (!c->role) {
            if (c->offsets[0]!=0xffff && lo==hi) {
                c->offset=c->offsets[0];
                c->new_interval=c->interval;
            } else if (c->spacing) {
                unsigned aligned=hi/c->spacing*c->spacing;
                c->new_interval=lo<aligned ? aligned : lo;
            } else pick_interval(c,lo,hi);
            prepare_update(c);
            c->update=0x11;
        } else {
            c->pending|=32;
            c->update=0x10;
        }
    }
    c->ce_min=min_ce;
    c->ce_max=max_ce;
    c->latency=latency;
    c->timeout=timeout;
    return SUCCESS;
}
unsigned ble_parameters_reject(unsigned handle,unsigned reason)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return INVALID;
    c->error=reason;
    if (!(c->flags&4)) return INVALID;
    c->flags&=~4u;
    c->opcode=15;
    c->pending|=2;
    return SUCCESS;
}
unsigned ble_change_parameters(unsigned handle,unsigned lo,unsigned hi,unsigned latency,
                                unsigned timeout,unsigned min_ce,unsigned max_ce)
{
    Connection *c=ble_find_connection(handle);
    if (!c || invalid_interval(lo,hi,latency,timeout) || (latency+1)*lo>=timeout*8)
        return INVALID;
    if ((c->flags&1) || (c->requests&0x201)) return DISALLOWED;
    c->timeout=timeout;
    c->ce_min=min_ce;
    c->interval_min=lo;
    c->interval_max=hi;
    c->ce_max=max_ce;
    c->latency=latency;
    if (c->update) return SUCCESS;
    if (!c->role && !(c->peer[0]&2)) {
        if (lo==hi) c->new_interval=lo;
        else pick_interval(c,lo,hi);
        prepare_update(c);
    } else {
        if (c->role && !(c->negotiated[0]&2)) return PEER_UNSUPPORTED;
        low_fill(c->offsets,255,sizeof c->offsets);
        c->offsets[0]=0;
        c->requests|=0x200;
    }
    c->update=c->role ? 0x13 : 0x12;
    return SUCCESS;
}
static int using_filter(void)
{
    Advertiser *a=ble_host.current;
    ScanJob *s=ble_host.scan;
    Initiator *i=ble_host.initiator;
    return (a && a->active && a->policy) || (s && s->active && (s->policy&1)) ||
           (i && i->active && i->policy);
}
unsigned ble_allow_peer(unsigned kind,const uint8_t *address)
{
    if (using_filter()) return INVALID;
    if (ble_host.peers>=ble_host.peer_limit) return NO_MEMORY;
    struct { uint8_t reserved,kind,address[6]; } item;
    item.kind=kind;
    copy_bytes(item.address,address,6);
    return scan_remember(&item)==1 ? SUCCESS : NO_MEMORY;
}
unsigned ble_allow_clear(void)
{
    if (using_filter()) return INVALID;
    scan_forget_all();
    return SUCCESS;
}
unsigned ble_random_octets(uint8_t *out)
{
    for (unsigned i=0;i<8;++i) out[i]=random_range8(1,255);
    return SUCCESS;
}

static void store_key(uint32_t *words,const uint8_t *key)
{
    for (unsigned i=0;i<4;++i,key+=4)
        words[3-i]=((uint32_t)key[0]<<24) | key[1]<<16 | key[2]<<8 | key[3];
}
unsigned ble_begin_encryption(unsigned handle,const uint8_t *random,unsigned ediv,
                              const uint8_t *key)
{
    Connection *c=ble_find_connection(handle);
    if (!c || c->role) return UNKNOWN_LINK;
    copy_bytes(c->random,random,8);
    c->ediv[0]=ediv;
    c->ediv[1]=ediv>>8;
    if (c->encrypted) {
        store_key(c->replacement,key);
        c->requests|=32;
        c->refresh_key=1;
    } else {
        store_key(c->material+4,key);
        c->requests|=8;
    }
    return SUCCESS;
}
unsigned ble_long_key(unsigned handle,const uint8_t *key)
{
    Connection *c=ble_find_connection(handle);
    if (!c || c->role!=1) return UNKNOWN_COMMAND;
    if (c->state==0x24) {
        store_key(c->refresh_key ? c->replacement : c->material+4,key);
        c->state=0x2a;
    }
    return SUCCESS;
}
unsigned ble_no_key(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c || c->role!=1 || c->state!=0x24) return UNKNOWN_LINK;
    c->opcode=3;
    c->error=6;
    c->state=0x25;
    c->reject|=1;
    return SUCCESS;
}
unsigned ble_resolving_add(unsigned kind,const uint8_t *address,
                           const uint8_t *peer_key,const uint8_t *local_key)
{
    if (ble_host.resolution && busy()) return DISALLOWED;
    if (ble_host.identities>=ble_host.identity_limit) return NO_MEMORY;
    if (!(ble_host.features&64)) return INVALID;
    Identity id;
    /* The stock matcher reads 16 bytes beginning at address[0]. Stock
     * leaves bytes 10..19 unspecified. Zero these ten bytes explicitly so
     * a rebuild never depends on the contents of a previous stack frame. */
    for (unsigned i=offsetof(Identity,active);i<IDENTITY_COMPARE_END;i++) ((uint8_t *)&id)[i]=0;
    id.kind=kind;
    copy_bytes(id.address,address,6);
    copy_bytes(id.peer_irk,peer_key,16);
    copy_bytes(id.own_irk,local_key,16);
    return ble_store_identity(&id);
}
unsigned ble_resolving_clear(void)
{
    if (ble_host.resolution && busy()) return INVALID;
    ble_remove_identities();
    return SUCCESS;
}
unsigned ble_resolution_enable(unsigned on)
{
    if (ble_host.resolution && busy()) return INVALID;
    ble_host.resolution=on;
    if (on) ble_host.options|=0x600;
    else ble_host.options&=~0x600u;
    return SUCCESS;
}
unsigned ble_private_timeout(unsigned seconds)
{
    ble_host.private_timeout=seconds*1600;
    for (Identity *i=ble_host.resolving;i;i=i->next)
        if (i->timer!=255) change_delay(i->timer,ble_host.private_timeout);
    return SUCCESS;
}
unsigned ble_default_phy(unsigned all,unsigned tx,unsigned rx)
{
    ble_host.all_phy=all;
    if (!(all&1)) {
        if ((tx&ble_host.tx_mask)!=tx) return INVALID;
        ble_host.tx_phy=tx;
    }
    if (!(all&2)) {
        if ((rx&ble_host.rx_mask)!=rx) return INVALID;
        ble_host.rx_phy=rx;
    }
    return SUCCESS;
}
unsigned ble_update_phy(unsigned handle,unsigned all,unsigned tx,unsigned rx,unsigned coding)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return INVALID;
    if (!(all&1)) {
        if (tx>7) return UNSUPPORTED;
        c->prefer_tx=tx;
    }
    if (!(all&2)) {
        if (rx>7) return UNSUPPORTED;
        c->prefer_rx=rx;
    }
    if (coding) c->coding=(coding & ble_host.coding & 3)==1;
    c->request_phy=1;
    c->requests|=0x1000;
    return SUCCESS;
}

static int legacy_active(void)
{
    return ble_host.current && (ble_host.current->flags & USING_LEGACY);
}
static __attribute__((noinline)) int too_long(const Advertiser *a,unsigned phy)
{
    unsigned limit=phy==3 ? 249 : phy==1 ? 749 : 65535;
    return a->length[0]>limit || a->length[1]>limit;
}
static void advance_id(uint16_t *id)
{
    unsigned high=random_range8(1,200);
    *id=((*id+1)&15) | (high<<4);
}
static unsigned set_coding(uint8_t *dest,unsigned option)
{
    if (option) {
        if (option==3 && !(ble_host.tx_mask&8)) return DISALLOWED;
        *dest=option&1;
    }
    return SUCCESS;
}
unsigned configure_extended_adv(unsigned handle,unsigned properties,unsigned lo,
        unsigned hi,unsigned channels,unsigned own_type,unsigned peer_type,
        const uint8_t *peer,unsigned policy,int power,unsigned primary,unsigned skip,
        unsigned secondary,unsigned sid,unsigned notify,unsigned primary_option,
        unsigned secondary_option,int8_t *chosen)
{
    if (legacy_active()) return DISALLOWED;
    if (own_type>3) return INVALID;
    if (properties&LEGACY) {
        if (primary!=1) return INVALID;
    } else {
        if ((properties&3)==3 || (properties&8)) return INVALID;
        if ((primary==3 || secondary==3) && !(ble_host.tx_mask&4)) return DISALLOWED;
        if (secondary==2 && !(ble_host.tx_mask&2)) return DISALLOWED;
    }
    Advertiser *a=ble_find_advertiser(handle);
    if (!a) {
        a=ble_host.create_advertiser(1);
        if (!a) return NO_MEMORY;
        a->handle=handle;
    }
    if (hi==32 && too_long(a,secondary)) return TOO_LONG;
    a->properties=properties;
    if (properties&LEGACY) {
        switch (properties&15) {
        case 5: a->type=0x81; break;
        case 13: a->type=1; break;
        case 2: a->type=6; break;
        case 0: a->type=2; break;
        default: a->type=0; break;
        }
    } else {
        a->type=7;
        a->mode=properties&3;
        if (a->mode==1) a->kind=(properties&DIRECTED) ? 1 : 4;
        else if (a->mode==2) a->kind=(properties&DIRECTED) ? 5 : 2;
        else a->kind=(properties&DIRECTED) ? 6 : 3;
    }
    if (a->type==1) a->interval=2;
    else {
        if (lo>hi || lo<32 || hi>0x4000) return UNSUPPORTED;
        a->interval=(hi+lo)/2;
    }
    a->channels=channels;
    a->channel_count=channels ? (channels&1)+((channels>>1)&1)+((channels>>2)&1) : 1;
    if (!(properties&ANONYMOUS)) a->own_type=own_type;
    a->has_peer=!ble_all_equal(peer,0,6);
    if (a->has_peer) {
        a->peer_type=peer_type;
        copy_bytes(a->peer,peer,6);
    }
    a->policy=policy;
    if (power==127) *chosen=radio_drive;
    else a->power=power<7 ? power : 6;
    a->drive=radio_power_code(a->power);
    a->power=radio_power_level(a->drive);
    *chosen=a->power;
    if (primary==3) {
        if (set_coding(&a->primary_coding,primary_option)) return DISALLOWED;
        a->primary_phy=2;
    } else a->primary_phy=a->primary_coding=0;
    a->skip=skip;
    if (!(a->properties&LEGACY)) {
        if (secondary<1 || secondary>3) return INVALID;
        if (secondary==3) {
            if (set_coding(&a->secondary_coding,secondary_option)) return DISALLOWED;
        } else a->secondary_coding=0;
        a->secondary_phy=secondary-1;
    }
    a->sid=sid;
    a->notify=notify;
    a->flags|=USING_EXTENDED;
    return SUCCESS;
}

enum { ADV_DATA=0, SCAN_RESPONSE=1, FIRST_FRAGMENT=1, COMPLETE=3, UNCHANGED=4 };
static __attribute__((noinline)) void refresh_scan_address(Advertiser *a)
{
    if (a->payload[SCAN_RESPONSE] && (a->options&2) && a->identity && a->identity->active) {
        ble_refresh_identity((uintptr_t)a->identity);
        copy_bytes(a->address,a->identity->private_address,6);
    }
}
/* Shared validation for the two payload types. The controller only accepts
 * complete updates, but a first fragment still clears the old length. */
static unsigned payload(unsigned handle,unsigned operation,unsigned length,
                        const uint8_t *bytes,unsigned kind)
{
    if (legacy_active()) return DISALLOWED;
    Advertiser *a=ble_find_advertiser(handle);
    if (!a) return ble_host.current ? DISALLOWED : NO_SET;
    if ((a->type&15)==1) return SUCCESS;
    unsigned incomplete=INCOMPLETE_DATA<<kind;
    if (a->properties&LEGACY) {
        if (operation!=COMPLETE || length>31) return INVALID;
    } else if (operation==UNCHANGED) {
        if ((a->flags&incomplete) || a->active!=1 || !a->length[kind] || length)
            return INVALID;
        advance_id(&a->data_id);
        return SUCCESS;
    }
    if (operation==FIRST_FRAGMENT || operation==COMPLETE) a->length[kind]=0;
    if (operation==COMPLETE) {
        if (!length) {
            a->flags&=~incomplete;
            return SUCCESS;
        }
    } else {
        if (!length) return INVALID;
        if (a->active==1) return DISALLOWED;
    }
    if (a->length[kind]+length>ble_host.data_limit) return NO_MEMORY;
    if (a->active && a->interval==32 && too_long(a,a->secondary_phy)) return TOO_LONG;
    if (operation!=COMPLETE) return NO_MEMORY;
    if (kind==SCAN_RESPONSE) refresh_scan_address(a);
    advance_id(&a->data_id);
    a->payload[kind]=bytes;
    a->length[kind]=length;
    return SUCCESS;
}
unsigned ble_extended_data(unsigned handle,unsigned operation,unsigned preference,
                            unsigned length,const uint8_t *data)
{
    (void)preference;
    return payload(handle,operation,length,data,ADV_DATA);
}
unsigned ble_extended_response(unsigned handle,unsigned operation,unsigned preference,
                                unsigned length,const uint8_t *data)
{
    (void)preference;
    return payload(handle,operation,length,data,SCAN_RESPONSE);
}

unsigned ble_extended_enable(unsigned enable,unsigned count,const uint8_t *handles,
                             const uint16_t *durations,const uint8_t *limits)
{
    if (legacy_active()) return DISALLOWED;
    if (!(enable&1)) {
        if (!count) {
            for (Advertiser *a=ble_host.advertisers;a;a=a->next) ble_stop_advertiser(a);
        } else if (ble_host.current) ble_stop_advertiser(ble_host.current);
        return SUCCESS;
    }
    /* Stock walks the handles backwards and returns on the first start. */
    while (count) {
        unsigned i=--count;
        Advertiser *a=ble_find_advertiser(handles[i]);
        if (!a) return ble_host.current ? DISALLOWED : NO_SET;
        if ((a->flags & (INCOMPLETE_SCAN|INCOMPLETE_DATA)) ||
            ((a->kind==2 || a->kind==5) && !a->length[SCAN_RESPONSE]))
            return DISALLOWED;
        if (a->own_type==1) {
            if (ble_all_equal(a->random,0,6)==1) copy_bytes(a->random,ble_host.random,6);
            if (ble_all_equal(a->random,0,6)==1) return INVALID;
        }
        if (a->type==1 && durations[i]>128) return INVALID;
        if (ble_host.start_advertiser) {
            a->duration=durations[i];
            a->elapsed=0;
            a->max_events=limits[i];
            advance_id(&a->data_id);
            return ble_host.start_advertiser(handles[i]);
        }
    }
    return INVALID;
}
static int inadequate_interval(const Advertiser *a,unsigned interval)
{
    unsigned n=a->periodic_length;
    if (a->secondary_phy==2) {
        if (n>=750) return interval<45;
        if (n>=500) return interval<31;
        if (n>=250) return interval<17;
    } else if (a->secondary_phy==0 && n>=750) return interval<7;
    return 0;
}
unsigned ble_periodic_parameters(unsigned handle,unsigned lo,unsigned hi,unsigned flags)
{
    if (legacy_active()) return DISALLOWED;
    Advertiser *a=ble_find_advertiser(handle);
    if (!a) return NO_SET;
    if (lo>hi || lo<6 || (a->properties&0x33)) return INVALID;
    if (a->mode || (a->flags&PERIODIC_ON)) return DISALLOWED;
    if (ble_largest_block()<31) return NO_MEMORY;
    if (inadequate_interval(a,hi)) return TOO_LONG;
    a->flags|=PERIODIC_READY;
    a->periodic_interval=(lo+hi)/2;
    a->properties|=flags;
    return SUCCESS;
}
unsigned ble_periodic_data(unsigned handle,unsigned operation,unsigned size,const uint8_t *data)
{
    if (legacy_active()) return DISALLOWED;
    Advertiser *a=ble_find_advertiser(handle);
    if (!a) return NO_SET;
    if ((a->flags&PERIODIC_READY) && inadequate_interval(a,a->periodic_interval))
        return TOO_LONG;
    if (operation==FIRST_FRAGMENT || operation==COMPLETE) {
        if (a->periodic_data) {
            pool_release(a->periodic_data);
            a->periodic_data=NULL;
        }
        a->periodic_length=0;
        if (!size && operation==COMPLETE) {
            a->flags&=~1u;
            return SUCCESS;
        }
    }
    if (!size && operation!=UNCHANGED) return INVALID;
    if (operation!=COMPLETE) return DISALLOWED;
    a->periodic_data=pool_reserve(size,0x105);
    if (!a->periodic_data) return DISALLOWED;
    if (a->flags&INCLUDE_ID) advance_id(&a->periodic_id);
    copy_bytes(a->periodic_data,data,size);
    a->periodic_length=size;
    return SUCCESS;
}
unsigned ble_periodic_enable(unsigned enable,unsigned handle)
{
    if (legacy_active()) return DISALLOWED;
    Advertiser *a=ble_find_advertiser(handle);
    if (!a) return NO_SET;
    if (!(enable&1)) {
        a->flags&=~12u;
        if (a->periodic_timer!=255) cancel_work(a->periodic_timer);
    } else {
        if ((a->flags&1) || (a->properties&0x33)) return DISALLOWED;
        if (enable&2) {
            if (!(ble_host.extended_features&16)) return UNSUPPORTED;
            a->flags|=INCLUDE_ID;
        } else a->flags&=~INCLUDE_ID;
        a->periodic_event=random_range16(0,65535);
        a->access_address=radio_new_address();
        a->crc=random_range32(0,0xffffff);
        copy_bytes(a->map,ble_host.map,5);
        radio_scan_channels(-80,a->map);
        a->usable_channels=ble_channel_count(a->map);
        a->flags=(a->flags&~8u)|PERIODIC_ON;
        if (a->active==1) advance_id(&a->data_id);
    }
    ble_reschedule_adv();
    return SUCCESS;
}

unsigned ble_extended_scan(unsigned enable,unsigned duplicates,unsigned duration,unsigned period)
{
    ScanJob *s=ble_host.scan;
    if ((s && (s->flags&0x4000)) || !ble_host.create_scan) return DISALLOWED;
    if (!enable && s) {
        radio_stop_scan();
        return SUCCESS;
    }
    if (enable!=1) return INVALID;
    if (!s) {
        s=ble_host.create_scan();
        if (!s) return HARDWARE_FAILURE;
        s->options=0;
        s->interval=s->window=4;
    }
    if (s->active==1) return INVALID;
    s->duration=duration;
    s->period=duration ? period : 0;
    if (duration && period && duration>=period*128) return INVALID;
    s->duplicates=duplicates;
    return s->start();
}
unsigned ble_cte_parameters(unsigned handle,unsigned length,unsigned type,unsigned count,unsigned size)
{
    Advertiser *a=ble_find_advertiser(handle);
    if (!a) return NO_SET;
    if (a->flags&CTE_ON) return DISALLOWED;
    if (length>ble_host.max_cte || !(a->cte_types & (1u<<(type&31))) ||
        !(ble_host.features&(1u<<19)) || size>ble_host.max_switch)
        return UNSUPPORTED;
    a->cte_length=length;
    a->cte_type=type;
    a->cte_count=count;
    a->switch_length=type ? size : 0;
    a->flags|=0x100;
    return SUCCESS;
}
static __attribute__((noinline)) unsigned update_cte(Advertiser *a,unsigned enable)
{
    if (!a) return NO_SET;
    if (!(a->flags&PERIODIC_READY)) return DISALLOWED;
    if (enable) a->flags|=CTE_ON;
    else a->flags&=~CTE_ON;
    return SUCCESS;
}

unsigned ble_cte_enable(unsigned handle,unsigned enable)
{
    return update_cte(ble_find_advertiser(handle),enable);
}

unsigned ble_submit_acl(unsigned handle,unsigned type,unsigned size,uint8_t *data)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return UNKNOWN_LINK;
    if (!size) {
        ble_next_fragment=1;
        return SUCCESS;
    }
    if (ble_next_fragment==1) {
        ble_next_fragment=0;
        type=2;
    }
    Packet *s=find_rx_slot(0xff54);
    if (!s) {
        if (pool_error) pool_error(1,0x5555);
        return NO_MEMORY;
    }
    s->tag&=255;
    if (c->tx) c->tx_tail->next=s;
    else c->tx=s;
    c->tx_tail=s;
    s->remaining=size;
    s->type=type;
    s->data=data-2;
    s->next=NULL;
    s->flags=0x81;
    set_task_events(0,(1u<<(c->task_bit&31)) & 0xffff);
    return SUCCESS;
}
