/* BLE bond manager. Persistent identities have a 16-byte header, two link
 * keys, one identity key and signing material. The separate 64-byte CCC
 * table uses inverted handle/value fields. Role names are inferred from
 * the stack's 4/8 role flags, not from the transport selected by the user. */
#include "bond.h"
#include "pairing.h"
#include <stdbool.h>

#include "peer.h"
_Static_assert(sizeof(Peer)==60 && offsetof(Peer,role)==12,"active link");
_Static_assert(sizeof(AuthRequest)==32 && sizeof(Encryption)==28,"security message");

enum {
    RECORD=0x20, LOCAL_KEY, PEER_KEY, IDENTITY, SIGNING, SIGN_COUNT, STRIDE=6,
    SUBSCRIPTIONS=0x70, COUNT=16, CENTRAL=8, PERIPHERAL=4,
    OK=0, INVALID=2, NO_LINK=0x14, NO_BOND=0x15, ALL_LINKS=0xffff,
    EMPTY=0xff, AUTHENTICATED=1, SERVICE_CHANGED=2
};
extern uint32_t active_page;
extern uint8_t bond_limit, bond_central_oob[16], bond_peripheral_oob[16];
extern void *pool_reserve(unsigned,unsigned);
extern void copy_bytes(void *,const void *,unsigned);
extern void low_fill(void *,unsigned,unsigned);
extern unsigned ble_all_equal(const void *,unsigned,unsigned);
extern int equal_bytes(const void *,const void *,unsigned);
extern void bond_invert24(void *);
extern unsigned bond_slot_flags(unsigned), bond_count(void), bond_remove_slot(unsigned);
extern unsigned read_stack_item(unsigned,unsigned,void *);
extern unsigned write_stack_item(unsigned,unsigned,const void *);
extern void commit_stack_page(unsigned);
extern unsigned bond_close_store(void);
extern unsigned clear_accept_list(void), clear_resolving_list(void);
extern unsigned accept_identity(unsigned,const uint8_t *);
extern unsigned resolve_identity(unsigned,const uint8_t *,const uint8_t *,const uint8_t *);
extern void configure_gap_value(unsigned,unsigned,const void *);
extern void bond_service_changed(unsigned,unsigned);
extern void bond_subscription(unsigned,unsigned,uint16_t);
extern void bond_task_start(unsigned);
extern unsigned bond_links_active(void), bond_compare_identity(const uint8_t *,const uint8_t *);
extern unsigned bond_gap_parameter(unsigned);
extern unsigned bond_reject(unsigned,unsigned);
extern Peer *find_peer(unsigned);
extern void visit_peers(void (*)(const Peer *));

static inline unsigned item(unsigned index,unsigned field)
{
    return (uint8_t)(index*STRIDE+field);
}
static inline unsigned subscription_id(unsigned i) { return (uint8_t)(SUBSCRIPTIONS+i); }
static inline bool empty(const BondRecord *r) { return ble_all_equal(r->address,EMPTY,6); }
static inline void commit(void) { commit_stack_page(bond_settings.commit); }

void bond_remove_all(void)
{
    for (unsigned i=0;i<bonds.capacity;i++)
        if (bond_remove_slot(i)) break;
}

void bond_rebuild_filter(void)
{
    clear_accept_list();
    for (unsigned i=0;i<bonds.capacity;i++)
        if (!empty(&bonds.records[i]))
            accept_identity(bonds.records[i].address_type,bonds.records[i].address);
}

static void add_identity(unsigned i)
{
    uint8_t local[16], remote[16];
    read_stack_item(item(i,IDENTITY),16,remote);
    read_stack_item(2,16,local);
    BondRecord *r=&bonds.records[i];
    resolve_identity(r->address_type,r->address,remote,local);
}

void bond_rebuild_resolver(void)
{
    clear_resolving_list();
    for (unsigned i=0;i<bonds.capacity;i++)
        if (!empty(&bonds.records[i])) add_identity(i);
}

void bond_set_privacy(void)
{
    uint8_t mode=bond_count()>1 ? 2 : 10;
    configure_gap_value(5,1,&mode);
}

static void refresh_lists(void)
{
    if (bonds.filter) bond_rebuild_filter();
    if (bonds.resolve) bond_rebuild_resolver();
    bond_set_privacy();
}

static inline void reset_record(unsigned i)
{
    low_fill(bonds.records[i].address,EMPTY,6);
    low_fill(bonds.records[i].alternate,EMPTY,6);
    bonds.records[i].flags=0;
}

void bond_reload(void)
{
    for (unsigned i=0;i<bonds.capacity;i++)
        if (read_stack_item(item(i,RECORD),sizeof(BondRecord),&bonds.records[i]))
            reset_record(i);
    bond_count();
    refresh_lists();
}

static __attribute__((noinline)) void apply_bond_notify_peer(const Peer *peer)
{
    bond_service_changed(peer->handle,bonds.task);
}
void bond_notify_peer(const Peer *peer)
{
    apply_bond_notify_peer(peer);
}

void bond_restore_key(unsigned handle,unsigned i,unsigned flags,unsigned role,unsigned initiate)
{
    Encryption key;
    low_fill(&key,0,sizeof key);
    if (!read_stack_item(item(i,role==CENTRAL ? PEER_KEY : LOCAL_KEY),sizeof key,&key) &&
        key.size>=7 && key.size<=16)
        restore_bond(handle,flags&AUTHENTICATED,&key,initiate);
}

void bond_start_pairing(unsigned handle,unsigned address_type,const void *response)
{
    AuthRequest request;
    low_fill(&request,0,sizeof request);
    request.handle=handle;
    request.config.key_size=bond_settings.key_size;
    const BondRole *role=response ? &bonds.peripheral : &bonds.central;
    request.config.io=role->io;
    request.config.oob=role->oob;
    request.config.distribution=(role->distribution&7u) | ((role->distribution&0x70u)<<4);
    copy_bytes(request.config.data,response ? bond_peripheral_oob : bond_central_oob,16);
    if ((role->auth&1) && address_type) request.config.distribution|=2;
    request.config.requirements|=role->auth;
    start_authentication(&request,response);
}

unsigned bond_find_address(const uint8_t *address)
{
    for (unsigned i=0;i<bonds.capacity;i++)
        if (equal_bytes(bonds.records[i].address,address,6)) return i;
    return bonds.capacity;
}

/* A new bond writes the record and invalidates old subscriptions. Later
 * calls consume fields of the same event. A final empty pass refreshes the
 * controller lists. The event owner separately releases the message. */
unsigned bond_store_step(const BondRecord *record,BondUpdate *update)
{
    if (!bonds.pending) {
        if (!record || !update) return 1;
        bonds.selected=bond_find_address(record->address);
        if (bonds.selected>=bonds.capacity) {
            unsigned i=0;
            while (i<bonds.capacity && !empty(&bonds.records[i])) i++;
            bonds.selected=i;
        }
    }
    if (bonds.selected>=bonds.capacity) return 1;
    if (!bonds.pending) {
        uint8_t unused[64];
        write_stack_item(item(bonds.selected,RECORD),sizeof *record,record);
        low_fill(unused,EMPTY,sizeof unused);
        write_stack_item(subscription_id(bonds.selected),sizeof unused,unused);
        copy_bytes(&bonds.records[bonds.selected],record,sizeof *record);
        bonds.pending=update;
    } else {
        bool wrote=false;
        if (bonds.pending->local_key) {
            write_stack_item(item(bonds.selected,LOCAL_KEY),28,bonds.pending->local_key);
            bonds.pending->local_key=NULL;
            wrote=true;
        }
        if (bonds.pending->peer_key) {
            write_stack_item(item(bonds.selected,PEER_KEY),28,bonds.pending->peer_key);
            bonds.pending->peer_key=NULL;
            wrote=true;
        }
        if (bonds.pending->identity) {
            write_stack_item(item(bonds.selected,IDENTITY),16,bonds.pending->identity);
            bonds.pending->identity=NULL;
            wrote=true;
        }
        if (bonds.pending->signing) {
            write_stack_item(item(bonds.selected,SIGNING),16,bonds.pending->signing);
            write_stack_item(item(bonds.selected,SIGN_COUNT),4,bonds.pending->signing+16);
            bonds.pending->signing=NULL;
        } else if (!wrote) {
            refresh_lists();
            return 1;
        }
    }
    commit();
    return 0;
}

static __attribute__((noinline)) unsigned load_address(unsigned i,uint8_t *address)
{
    BondRecord record;
    unsigned result=read_stack_item(item(i,RECORD),sizeof record,&record);
    if (!result) copy_bytes(address,record.address,6);
    return result;
}

unsigned bond_read_address(unsigned i,uint8_t *address)
{
    if (i>=bonds.capacity || !address) return INVALID;
    return load_address(i,address);
}

void bond_state_event(unsigned handle,unsigned event,unsigned status)
{
    Peer *peer=find_peer(handle);
    if (!peer) return;
    const BondCallbacks *cb=peer->role==CENTRAL ? bonds.central_callbacks : bonds.peripheral_callbacks;
    if (cb && cb->state) cb->state(handle,event,status);
}

static bool read_record(unsigned i,BondRecord *r)
{
    return !read_stack_item(item(i,RECORD),sizeof *r,r) && !empty(r);
}

unsigned bond_flag_slot(unsigned i,unsigned enabled)
{
    BondRecord r;
    if (!read_record(i,&r)) return 0;
    /* Stock updates also clear the high byte of the flags word. */
    uint16_t flags=(r.flags&0xfd) | (enabled ? SERVICE_CHANGED : 0);
    if (flags!=r.flags) {
        r.flags=flags;
        write_stack_item(item(i,RECORD),sizeof r,&r);
        commit();
    }
    return 1;
}

static __attribute__((noinline)) unsigned apply_bond_change_subscription(unsigned i,unsigned handle,unsigned value)
{
    BondRecord record;
    if (!read_record(i,&record)) return 0;
    BondSubscription rows[COUNT];
    if (read_stack_item(subscription_id(i),sizeof rows,rows)) return 1;
    bond_invert24(rows);
    if (!handle) {
        if (ble_all_equal(rows,0,sizeof rows)) return 1;
        low_fill(rows,0,sizeof rows);
    } else {
        unsigned k=0;
        while (k<COUNT && rows[k].handle!=handle) k++;
        if (k==COUNT) {
            if (!value) return 0;
            for (k=0;k<COUNT && rows[k].handle;k++) {}
            if (k==COUNT) return 0;
            rows[k].handle=handle;
        }
        if (rows[k].value==value) return 1;
        rows[k].value=value;
        if (!value) rows[k].handle=0;
    }
    bonds.subscriptions_dirty=1;
    bond_invert24(rows);
    write_stack_item(subscription_id(i),sizeof rows,rows);
    commit();
    return 1;
}
unsigned bond_change_subscription(unsigned i,unsigned handle,unsigned value)
{
    return apply_bond_change_subscription(i,handle,value);
}

void bond_prepare(void)
{
    bonds.task=EMPTY;
    bonds.capacity=0;
    bonds.records=NULL;
    bonds.records=pool_reserve(bond_limit*sizeof(BondRecord),0x42);
    if (bonds.records) {
        bonds.capacity=bond_limit;
        for (unsigned i=0;i<bonds.capacity;i++) {
            reset_record(i);
            bonds.records[i].remove=0;
        }
        bonds.peripheral.state=active_page ? 0 : 0x80;
    }
    bonds.selected=bonds.capacity;
    bond_settings.peripheral_mode=1;
    bonds.pending=NULL;
    bonds.peripheral.io=0;
    bonds.peripheral.oob=0;
    low_fill(bond_peripheral_oob,0,16);
    bonds.peripheral.distribution=0x77;
    bond_settings.central_mode=1;
    bonds.peripheral.auth=0;
    bonds.peripheral.passcode=0;
    bonds.central.auth=0;
    bonds.central.io=0;
    bonds.central.oob=0;
    low_fill(bond_central_oob,0,16);
    bonds.central.distribution=0x77;
    bonds.central.passcode=0;
    bonds.central.state=0;
    bond_settings.failure_action=5;
    bond_settings.key_size=16;
    bonds.subscriptions_dirty=0;
    bond_settings.retry=2;
    bond_settings.commit=1;
    bond_settings.refresh=1;
    bond_settings.option=1;
    bonds.peripheral_callbacks=NULL;
    bonds.central_callbacks=NULL;
    bonds.filter=0;
    bonds.remove_all=0;
}

void bond_erase_records(void)
{
    for (unsigned i=0;i<bonds.capacity;i++) {
        uint8_t blank[64];
        reset_record(i);
        bonds.records[i].remove=0;
        low_fill(blank,EMPTY,sizeof blank);
        write_stack_item(item(i,RECORD),16,blank);
        write_stack_item(item(i,LOCAL_KEY),28,blank);
        write_stack_item(item(i,PEER_KEY),28,blank);
        write_stack_item(item(i,IDENTITY),16,blank);
        write_stack_item(item(i,SIGNING),16,blank);
        write_stack_item(item(i,SIGN_COUNT),4,blank);
        write_stack_item(subscription_id(i),64,blank);
    }
    commit();
    bonds.selected=bonds.capacity;
}

static __attribute__((noinline)) unsigned role_parameter(unsigned field,bool central,void *out)
{
    BondRole *role=central ? &bonds.central : &bonds.peripheral;
    uint8_t value;
    switch (field) {
    case 0: value=central ? bond_settings.central_mode : bond_settings.peripheral_mode; break;
    case 1: value=(role->auth>>2)&1; break;
    case 2: value=role->io; break;
    case 3: value=role->oob; break;
    case 4: copy_bytes(out,central ? bond_central_oob : bond_peripheral_oob,16); return OK;
    case 5: value=role->auth&1; break;
    case 6: value=role->distribution; break;
    default: *(uint32_t *)out=role->passcode; return OK;
    }
    *(uint8_t *)out=value;
    return OK;
}

unsigned hid_parameter(unsigned id,void *out)
{
    unsigned field=(uint16_t)(id-0x400);
    if (field<16) return role_parameter(field&7,field>=8,out);
    uint8_t value;
    switch (field) {
    case 0x11: value=bonds.central.state; break;
    case 0x12: value=bond_settings.failure_action; break;
    case 0x13: value=bond_settings.key_size; break;
    case 0x14: value=bonds.filter; break;
    case 0x15: value=bond_count(); break;
    case 0x1e: value=bond_settings.option; break;
    case 0x1f: value=bonds.resolve; break;
    case 0x21: value=(bonds.peripheral.auth>>3)&1; break;
    case 0x22: value=(bonds.central.auth>>3)&1; break;
    default:
        if (id>66) return INVALID;
        *(uint16_t *)out=bond_gap_parameter(id);
        return OK;
    }
    *(uint8_t *)out=value;
    return OK;
}

void bond_process_removals(void)
{
    if (bond_links_active()) return;
    if (bonds.remove_all==1) {
        bond_remove_all();
        bonds.remove_all=0;
        for (unsigned i=0;i<bonds.capacity;i++) bonds.records[i].remove=0;
    } else {
        for (unsigned i=0;i<bonds.capacity;i++) {
            if (bonds.records[i].remove==1) {
                bond_remove_slot(i);
                bonds.records[i].remove=0;
            }
        }
    }
    bond_close_store();
    bond_reload();
}

unsigned bond_lookup(unsigned type,const uint8_t *address,uint8_t *resolved)
{
    if (type<2) {
        unsigned i=bond_find_address(address);
        if (i<bonds.capacity && resolved) copy_bytes(resolved,address,6);
        return i;
    }
    if (type>3) return bonds.capacity;
    for (unsigned i=0;i<bonds.capacity;i++) {
        if (type==2) {
            if (!equal_bytes(bonds.records[i].alternate,address,6)) continue;
        } else {
            uint8_t identity[16];
            if (read_stack_item(item(i,IDENTITY),sizeof identity,identity) ||
                ble_all_equal(identity,EMPTY,sizeof identity) ||
                bond_compare_identity(identity,address)) continue;
        }
        if (i<bonds.capacity && resolved) bond_read_address(i,resolved);
        return i;
    }
    return bonds.capacity;
}

static __attribute__((noinline)) void apply_bond_central_connected(unsigned handle)
{
    Peer *peer=find_peer(handle);
    if (!peer || bond_settings.central_mode==2) return;
    uint8_t address[6]={0};
    unsigned i=bond_lookup(peer->address_type,peer->address.octet,address);
    if (i<bonds.capacity)
        bond_restore_key(handle,i,bond_slot_flags(i),CENTRAL,1);
    else if (!bond_settings.central_mode) bond_reject(handle,5);
    else if (bond_settings.central_mode==1) bond_start_pairing(handle,peer->address_type,0);
}
void bond_central_connected(unsigned handle)
{
    apply_bond_central_connected(handle);
}

static __attribute__((noinline)) unsigned apply_bond_mark_changed(unsigned handle,unsigned enabled)
{
    unsigned status=NO_BOND;
    if (handle==ALL_LINKS) {
        for (unsigned i=0;i<bonds.capacity;i++)
            if (bond_flag_slot(i,enabled)) status=OK;
        if (enabled) visit_peers(bond_notify_peer);
    } else {
        Peer *peer=find_peer(handle);
        if (!peer) return NO_LINK;
        unsigned i=bond_lookup(peer->address_type,peer->address.octet,NULL);
        if (i<bonds.capacity) {
            bond_flag_slot(i,enabled);
            status=OK;
        }
        if (enabled) bond_notify_peer(peer);
    }
    return status;
}
unsigned bond_mark_changed(unsigned handle,unsigned enabled)
{
    return apply_bond_mark_changed(handle,enabled);
}

static __attribute__((noinline)) unsigned apply_bond_set_subscription(unsigned handle,unsigned attribute,unsigned value)
{
    if (handle==ALL_LINKS) {
        unsigned status=NO_BOND;
        for (unsigned i=0;i<bonds.capacity;i++)
            if (bond_change_subscription(i,attribute,value)) status=OK;
        return status;
    }
    Peer *peer=find_peer(handle);
    if (!peer) return NO_LINK;
    unsigned i=bond_lookup(peer->address_type,peer->address.octet,NULL);
    if (i>=bonds.capacity) return NO_BOND;
    bond_change_subscription(i,attribute,value);
    return OK;
}
unsigned bond_set_subscription(unsigned handle,unsigned attribute,unsigned value)
{
    return apply_bond_set_subscription(handle,attribute,value);
}

void bond_register_callbacks(const BondCallbacks *callbacks)
{
    bonds.peripheral_callbacks=callbacks;
    hid_advertising_param(0x18,bonds.task);
    bond_task_start(bonds.task);
}

unsigned hid_passcode_reply(unsigned handle,unsigned status,unsigned code)
{
    if (status) {
        bond_reject(handle,status);
        return OK;
    }
    unsigned result=supply_passkey(code%1000000,handle);
    if (result && result!=0xfe) bond_reject(handle,1);
    return result;
}

static __attribute__((noinline)) void apply_bond_request_security(unsigned handle)
{
    bond_settings.peripheral_mode|=0x80;
    request_link_security(handle,bonds.peripheral.auth);
}
void bond_request_security(unsigned handle)
{
    apply_bond_request_security(handle);
}

static void restore_signing(unsigned i,unsigned handle,unsigned flags)
{
    Signing signing;
    low_fill(&signing,0,sizeof signing);
    if (read_stack_item(item(i,SIGNING),16,signing.key) ||
        ble_all_equal(signing.key,EMPTY,16)) return;
    read_stack_item(item(i,SIGN_COUNT),4,&signing.counter);
    restore_signing_info(handle,flags&AUTHENTICATED,&signing);
}

static void restore_subscriptions(unsigned i,unsigned handle)
{
    BondSubscription rows[COUNT];
    if (read_stack_item(subscription_id(i),sizeof rows,rows)) return;
    bond_invert24(rows);
    for (unsigned k=0;k<COUNT;k++)
        if (rows[k].handle) bond_subscription(handle,rows[k].handle,rows[k].value);
}

static __attribute__((noinline)) unsigned apply_bond_link_up(unsigned type,const uint8_t *address,unsigned handle,unsigned role)
{
    uint8_t resolved[6]={0};
    unsigned i=bond_lookup(type,address,resolved);
    if (i<bonds.capacity) {
        unsigned flags=bond_slot_flags(i);
        unsigned mode=role==PERIPHERAL ? bond_settings.peripheral_mode : bond_settings.central_mode;
        bond_restore_key(handle,i,flags,role,mode==2);
        restore_signing(i,handle,flags);
        restore_subscriptions(i,handle);
        if (flags&SERVICE_CHANGED) bond_service_changed(handle,bonds.task);
    } else if (role==CENTRAL) {
        if (bond_settings.central_mode==2) {
            bond_start_pairing(handle,type,0);
            bond_state_event(handle,0,0);
        }
        return OK;
    }
    if (role==PERIPHERAL && bond_settings.peripheral_mode==2) bond_request_security(handle);
    return OK;
}
unsigned bond_link_up(unsigned type,const uint8_t *address,unsigned handle,unsigned role)
{
    return apply_bond_link_up(type,address,handle,role);
}

static __attribute__((noinline)) void apply_bond_initialize(unsigned task)
{
    bond_prepare();
    bonds.task=task;
    bond_reload();
}
void bond_initialize(unsigned task)
{
    apply_bond_initialize(task);
}

void bond_refresh_identities(void)
{
    clear_resolving_list();
    if (!bond_settings.refresh) return;
    for (unsigned i=0;i<bonds.capacity;i++) {
        Encryption key;
        if (!empty(&bonds.records[i]) &&
            !read_stack_item(item(i,LOCAL_KEY),sizeof key,&key) &&
            key.marker==EMPTY) add_identity(i);
    }
}

enum { BAD_VALUE=0x18, DEFERRED=0x16, UNSUPPORTED=0x1b };
extern unsigned bond_link_for_address(const uint8_t *);
extern unsigned bond_enable_resolver(unsigned);
extern uint16_t bond_packet_size;

static unsigned set_role_parameter(unsigned field,unsigned size,const uint8_t *data)
{
    bool central=field>=8;
    BondRole *role=central ? &bonds.central : &bonds.peripheral;
    field&=7;
    if (field==4) {
        if (size!=16) return BAD_VALUE;
        copy_bytes(central ? bond_central_oob : bond_peripheral_oob,data,16);
        return OK;
    }
    if (field==7) {
        if (size!=4) return BAD_VALUE;
        uint32_t code=*(const uint32_t *)data;
        if (code>=1000000) return BAD_VALUE;
        role->passcode=code;
        return OK;
    }
    if (size!=1) return BAD_VALUE;
    uint8_t value=*data;
    switch (field) {
    case 0:
        if (value>2) return BAD_VALUE;
        if (central) bond_settings.central_mode=value;
        else bond_settings.peripheral_mode=value;
        break;
    case 1: case 5: {
        if (value>1) return BAD_VALUE;
        unsigned mask=field==1 ? 4 : 1;
        if (value) role->auth|=mask;
        else role->auth&=~mask;
        break;
    }
    case 2:
        if (value>4) return BAD_VALUE;
        role->io=value;
        break;
    case 3:
        if (value>1) return BAD_VALUE;
        role->oob=value;
        break;
    case 6: role->distribution=value; break;
    }
    return OK;
}

static unsigned set_identity_marker(bool enable,unsigned size,const uint8_t *data)
{
    if (size==1) {
        if (enable) bonds.deferred_flags|=2;
        else bonds.deferred_flags&=~2;
        return OK;
    }
    if (size!=7) return BAD_VALUE;
    uint8_t address[6];
    copy_bytes(address,data+1,6);
    unsigned i=bond_lookup(*data,address,NULL);
    if (i>=bonds.capacity) {
        if (!bonds.peripheral.state) return INVALID;
        if (enable) {
            bonds.deferred_flags|=1;
            copy_bytes(bonds.deferred,data,7);
        } else bonds.deferred_flags&=~1;
        return OK;
    }
    unsigned id=item(i,LOCAL_KEY);
    Encryption key;
    unsigned status=INVALID;
    if (!read_stack_item(id,sizeof key,&key)) {
        key.marker=enable ? 1 : EMPTY;
        write_stack_item(id,sizeof key,&key);
        commit();
        status=OK;
    }
    bond_refresh_identities();
    return status;
}

static void reset_identity_markers(void)
{
    bond_settings.refresh=1;
    for (unsigned i=0;i<bonds.capacity;i++) {
        Encryption key;
        unsigned id=item(i,LOCAL_KEY);
        if (!read_stack_item(id,sizeof key,&key) && key.marker!=EMPTY) {
            key.marker=EMPTY;
            write_stack_item(id,sizeof key,&key);
            commit();
        }
    }
    bond_refresh_identities();
}

static void replace_key_material(const uint8_t *data)
{
    unsigned i=bond_lookup(data[1],data+2,NULL);
    if (i>=bonds.capacity) return;
    unsigned id=item(i,data[0]==CENTRAL ? PEER_KEY : LOCAL_KEY);
    Encryption key;
    if (!read_stack_item(id,sizeof key,&key)) {
        /* Preserve the existing marker byte. */
        copy_bytes(&key,data+8,offsetof(Encryption,marker));
        write_stack_item(id,sizeof key,&key);
        commit();
    }
}

unsigned hid_set_bond(unsigned id,unsigned size,const void *input)
{
    const uint8_t *data=input;
    unsigned field=(uint16_t)(id-0x400);
    if (field<16) return set_role_parameter(field,size,data);
    switch (field) {
    case 0x10:
        if (size) return BAD_VALUE;
        if (bond_links_active()) bonds.remove_all=1;
        else {
            bond_remove_all();
            bond_close_store();
            bond_reload();
        }
        break;
    case 0x11:
        if (size!=1 || *data>1) return BAD_VALUE;
        bonds.central.state=*data;
        break;
    case 0x12:
        if (size!=1 || *data>9) return BAD_VALUE;
        bond_settings.failure_action=*data;
        break;
    case 0x13:
        if (size!=1 || *data<7 || *data>16) return BAD_VALUE;
        bond_settings.key_size=*data;
        break;
    case 0x14: case 0x1f: {
        if (size!=1) return BAD_VALUE;
        uint8_t *target=field==0x14 ? &bonds.filter : &bonds.resolve;
        bool reload=!*target && *data==1;
        *target=*data;
        if (reload) bond_reload();
        if (field==0x1f) bond_enable_resolver(bonds.resolve);
        break;
    }
    case 0x16:
        if (size!=1 || *data>3) return BAD_VALUE;
        bond_settings.retry=*data;
        break;
    case 0x17: {
        if (size!=7) return BAD_VALUE;
        uint8_t address[6], resolved[6];
        copy_bytes(address,data+1,6);
        unsigned i=bond_lookup(*data,address,resolved);
        if (i>=bonds.capacity) return INVALID;
        if (bond_link_for_address(resolved)) {
            bonds.records[i].remove=1;
            return DEFERRED;
        }
        bond_remove_slot(i);
        bond_close_store();
        bond_reload();
        break;
    }
    case 0x18:
        if (size!=1) return BAD_VALUE;
        bond_settings.commit=*data;
        break;
    case 0x19: commit_stack_page(1); break;
    case 0x1a: case 0x1b: return set_identity_marker(id==0x41a,size,data);
    case 0x1c:
        bond_settings.refresh=0;
        bond_refresh_identities();
        break;
    case 0x1d: reset_identity_markers(); break;
    case 0x1e:
        if (size!=1) return BAD_VALUE;
        bond_settings.option=*data;
        break;
    case 0x20:
        if (size==36) replace_key_material(data);
        /* Stock reports 0x18 even after a successful update. */
        return BAD_VALUE;
    case 0x21: case 0x22:
        if (bond_packet_size<69) return UNSUPPORTED;
        if (size!=1 || *data>1) return BAD_VALUE;
        if (*data) {
            if (!bonds.secure_context) return NO_BOND;
            if (field==0x21) bonds.peripheral.auth|=8;
            else bonds.central.auth|=8;
        } else {
            /* Both zero-value branches converge on the peripheral byte. */
            bonds.peripheral.auth&=~8u;
        }
        break;
    default:
        if (id>66 || size!=2) return INVALID;
        return hid_advertising_param(id,*(const uint16_t *)input);
    }
    return OK;
}

/* GAP task message layouts vary by event. The following packed fields are
 * read explicitly where structures overlap or carry unaligned halfwords. */
static inline unsigned half(const uint8_t *p)
{
    return p[0] | (unsigned)p[1]<<8;
}

extern void (*pool_error)(unsigned,unsigned);
extern unsigned post_task_bits(unsigned,unsigned);
extern void *take_task_message(unsigned);
extern unsigned release_task_message(void *);
extern void release_att(void *,unsigned);
extern void bond_reset_selection(void);
extern const uint8_t bond_ccc_uuid[2];
extern uint16_t bond_service_handle;
#include "att_record.h"
extern Attr *bond_first_attribute(unsigned,unsigned,const uint8_t *,unsigned,uint16_t *);
extern Attr *bond_next_attribute(const Attr *,unsigned,unsigned,uint16_t *);
extern unsigned bond_read_attribute(unsigned,Attr *,unsigned,uint8_t *,uint16_t *,unsigned,unsigned,unsigned);

static unsigned pairing_complete(BondUpdate *event)
{
    bool failed=false;
    if (!event->status && (event->auth&1) && !bonds.pending) {
        BondRecord record;
        low_fill(&record,0,sizeof record);
        const uint8_t *address;
        if (event->identity) {
            record.address_type=event->identity[22];
            address=event->identity+16;
        } else {
            Peer *peer=find_peer(event->handle);
            if (!peer) return 1;
            record.address_type=peer->address_type;
            address=peer->address.octet;
        }
        copy_bytes(record.address,address,6);
        record.flags|=(event->auth>>2)&1;
        if (bond_count()==bonds.capacity) {
            if (bond_settings.option) bond_erase_records();
            if (pool_error) pool_error(8,1);
        }
        bond_count();
        if (!bond_store_step(&record,event)) {
            post_task_bits(bonds.task,2);
            return 0;
        }
        failed=true;
    }
    bond_state_event(event->handle,1,event->status);
    if (failed) bond_state_event(event->handle,3,NO_BOND);
    return 1;
}

static void pairing_request(uint8_t *message,unsigned handle)
{
    if (bonds.central.state) {
        bond_reject(handle,bond_settings.failure_action);
        return;
    }
    if (!bond_settings.peripheral_mode) {
        bond_reject(handle,5);
        return;
    }
    Peer *peer=find_peer(handle);
    if (!peer) return;
    uint8_t address[6];
    if ((message[10]&1) && peer->address_type>=2 && !(half(message+12)&0x200) &&
        bond_lookup(peer->address_type,peer->address.octet,address)==bonds.capacity) {
        bond_reject(handle,3);
        return;
    }
    bond_start_pairing(handle,peer->address_type,message+8);
    bond_state_event(handle,0,0);
}

/* Return zero only when an asynchronous storage operation owns the event. */
static __attribute__((noinline)) unsigned apply_bond_gap_event(uint8_t *message)
{
    unsigned handle=half(message+4);
    switch (message[2]) {
    case 6:
        bond_process_removals();
        bond_settings.peripheral_mode&=0x7f;
        break;
    case 9: {
        unsigned i=bond_lookup(message[3],message+4,NULL);
        if (i<bonds.capacity) {
            write_stack_item(item(i,SIGN_COUNT),4,message+12);
            commit();
        }
        break;
    }
    case 10: return pairing_complete((BondUpdate *)message);
    case 11: case 26: {
        handle=half(message+10);
        Peer *peer=find_peer(handle);
        if (!peer) break;
        bool central=peer->role==CENTRAL;
        const BondCallbacks *cb=central ? bonds.central_callbacks : bonds.peripheral_callbacks;
        if (message[2]==26) {
            if (cb && cb->exchange)
                cb->exchange(message+3,handle,message+12,message+28);
        } else if (cb && cb->passcode) {
            cb->passcode(message+3,handle,message[12],message[13]);
        } else {
            unsigned code=central ? bonds.central.passcode : bonds.peripheral.passcode;
            if (supply_passkey(code,handle)) bond_reject(handle,1);
        }
        break;
    }
    case 12: bond_central_connected(handle); break;
    case 14:
        if (message[1]==6) {
            Peer *peer=find_peer(handle);
            if (peer) {
                switch (bond_settings.retry) {
                case 1: bond_start_pairing(handle,peer->address_type,0); break;
                case 2: case 3:
                    if (bond_settings.retry==3) hid_set_bond(0x410,0,NULL);
                    disconnect_gap_link(peer->task,handle,5);
                    break;
                }
            }
        }
        bond_state_event(handle,2,message[1]);
        break;
    case 15: pairing_request(message,handle); break;
    }
    return 1;
}
unsigned bond_gap_event(uint8_t *message)
{
    return apply_bond_gap_event(message);
}

static __attribute__((noinline)) void bond_message(void)
{
    uint8_t *message=take_task_message(bonds.task);
    if (!message) return;
    switch (message[0]) {
    case 0xd0:
        if (!bond_gap_event(message)) return;
        break;
    case 0xb0:
        if (message[4]==0x1e) bond_mark_changed(half(message+2),0);
        release_att(message+8,message[4]);
        break;
    case 0xb1:
        if (!message[4]) {
            bonds.subscriptions_dirty=0;
            bond_set_subscription(half(message+2),half(message+6),half(message+8));
            if (bonds.subscriptions_dirty) {
                bonds.subscriptions_dirty=0;
                commit();
            }
        }
        break;
    }
    release_task_message(message);
}

static void collect_subscriptions(void)
{
    unsigned handle=bonds.pending->handle;
    if (!bonds.cursor)
        bonds.cursor=bond_first_attribute(1,0xffff,bond_ccc_uuid,2,&bond_service_handle);
    if (bonds.cursor) {
        uint16_t value;
        uint16_t length;
        if (!bond_read_attribute(handle,bonds.cursor,bond_service_handle,(uint8_t *)&value,&length,0,2,255)
            && value)
            bond_set_subscription(handle,bonds.cursor->handle,value);
        bonds.cursor=bond_next_attribute(bonds.cursor,0xffff,bond_service_handle,0);
        if (bonds.cursor) {
            post_task_bits(bonds.task,1);
            return;
        }
    }
    bond_state_event(bonds.pending->handle,1,0);
    bond_state_event(bonds.pending->handle,3,0);
    commit();
    bond_reset_selection();
}

unsigned bond_task(unsigned task,unsigned events)
{
    (void)task;
    if (events&0x8000) {
        bond_message();
        return events^0x8000;
    }
    if (events&2) {
        post_task_bits(bonds.task,bond_store_step(NULL,NULL) ? 1 : 2);
        return events^2;
    }
    if (events&1) {
        collect_subscriptions();
        return (uint16_t)(events^1);
    }
    return (events&4) ? events^4 : 0;
}

typedef struct {
    const RoleCallbacks *callbacks;
    uint8_t forward_to, reuse, channels, reserved5f, target[6], type, initiating;
    uint8_t mode, policy, scan, forward;
    uint16_t maximum, minimum;
    uint8_t rx_phy, tx_phy, advertise, task, address[6], roles, reserved7b;
    uint32_t counter, state;
} RoleState;
_Static_assert(offsetof(RoleState,task)==27 && offsetof(RoleState,state)==40,"role state");
extern RoleState role_state;
extern uint8_t role_identity[16], role_previous_identity[16], role_previous_signing[16], role_signing[16];
extern unsigned role_advertise(unsigned,const void *), role_scan_response(unsigned,const void *), role_update_scan(unsigned,const void *);

static inline void set_link_state(unsigned state)
{
    role_state.state=(role_state.state&~15u)|state;
}

/* Each nibble stores one state machine. A high-byte tag distinguishes
 * scan and secondary events delivered through the same callback. */
void role_gap_event(uint8_t *message)
{
    unsigned status=message[1],event=message[2],tag=0;
    switch (event) {
    case 0:
        if (!status) {
            if (!equal_bytes(role_identity,role_previous_identity,16) ||
                !equal_bytes(role_signing,role_previous_signing,16)) {
                write_stack_item(2,16,role_identity);
                write_stack_item(3,16,role_signing);
                commit();
            }
            copy_bytes(role_state.address,message+3,6);
            role_state.state=1;
            post_task_bits(role_state.task,1);
        } else role_state.state=6;
        break;
    case 2:
        if (!status) {
            if (message[3]==2) {
                role_state.state=(role_state.state&~0xf0u)|0x20;
                message[1]=role_update_scan(0,0);
            } else if (message[3]==1) message[1]=role_scan_response(0,0);
            else message[1]=role_advertise(0,0);
            return;
        }
        if (message[3]==2) return;
        set_link_state(6);
        break;
    case 3:
        if (status) set_link_state(6);
        else {
            if (role_state.advertise&0x80) {
                role_state.advertise&=0x7f;
                post_task_bits(role_state.task,2);
            }
            if ((role_state.state&15)==2) return;
            set_link_state((role_state.state&15)==4 ? 5 : 2);
        }
        break;
    case 4:
        if (status) set_link_state(6);
        else {
            role_state.initiating=0;
            set_link_state((role_state.state&15)==5 ? 4 : 3);
        }
        break;
    case 5:
        if (!status) {
            set_link_state(4);
            bond_link_up(message[3],message+4,half(message+10),PERIPHERAL);
            role_state.initiating=0;
        } else if (status==0x31) {
            role_state.initiating=0;
            set_link_state(3);
        } else set_link_state(6);
        break;
    case 6:
        bond_gap_event(message);
        set_link_state((role_state.state&15)==5 ? 2 : 3);
        break;
    case 19: case 20:
        role_state.state=(role_state.state&~0xf0u)|(status ? 0x30 : event==19 ? 0x10 : 0x20);
        if (!status && event==19 && (role_state.scan&0x80)) {
            role_state.scan&=0x7f;
            post_task_bits(role_state.task,4);
        }
        tag=0x1000000;
        break;
    case 27: case 28:
        role_state.state=(role_state.state&~0xf00u)|(status ? 0x300 : event==27 ? 0x100 : 0x200);
        tag=0x2000000;
        break;
    default: return;
    }
    if (role_state.callbacks && role_state.callbacks->state)
        role_state.callbacks->state(role_state.state|tag,message);
}

void role_message(uint8_t *message)
{
    if (message[0]==0xd0) role_gap_event(message);
    else if (message[0]==0x91 && message[1]==0x0e && half(message+4)==0x1405) {
        const uint8_t *reply=*(const uint8_t **)(message+8);
        int rssi=(int8_t)reply[3];
        if (rssi!=0x7f && role_state.callbacks && role_state.callbacks->rssi)
            role_state.callbacks->rssi(half(reply+1),rssi);
    }
}

extern uint8_t role_link_capacity, role_owner, role_second_owner;
extern unsigned message_send(unsigned,void *), role_link_count(void);
extern unsigned register_event_task(unsigned (*)(unsigned,unsigned));
extern unsigned role_start_advertising(unsigned,const void *);
extern unsigned role_enable_primary(unsigned), role_enable_secondary(unsigned);
extern void role_stop_advertising(unsigned), role_stop_primary(void), role_stop_secondary(unsigned,const void *);
extern unsigned role_configure_phy(unsigned,unsigned,unsigned);
extern void role_read_advertising(void *), role_read_response(void *), role_read_scan(void *);
extern void role_initialize_links(unsigned);
extern unsigned role_initialize_gap(unsigned,unsigned,unsigned,void *,void *,uint32_t *);
extern void role_apply_connection(unsigned,const uint16_t *,unsigned);

/* Shared tasks process common GAP events locally before forwarding the
 * same message. A message can only have one final owner. */
static void route_role_message(uint8_t *msg)
{
    bool local=true, relay=false;
    unsigned handle=0;
    bool by_handle=false;
    if (role_state.forward) {
        if (msg[0]==0xd0) {
            switch (msg[2]) {
            case 0: case 8: relay=true; break;
            case 5: relay=msg[12]==CENTRAL; local=!relay; break;
            case 6: relay=msg[7]==CENTRAL; local=!relay; break;
            case 7: handle=half(msg+4); by_handle=true; break;
            }
        } else if (msg[0]==0x91 && msg[1]==14 && half(msg+4)==0x1405) {
            handle=half(*(const uint8_t **)(msg+8)+1);
            by_handle=true;
        } else relay=msg[0]!=0xa2;
        if (by_handle) {
            Peer *p=find_peer(handle);
            relay=p && p->role==CENTRAL;
            local=p && !relay;
        }
    }
    if (local) role_message(msg);
    if (relay) message_send(role_state.forward_to,msg);
    else release_task_message(msg);
}

static void role_error(void)
{
    if (role_state.callbacks && role_state.callbacks->state)
        role_state.callbacks->state(role_state.state,NULL);
}

unsigned role_task(unsigned task,unsigned events)
{
    (void)task;
    if (events&0x8000) {
        uint8_t *msg=take_task_message(role_state.task);
        if (msg) route_role_message(msg);
        return events^0x8000;
    }
    if (events&0x4000) {
        write_stack_item(4,4,&role_state.counter);
        commit();
        return events^0x4000;
    }
    if (events&1) {
        if (role_state.initiating) {
            struct { uint8_t mode,type,target[6],channels,policy; } request={0};
            if (role_link_count()<(role_link_capacity&3)) {
                request.mode=role_state.mode;
                request.type=role_state.type;
                copy_bytes(request.target,role_state.target,6);
            } else {
                /* Only this fallback leaves the seven address bytes
                 * unspecified on the original stack. Use zeros here.
                 * Downstream address selection can therefore differ. */
                request.mode=3;
            }
            request.channels=role_state.channels;
            request.policy=role_state.policy;
            if (role_start_advertising(role_state.task,&request)) {
                set_link_state(6);
                role_error();
            }
        }
        return events^1;
    }
    if (events&2) {
        if ((role_state.advertise&1) && role_enable_primary(role_state.task)) {
            role_state.state&=~0xf0u;
            role_error();
        }
        return events^2;
    }
    if (events&4) {
        if (role_state.scan && role_enable_secondary(role_state.task)) {
            role_state.state&=~0xf00u;
            role_error();
        }
        return events^4;
    }
    return 0;
}

unsigned request_connection_update(unsigned handle,unsigned low,unsigned high,
                                   unsigned latency,unsigned timeout,unsigned mode)
{
    Peer *p=find_peer(handle);
    if (!p) return NO_LINK;
    if (p->interval>=low && p->interval<=high && p->latency==latency && p->timeout==timeout)
        return BAD_VALUE;
    uint16_t update[]={low,high,latency,timeout};
    role_apply_connection(handle,update,mode);
    return OK;
}

static __attribute__((noinline)) unsigned apply_hid_start_role(unsigned owner,const BondCallbacks *bond_hooks,const RoleCallbacks *callbacks)
{
    role_owner=owner;
    if (bond_hooks) bond_register_callbacks(bond_hooks);
    if (role_state.state) return 0x11;
    if (callbacks) role_state.callbacks=callbacks;
    return role_initialize_gap(role_state.task,role_state.roles,role_state.reuse,
                               role_identity,role_signing,&role_state.counter);
}
unsigned hid_start_role(unsigned owner,const BondCallbacks *bond_hooks,const RoleCallbacks *callbacks)
{
    return apply_hid_start_role(owner,bond_hooks,callbacks);
}

unsigned role_register(void)
{
    if (!(role_link_capacity&3) || role_state.task!=EMPTY) return BAD_VALUE;
    unsigned id=register_event_task(role_task);
    role_state.task=id;
    if (id==EMPTY) return BAD_VALUE;
    role_state.callbacks=NULL;
    role_state.state=0;
    role_state.roles=PERIPHERAL;
    role_initialize_links(id);
    low_fill(role_identity,0,16);
    low_fill(role_signing,0,16);
    role_state.counter=0;
    role_state.mode=0;
    role_state.type=0;
    role_state.channels=7;
    role_state.policy=0;
    read_stack_item(2,16,role_identity);
    read_stack_item(3,16,role_signing);
    copy_bytes(role_previous_identity,role_identity,16);
    copy_bytes(role_previous_signing,role_signing,16);
    read_stack_item(4,4,&role_state.counter);
    return OK;
}

void role_defaults(void)
{
    role_state.task=EMPTY;
    role_owner=EMPTY;
    role_second_owner=EMPTY;
    role_state.roles=0;
    role_state.initiating=1;
    role_state.counter=0;
    role_state.minimum=6;
    role_state.maximum=3200;
    role_state.forward_to=EMPTY;
    role_state.reuse=0;
    role_state.forward=0;
    role_state.tx_phy=7;
    role_state.rx_phy=7;
    low_fill(role_state.target,0,6);
}

static __attribute__((noinline)) unsigned basic_role(unsigned id,uint8_t *out)
{
    uint8_t value;
    switch (id) {
    case 0: value=role_state.roles; break;
    case 1: copy_bytes(out,role_identity,16); return OK;
    case 2: copy_bytes(out,role_signing,16); return OK;
    case 3: *(uint32_t *)out=role_state.counter; return OK;
    case 4: copy_bytes(out,role_state.address,6); return OK;
    case 5: value=role_state.initiating; break;
    case 6: role_read_advertising(out); return OK;
    case 7: role_read_response(out); return OK;
    case 8: value=role_state.mode; break;
    case 9: value=role_state.type; break;
    case 10: copy_bytes(out,role_state.target,6); return OK;
    case 11: value=role_state.channels; break;
    case 12: value=role_state.policy; break;
    case 13: value=role_state.state; break;
    case 14: value=role_state.reuse; break;
    default: return INVALID;
    }
    *out=value;
    return OK;
}

unsigned hid_get_role(unsigned id,uint8_t *out)
{
    unsigned field=(uint16_t)(id-0x300);
    if (field<15) return basic_role(field,out);
    uint8_t value;
    switch (field) {
    case 17: *(uint16_t *)out=role_state.minimum; return OK;
    case 18: *(uint16_t *)out=role_state.maximum; return OK;
    case 19: value=role_state.tx_phy; break;
    case 20: value=role_state.rx_phy; break;
    case 21: role_read_scan(out); return OK;
    case 22: value=role_state.advertise&0x7f; break;
    case 23: value=role_state.scan; break;
    default:
        if (id>66) return INVALID;
        *(uint16_t *)out=bond_gap_parameter(id);
        return OK;
    }
    *out=value;
    return OK;
}

static __attribute__((noinline)) unsigned change_scan(unsigned field,unsigned size,const uint8_t *input)
{
    const uint8_t *data=input;
    unsigned state=role_state.state&15;
    switch (field) {
    case 21: {
        if (size!=1) return BAD_VALUE;
        bool was_on=role_state.advertise&1;
        role_state.advertise=*data;
        if (was_on && !(*data&1)) role_stop_primary();
        if (!was_on && (*data&1)) {
            if (!(state&14)) role_state.advertise|=0x80;
            else post_task_bits(role_state.task,2);
        }
        break;
    }
    case 22: {
        if (size!=1) return BAD_VALUE;
        bool was_on=role_state.scan!=0;
        role_state.scan=*data;
        if (was_on && !*data) role_stop_secondary(1,input);
        if (!was_on && *data) {
            if (!(role_state.state&0xf0)) role_state.scan|=0x80;
            else post_task_bits(role_state.task,4);
        }
        break;
    }
    }
    return OK;
}

unsigned hid_set_role(unsigned id,unsigned size,const void *input)
{
    const uint8_t *data=input;
    unsigned field=(uint16_t)(id-0x301);
    unsigned state=role_state.state&15;
    switch (field) {
    case 0: case 1:
        if (size!=16) return BAD_VALUE;
        copy_bytes(field ? role_signing : role_identity,data,16);
        break;
    case 2:
        if (size!=4) return BAD_VALUE;
        role_state.counter=*(const uint32_t *)data;
        break;
    case 4: {
        if (size!=1) return BAD_VALUE;
        uint8_t previous=role_state.initiating;
        role_state.initiating=*data;
        if (previous && !*data && (state==2 || state==5))
            role_stop_advertising(role_state.task);
        else if (!previous && *data && (role_state.state==1 || state==3 || state==4))
            post_task_bits(role_state.task,1);
        break;
    }
    case 5: case 6: case 20:
        if (size>460 || !data) return BAD_VALUE;
        if (field==5) return role_advertise(size,data);
        if (field==6) return role_scan_response(size,data);
        return role_update_scan(size,data);
    case 7:
        if (size!=1 || *data>10) return BAD_VALUE;
        role_state.mode=*data;
        break;
    case 8:
        if (size!=1 || *data>3) return BAD_VALUE;
        role_state.type=*data;
        break;
    case 9:
        if (size!=6) return BAD_VALUE;
        copy_bytes(role_state.target,data,6);
        break;
    case 10:
        if (size!=1 || *data>7) return BAD_VALUE;
        role_state.channels=*data;
        break;
    case 11:
        if (size!=1 || *data>3) return BAD_VALUE;
        role_state.policy=*data;
        break;
    case 13:
        if (size!=1) return BAD_VALUE;
        role_state.reuse=*data;
        break;
    case 16: case 17: {
        if (size!=2) return BAD_VALUE;
        uint16_t interval=half(data);
        if (interval<6 || interval>3200) return BAD_VALUE;
        if (field==16) role_state.minimum=interval;
        else role_state.maximum=interval;
        break;
    }
    case 18: case 19:
        if (field==18) role_state.tx_phy=*data;
        else role_state.rx_phy=*data;
        role_configure_phy(0,role_state.tx_phy,role_state.rx_phy);
        break;
    case 21: case 22: return change_scan(field,size,data);
    default:
        if (id>66 || size!=2) return INVALID;
        return hid_advertising_param(id,half(data));
    }
    return OK;
}
