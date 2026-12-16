/* GAP central and observer roles. Legacy and extended advertisements use
 * related but distinct matching rules. All RSSI fields are signed octets. */
#include "role_callbacks.h"
#include "radio_abi.h"

typedef struct { Byte kind, type; Address address; } Sender;
typedef struct { Sender sender; Byte length, data[31]; int8_t rssi; } Legacy;
typedef struct { Sender sender; Byte type; Address target; int8_t rssi; } Directed;
typedef struct {
    Sender sender;
    Byte primary_phy, secondary_phy, sid;
    int8_t power,rssi;
    uint16_t interval;
    Byte target_type;
    Address target;
    Byte length;
    Byte *data;
} Extended;
typedef struct { Byte header[3], count; void *reports; } Batch;
typedef struct { Byte header[8]; Byte *result; } Command;
typedef struct { Byte length, data[]; } SavedPayload;
typedef struct { Sender sender; SavedPayload *data, *response; } Cached;
typedef struct { Byte task, filter; } Scan;
typedef struct { Byte task, reserved[2], type; Address address; } Connection;
typedef struct { Byte event, status, opcode; } Header;
typedef struct {
    Header header;
    Byte status;
    uint16_t handle;
    Byte sid, type;
    Address address;
    Byte phy;
    uint16_t interval;
    Byte accuracy;
} Sync;
typedef struct {
    Header header;
    Byte pad;
    uint16_t handle;
    int8_t power, rssi;
    Byte cte, status, length;
    Byte *data;
    Byte payload[];
} Periodic;
typedef union {
    struct { Byte header[2], result, status; uint16_t handle, interval, latency, timeout; };
    struct { uint16_t header, handle; Byte id, opcode; uint16_t length, min, max, latency, timeout; } signal;
} LinkMessage;
typedef struct {
    unsigned (*cancel)(unsigned,unsigned,unsigned);
    unsigned (*event)(unsigned,LinkMessage *);
} Central;
typedef struct {
    unsigned (*command)(unsigned,const Command *);
    void (*legacy)(const Batch *);
    void (*directed)(const Batch *);
    void (*extended)(const Batch *);
    void (*periodic)(const Periodic *);
} Observer;
typedef struct {
    Central central;
    Byte capacity;
    Scan *scan;
    Cached *cache;
} ObserverState;
_Static_assert(sizeof(Sender)==8 && sizeof(Legacy)==41 && sizeof(Directed)==16 &&
               sizeof(Extended)==28 && offsetof(Extended,length)==23 &&
               sizeof(Periodic)==16 && sizeof(Sync)==20 && sizeof(ObserverState)==20,
               "observer ABI");

extern ObserverState gap_observer;
extern Observer observer_callbacks;
extern Byte sync_task, gap_roles, le_task, gap_app_task;
extern Connection *gap_connection_request;
extern uint16_t gap_parameters[68];
extern void *message_alloc(unsigned), *pool_reserve(unsigned,unsigned);
extern void pool_release(void *), copy_bytes(void *,const void *,unsigned), fill_bytes(void *,unsigned,unsigned);
extern unsigned message_send(unsigned,void *), controller_scan_enable(unsigned);
extern unsigned clear_task_bits(unsigned,unsigned), post_delayed_bits(unsigned,unsigned,unsigned);
extern unsigned peer_intervals_valid(unsigned,unsigned,unsigned,unsigned);
extern void send_signal_response(unsigned,unsigned,const uint16_t *), prepare_peer_intervals(unsigned);
extern unsigned update_peer_intervals(unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,unsigned);
extern void post_gap_parameters(unsigned,unsigned,unsigned,unsigned,unsigned);
extern void post_connection_established(unsigned,unsigned,unsigned,const Address *,unsigned,unsigned,
                                        unsigned,unsigned,unsigned,unsigned);
extern unsigned cancel_le_create(void);
extern void notify_phy(unsigned,const LinkMessage *), release_gap_pending(void);
extern void register_initiator(Central *), register_observer(Observer *);
extern unsigned random_address_type(unsigned,const Address *);
extern int equal_bytes(const void *,const void *,unsigned);
extern const Byte *find_ad_field(unsigned,uint16_t *,unsigned,const Byte *);

enum { EVENT=0xd0, EMPTY=255, DIRECTED=1, RESPONSE=4, EXT_RESPONSE=11,
       NO_MEMORY=0x13, NEW_ENTRY=0x471f, REPLACEMENT=0x471e, CACHE=0x471b };

static __attribute__((noinline)) void respond_to_signal(LinkMessage *msg)
{
    if (msg->signal.opcode!=0x12) return;
    unsigned handle=msg->signal.handle;
    unsigned low=msg->signal.min, high=msg->signal.max;
    unsigned latency=msg->signal.latency, timeout=msg->signal.timeout;
    uint16_t reject=!peer_intervals_valid(low,high,latency,timeout) || gap_parameters[23]!=0;
    send_signal_response(handle,msg->signal.id,&reject);
    if (reject) return;
    uint16_t floor,ceiling;
    hid_get_role(0x311,(uint8_t *)&floor);
    hid_get_role(0x312,(uint8_t *)&ceiling);
    if (low<floor) low=floor;
    if (high>ceiling) high=ceiling;
    if (high<low) high=low;
    /* Controller consumes the clamped request in place. */
    msg->signal.min=low;
    msg->signal.max=high;
    prepare_peer_intervals(handle);
    update_peer_intervals(handle,low,high,latency,timeout,0,0);
}

unsigned initiator_event(unsigned opcode,LinkMessage *msg)
{
    switch (opcode) {
    case 3:
        post_gap_parameters(msg->status,msg->handle,msg->interval,msg->latency,msg->timeout);
        break;
    case 12: notify_phy(gap_app_task,msg); break;
    case 0x200d:
        if (msg->result && gap_connection_request) {
            Connection *request=gap_connection_request;
            post_connection_established(msg->result,request->task,request->type,&request->address,
                                        0,0,0,0,0,0);
            release_gap_pending();
        }
        break;
    case 0x200e: case 0x2019: break;
    case 0x2013:
        if (msg->result) post_gap_parameters(msg->result,0,0,0,0);
        break;
    case 0xffff: respond_to_signal(msg); break;
    default: return 0;
    }
    return 1;
}

static void *new_sync_message(const void *event,unsigned size,unsigned opcode)
{
    if (!event || sync_task==EMPTY) return NULL;
    Header *header=message_alloc(size);
    if (header) *header=(Header){EVENT,0,opcode};
    return header;
}

void periodic_report(const Periodic *report)
{
    if (!report) return;
    Periodic *msg=new_sync_message(report,sizeof *msg+report->length,22);
    if (!msg) return;
    msg->handle=report->handle;
    msg->power=report->power;
    msg->rssi=report->rssi;
    msg->cte=report->cte;
    msg->status=report->status;
    msg->length=report->length;
    msg->data=report->length ? msg->payload : NULL;
    if (report->length) copy_bytes(msg->data,report->data,report->length);
    message_send(sync_task,msg);
}

unsigned cancel_initiation(unsigned task,unsigned handle,unsigned reason)
{
    (void)reason;
    if (!gap_connection_request || (handle!=0xfffe && handle!=0xffff)) return 0x12;
    if (handle==0xfffe && task!=gap_connection_request->task) return 3;
    return cancel_le_create();
}

static Cached *match(const Sender *sender,int extended)
{
    if (!gap_observer.cache) return NULL;
    for (unsigned i=0;i<gap_observer.capacity;i++) {
        Cached *entry=&gap_observer.cache[i];
        if (extended ? entry->sender.kind!=sender->kind : entry->sender.kind==EMPTY) continue;
        if (entry->sender.type==sender->type &&
            equal_bytes(&entry->sender.address,&sender->address,sizeof(Address))) return entry;
    }
    return NULL;
}

static void remember(SavedPayload **slot,const Byte *data,unsigned length,unsigned owner)
{
    SavedPayload *saved=pool_reserve(length+1,owner);
    if (!saved) return;
    *slot=saved;
    saved->length=length;
    copy_bytes(saved->data,data,length);
}

static int insert(const Sender *sender,const Byte *data,unsigned length)
{
    for (unsigned i=0;i<gap_observer.capacity;i++) {
        Cached *entry=&gap_observer.cache[i];
        if (entry->sender.kind!=EMPTY) continue;
        copy_bytes(&entry->sender,sender,sizeof(Sender));
        /* Insertion puts only legacy scan responses in the second slot.
         * Replacement recognizes both response encodings. */
        remember(sender->kind==RESPONSE ? &entry->response : &entry->data,data,length,NEW_ENTRY);
        return 1;
    }
    return 0;
}

static int duplicate(SavedPayload *saved,const Byte *data,unsigned length)
{
    return saved && saved->length==length && equal_bytes(saved->data,data,length)==1;
}

unsigned accept_legacy_report(Legacy *report)
{
    Sender *sender=&report->sender;
    unsigned kind=sender->kind;
    uint16_t size;
    const Byte *flags=kind==DIRECTED ? NULL : find_ad_field(1,&size,report->length,report->data);
    unsigned filter=gap_observer.scan->filter;
    if (kind!=RESPONSE && flags && *flags && filter && filter!=3) {
        unsigned mask=filter==1 ? 3 : filter==2 ? 1 : 0;
        if (!(*flags&mask)) return 0;
    }
    sender->type=random_address_type(sender->type,&sender->address);
    if (!gap_observer.cache) return 1;
    Cached *entry=match(sender,0);
    if (!entry) {
        if (kind==RESPONSE || !insert(sender,report->data,report->length)) return 0;
        return report->length || kind==DIRECTED;
    }
    SavedPayload **slot=kind==RESPONSE ? &entry->response : &entry->data;
    if (duplicate(*slot,report->data,report->length)) return !gap_parameters[21];
    if (*slot) {
        pool_release(*slot);
        *slot=NULL;
    }
    remember(slot,report->data,report->length,REPLACEMENT);
    return report->length!=0;
}

unsigned accept_extended_report(Extended *report)
{
    Sender *sender=&report->sender;
    sender->type=random_address_type(sender->type,&sender->address);
    unsigned filter=gap_observer.scan->filter;
    int response=sender->kind==RESPONSE || sender->kind==EXT_RESPONSE;
    if (filter && filter!=3) {
        uint16_t size;
        const Byte *flags=find_ad_field(1,&size,report->length,report->data);
        if (flags) {
            if (filter==1 && !(*flags&3)) return 0;
            if (filter==2 && !(*flags&1)) return 0;
        } else if (!response || !match(sender,1)) return 0;
    }
    if (!gap_observer.cache) return 1;
    Cached *entry=match(sender,1);
    if (!entry) {
        insert(sender,report->data,report->length);
        return 1;
    }
    SavedPayload **slot=response ? &entry->response : &entry->data;
    if (duplicate(*slot,report->data,report->length)) return !gap_parameters[21];
    /* The extended path only overwrites the slot on successful allocation.
     * After a failed replacement it must not be reused as a live payload.
     * Empty slots are treated as missing data here. */
    if (*slot) pool_release(*slot);
    remember(slot,report->data,report->length,REPLACEMENT);
    return 1;
}

void sync_established(void *event)
{
    const Sync *source=event;
    Sync *msg=new_sync_message(source,sizeof *msg,21);
    if (!msg) return;
    msg->status=source->status;
    msg->handle=source->handle;
    msg->sid=source->sid;
    msg->type=random_address_type(source->type,&source->address);
    copy_bytes(&msg->address,&source->address,sizeof(Address));
    msg->phy=source->phy;
    msg->interval=source->interval;
    msg->accuracy=source->accuracy;
    message_send(sync_task,msg);
}

void sync_lost(void *event)
{
    typedef struct { Header header; Byte pad; uint16_t handle; } Lost;
    Lost *msg=new_sync_message(event,sizeof *msg,23);
    if (!msg) return;
    msg->handle=((const Lost *)event)->handle;
    message_send(sync_task,msg);
}

static void empty_cache(unsigned capacity)
{
    fill_bytes(gap_observer.cache,0,capacity*sizeof(Cached));
    for (unsigned i=0;i<capacity;i++) gap_observer.cache[i].sender.kind=EMPTY;
}

void clear_scan_cache(unsigned capacity,unsigned destroy)
{
    if (!gap_observer.cache) return;
    for (unsigned i=0;i<capacity;i++) {
        Cached *entry=gap_observer.cache+i;
        if (entry->data) pool_release(entry->data);
        entry->data=NULL;
        if (entry->response) pool_release(entry->response);
        entry->response=NULL;
    }
    if (destroy) {
        pool_release(gap_observer.cache);
        gap_observer.cache=NULL;
    } else empty_cache(capacity);
}

void scan_timed_out(unsigned status)
{
    typedef struct { Header header; Byte count; Sender *list; Sender entries[]; } Summary;
    if (!gap_observer.scan) return;
    unsigned count=0;
    if (!status && gap_observer.cache) {
        for (unsigned i=0;i<gap_observer.capacity;i++)
            if (gap_observer.cache[i].sender.kind!=EMPTY) count++;
    }
    Summary *msg=message_alloc(sizeof *msg+count*sizeof(Sender));
    if (!msg) {
        msg=message_alloc(sizeof *msg);
        count=0;
        status=NO_MEMORY;
    }
    if (msg) {
        msg->header=(Header){EVENT,status,1};
        msg->count=count;
        msg->list=count ? msg->entries : NULL;
        unsigned saved=0;
        for (unsigned i=0;i<gap_observer.capacity && saved<count;i++) {
            Sender *sender=&gap_observer.cache[i].sender;
            if (sender->kind!=EMPTY) copy_bytes(&msg->entries[saved++],sender,sizeof *sender);
        }
        message_send(gap_observer.scan->task,msg);
    }
    clear_scan_cache(gap_observer.capacity,0);
    pool_release(gap_observer.scan);
    gap_observer.scan=NULL;
}

unsigned enable_observer(unsigned status)
{
    if (!gap_observer.scan) return 0;
    if (!status) {
        if (gap_parameters[2]) post_delayed_bits(le_task,1,gap_parameters[2]);
        status=controller_scan_enable(1);
        if (!status) return 1;
    }
    clear_task_bits(le_task,1);
    scan_timed_out(status);
    return 1;
}

unsigned observer_command(unsigned opcode,const Command *cmd)
{
    if (opcode==0x200b || opcode==0x2041) return enable_observer(*cmd->result);
    if (opcode==0x200c || opcode==0x2042) return *cmd->result ? enable_observer(*cmd->result) : 1;
    return 0;
}

static int valid_batch(const Batch *batch)
{
    if (!batch && gap_observer.scan) {
        scan_timed_out(0);
        controller_scan_enable(0);
    }
    return batch && batch->count && batch->reports;
}

static void send_legacy(const Sender *sender,int rssi,const Byte *data,unsigned length)
{
    typedef struct {
        Header header;
        Sender sender;
        int8_t rssi;
        Byte length;
        Byte *data;
        Byte payload[];
    } Notice;
    Notice *msg=message_alloc(sizeof *msg+length);
    if (!msg) return;
    msg->header=(Header){EVENT,0,13};
    copy_bytes(&msg->sender,sender,sizeof *sender);
    msg->rssi=rssi;
    msg->length=length;
    msg->data=length ? msg->payload : NULL;
    if (length) copy_bytes(msg->data,data,length);
    message_send(gap_observer.scan->task,msg);
}

static void send_directed(const Sender *sender,int rssi,unsigned type,const Address *target)
{
    typedef struct { Header header; Sender sender; Byte type; Address target; int8_t rssi; Byte pad; } Notice;
    Notice *msg=message_alloc(sizeof *msg);
    if (!msg) return;
    msg->header=(Header){EVENT,0,16};
    copy_bytes(&msg->sender,sender,sizeof *sender);
    msg->rssi=rssi;
    msg->type=type;
    copy_bytes(&msg->target,target,sizeof *target);
    message_send(gap_observer.scan->task,msg);
}

static void send_extended(const Extended *report,unsigned fragments)
{
    typedef struct {
        Header header;
        Sender sender;
        Byte primary, secondary, sid;
        int8_t power, rssi;
        uint16_t interval;
        Byte type;
        Address target;
        Byte length;
        Byte *data;
        Byte payload[];
    } Notice;
    Notice *msg=message_alloc(sizeof *msg+report->length);
    if (!msg) return;
    msg->header=(Header){EVENT,0,18};
    copy_bytes(&msg->sender,&report->sender,sizeof(Sender));
    msg->sender.kind|=fragments;
    msg->primary=report->primary_phy;
    msg->secondary=report->secondary_phy;
    msg->sid=report->sid;
    msg->power=report->power;
    msg->rssi=report->rssi;
    msg->interval=report->interval;
    msg->type=report->target_type;
    copy_bytes(&msg->target,&report->target,sizeof(Address));
    msg->length=report->length;
    msg->data=report->length ? msg->payload : NULL;
    if (report->length) copy_bytes(msg->data,report->data,report->length);
    message_send(gap_observer.scan->task,msg);
}

void legacy_reports(const Batch *batch)
{
    if (!valid_batch(batch)) return;
    int threshold=(int8_t)gap_parameters[22];
    Legacy *items=batch->reports;
    for (unsigned i=0;i<batch->count;i++) {
        Legacy *entry=items+i;
        if (entry->rssi>=threshold && gap_observer.scan && accept_legacy_report(entry))
            send_legacy(&entry->sender,entry->rssi,entry->data,entry->length);
    }
}

void directed_reports(const Batch *batch)
{
    if (!valid_batch(batch)) return;
    int threshold=(int8_t)gap_parameters[22];
    Directed *items=batch->reports;
    for (unsigned i=0;i<batch->count;i++) {
        Directed *entry=items+i;
        if (entry->rssi>=threshold && gap_observer.scan)
            send_directed(&entry->sender,entry->rssi,entry->type,&entry->target);
    }
}

/* Classify HCI extended event flags using the stack's compact encoding.
 * A directed advertisement carries no payload in these report variants. */
static unsigned normalize(Extended *report)
{
    unsigned flags=report->sender.kind;
    unsigned kind=flags;
    if (flags&16) {
        if (flags==0x13) kind=0;
        if (flags==0x15 || flags==0x1d) kind=DIRECTED;
        if (flags==0x12) kind=2;
        if (flags==0x10) kind=3;
        if (flags==0x1b) kind=RESPONSE;
    } else if (flags&8) kind=EXT_RESPONSE;
    else if (flags&1) kind=(flags&4) ? 5 : 8;
    else if (flags&2) kind=(flags&4) ? 9 : 6;
    else kind=(flags&4) ? 10 : 7;
    if (kind==DIRECTED || kind==5 || kind==9) report->length=0;
    report->sender.kind=kind;
    return flags&0x60;
}

void extended_reports(const Batch *batch)
{
    if (!valid_batch(batch)) return;
    int threshold=(int8_t)gap_parameters[22];
    Extended *items=batch->reports;
    for (unsigned i=0;i<batch->count;i++) {
        Extended *entry=items+i;
        if (entry->rssi<threshold || !gap_observer.scan) continue;
        unsigned fragments=normalize(entry);
        if (!accept_extended_report(entry)) continue;
        if (entry->sender.kind==DIRECTED)
            send_directed(&entry->sender,entry->rssi,entry->target_type,&entry->target);
        else if (entry->sender.kind<5)
            send_legacy(&entry->sender,entry->rssi,entry->data,entry->length);
        else send_extended(entry,fragments);
    }
}

static __attribute__((noinline)) void select_initiator(unsigned roles)
{
    register_initiator((roles&8) ? &gap_observer.central : NULL);
}

void set_initiator_callbacks(void)
{
    select_initiator(gap_roles);
}

void reset_gap_initiator(void)
{
    gap_observer.capacity=0;
    sync_task=EMPTY;
    gap_observer.cache=NULL;
    gap_observer.scan=NULL;
    observer_callbacks=(Observer){observer_command,legacy_reports,directed_reports,extended_reports,periodic_report};
    gap_observer.central=(Central){cancel_initiation,initiator_event};
}

unsigned configure_observer(unsigned capacity)
{
    clear_scan_cache(gap_observer.capacity,1);
    if (!(gap_roles&10)) {
        gap_observer.capacity=0;
        register_observer(NULL);
        return 0;
    }
    gap_observer.capacity=capacity;
    register_observer(&observer_callbacks);
    if (gap_observer.cache) return NO_MEMORY;
    if (capacity) {
        gap_observer.cache=pool_reserve(capacity*sizeof(Cached),CACHE);
        if (!gap_observer.cache) return NO_MEMORY;
        empty_cache(capacity);
    }
    return 0;
}
