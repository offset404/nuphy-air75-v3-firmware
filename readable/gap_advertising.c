/* LE advertiser and peripheral role. The radio task serializes these
 * operations. Request ownership persists until the controller completes
 * or GAP explicitly discards the request. */
#include "peer.h"

typedef struct { Byte mode, type; Address peer; Byte channels, policy; } Request;
typedef struct { Byte task, state; Request request; } Session;
typedef struct { Byte *bytes; uint16_t length; Byte reserved[2], content[]; } Payload;
typedef struct { Byte kind, result, opcode; } Notice;
typedef struct { Byte header[4]; uint16_t opcode, reserved; Byte *reply; } Completion;
typedef struct { Byte header[2], result, status; uint16_t handle, interval, latency, timeout; } Update;

typedef unsigned (*Event)(unsigned,const Update *);
typedef struct {
    Byte requester, owner, secondary, reserved;
    uint16_t seconds;
    Byte primary, padding;
    Event event;
    Payload *advertising, *periodic, *response;
} Advertising;
typedef struct {
    unsigned (*complete)(const Completion *);
    void (*action)(unsigned,const void *);
    unsigned (*setup)(void), (*primary)(void), (*secondary)(void);
} Handlers;
typedef struct {
    Byte ready, buffers, type, task, changing, reserved;
    uint16_t pending;
    unsigned sizes;
    Byte *identity;
} Local;
_Static_assert(sizeof(Session)==12 && sizeof(Advertising)==24 &&
               sizeof(Payload)==8 && sizeof(Handlers)==20,"advertising layout");

extern Advertising ad_runtime;
extern Handlers gap_adv_handlers;
extern Local ad_gap;
extern Session *advertising_session;
extern Byte gap_roles, le_task, gap_link_task;
extern uint16_t gap_parameters[68];
extern unsigned hid_parameter(unsigned,void *), hid_get_role(unsigned,void *);
extern unsigned set_random_address_type(unsigned,Address *), install_private_address(const Address *);
extern unsigned make_private_address(Byte *,Address *);
extern void gap_random_bytes(Byte *,unsigned), copy_bytes(void *,const void *,unsigned);
extern int equal_bytes(const void *,const void *,unsigned);
extern void fill_bytes(void *,unsigned,unsigned), pool_release(void *);
extern void *pool_reserve(unsigned,unsigned), *message_alloc(unsigned);
extern unsigned message_send(unsigned,void *), clear_task_bits(unsigned,unsigned);
extern unsigned post_delayed_bits(unsigned,unsigned,unsigned), post_periodic_bits(unsigned,unsigned,unsigned);

extern void submit_pending_parameters(void), post_gap_parameters(unsigned,unsigned,unsigned,unsigned,unsigned);
extern void notify_phy(unsigned,const void *), request_peer_intervals(unsigned,unsigned,const uint16_t *);
extern void register_peripheral(Event *), register_broadcaster(Handlers *);
extern unsigned controller_advertising_setup(unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,
                 unsigned,const Address *,unsigned,int,unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,unsigned);
extern unsigned controller_advertising_enable(unsigned,unsigned,const Byte *,const uint16_t *,const Byte *);
extern unsigned write_ad_data(unsigned,unsigned,unsigned,unsigned,const Byte *);
extern unsigned write_response_data(unsigned,unsigned,unsigned,unsigned,const Byte *);
extern unsigned write_periodic_data(unsigned,unsigned,unsigned,const Byte *);
extern unsigned primary_setup(void), secondary_setup(void);
extern void primary_status(unsigned), secondary_status(unsigned);
extern unsigned legacy_enable(unsigned), periodic_enable(unsigned,unsigned), secondary_enable(unsigned,unsigned);
extern const Byte *find_ad_field(unsigned,uint16_t *,unsigned,const Byte *);

enum { TIMEOUT=2, ROTATE=4, TICKS=1600, NO_OVERRIDE=254, NO_TASK=255, INVALID=2, WRONG_ROLE=18 };
enum { CONFIGURING, ENABLING, STARTED, STOPPING };

static __attribute__((noinline)) void free_session(Session *session)
{
    pool_release(session);
    advertising_session=NULL;
}

void discard_advertisement(void)
{
    if (advertising_session) free_session(advertising_session);
}

unsigned apply_extended_advertising(void)
{
    if (!advertising_session) return 1;
    Byte privacy;
    /* The stack reads this setting twice before programming set 1. */
    hid_parameter(0x41f,&privacy);
    hid_parameter(0x41f,&privacy);
    unsigned own=(ad_gap.type!=0)+(privacy ? 2u : 0u);
    Request *request=&advertising_session->request;
    unsigned peer_type=set_random_address_type(request->type,&request->peer);
    const uint16_t *p=gap_parameters;
    return controller_advertising_setup(1,request->mode,p[3],p[4],request->channels,own,
         peer_type,&request->peer,request->policy,(int8_t)p[25],(Byte)p[26],(Byte)p[28],
         (Byte)p[27],(Byte)p[29],(Byte)p[30],(Byte)p[64],(Byte)p[65]);
}

unsigned advertising_link_event(unsigned opcode,const Update *event)
{
    if (opcode==3) {
        if (event->status!=26 || event->handle!=ad_gap.pending) {
            Peer *link=find_peer(event->handle);
            if (link) link->interval=event->interval;
            post_gap_parameters(event->status,event->handle,event->interval,event->latency,event->timeout);
            if (event->handle==ad_gap.pending) ad_gap.pending=0xffff;
            return 1;
        }
    } else if (opcode==0x2013) {
        if (event->result!=12 && event->result!=17) return 1;
    } else if (opcode==12) {
        notify_phy(gap_link_task,event);
        return 1;
    } else {
        typedef struct { uint16_t prefix, handle; Byte id, code; } Signal;
        const Signal *signal=(const Signal *)event;
        if (opcode!=0xffff || signal->code!=0x12) return 0;
        uint16_t accept=0;
        request_peer_intervals(signal->handle,signal->id,&accept);
        return 1;
    }
    submit_pending_parameters();
    return 1;
}

static void notify_parameter(unsigned task,unsigned status,unsigned field)
{
    typedef struct { Notice header; Byte field; } Parameter;
    Parameter *event=message_alloc(sizeof *event);
    if (!event) return;
    event->header=(Notice){0xd0,status,2};
    event->field=field;
    message_send(task,event);
}

void advertising_parameter_status(unsigned field,unsigned status)
{
    if (ad_runtime.requester==NO_OVERRIDE) {
        notify_parameter(ad_runtime.owner,status,field);
    } else {
        if (ad_runtime.requester!=NO_TASK) notify_parameter(ad_runtime.requester,status,1);
        ad_runtime.requester=NO_OVERRIDE;
    }
}

unsigned role_start_advertising(unsigned task,const void *source)
{
    static const Byte properties[]={0x13,0x1d,0x12,0x10,0x15,5,2,0,1,6,4};
    if (advertising_session) return 17;
    if (!(gap_roles&5)) return WRONG_ROLE;
    ad_runtime.owner=task;
    Session *session=pool_reserve(sizeof *session,0x4717);
    advertising_session=session;
    if (!session) return 19;
    session->task=task;
    session->state=CONFIGURING;
    copy_bytes(&session->request,source,sizeof(Request));
    unsigned mode=session->request.mode;
    /* Unsupported values leave the allocated request installed on stock. */
    if (mode>=sizeof properties) return 1;
    session->request.mode=properties[mode];
    if (mode>=5 && gap_parameters[25]!=127) session->request.mode|=64;
    Byte privacy;
    hid_parameter(0x41f,&privacy);
    if (!privacy && ad_gap.type==3) {
        Address address;
        make_private_address(ad_gap.identity,&address);
        install_private_address(&address);
        if (gap_parameters[17]) post_delayed_bits(le_task,ROTATE,gap_parameters[17]*TICKS);
        return 0;
    }
    unsigned result=apply_extended_advertising();
    if (result) discard_advertisement();
    return result;
}

static __attribute__((noinline)) unsigned stop_session(unsigned task)
{
    if (!advertising_session) return WRONG_ROLE;
    if (advertising_session->task!=task) return 3;
    clear_task_bits(le_task,TIMEOUT);
    ad_runtime.seconds=0;
    clear_task_bits(le_task,ROTATE);
    advertising_session->state=STOPPING;
    Byte handle=1;
    return controller_advertising_enable(0,1,&handle,NULL,NULL);
}

unsigned role_stop_advertising(unsigned task)
{
    return stop_session(task);
}

void advertising_action(unsigned action,const void *event)
{
    if (action==1) {
        if (!ad_runtime.seconds || ad_gap.changing) {
            if (advertising_session) role_stop_advertising(advertising_session->task);
        } else if (ad_runtime.seconds<60) {
            clear_task_bits(le_task,TIMEOUT);
            post_delayed_bits(le_task,TIMEOUT,ad_runtime.seconds*TICKS);
            ad_runtime.seconds=0;
        } else ad_runtime.seconds-=60;
    } else if (advertising_session && (gap_roles&4)) {
        if (action!=2) {
            clear_task_bits(le_task,TIMEOUT);
            ad_runtime.seconds=0;
            discard_advertisement();
            return;
        }
        typedef struct { Notice header; Byte handle,type; Address scanner; } Scan;
        Scan *msg=message_alloc(sizeof *msg);
        if (!msg) return;
        msg->header=(Notice){0xd0,0,25};
        copy_bytes(&msg->handle,(const Byte *)event+3,8);
        message_send(gap_link_task==NO_TASK ? advertising_session->task : gap_link_task,msg);
    }
}

static __attribute__((noinline)) unsigned start_periodic(unsigned task)
{
    (void)task;
    if (!(gap_roles&5)) return WRONG_ROLE;
    if (!ad_runtime.periodic) return 16;
    ad_runtime.primary=1;
    return primary_setup();
}

unsigned role_enable_primary(unsigned task)
{
    return start_periodic(task);
}

/* A zero size means resubmit the previous allocation. */
static int replace_payload(Payload **slot,unsigned size,const void *bytes,unsigned owner)
{
    if (size>460) return 0;
    if (!size) return 1;
    Payload *payload=pool_reserve(sizeof *payload+size,owner);
    if (!payload) return 0;
    if (*slot) pool_release(*slot);
    *slot=payload;
    payload->bytes=payload->content;
    fill_bytes(payload->bytes,0,size);
    copy_bytes(payload->bytes,bytes,size);
    payload->length=size;
    return 1;
}

unsigned role_advertise(unsigned size,const void *data)
{
    if (!replace_payload(&ad_runtime.advertising,size,data,0x4716)) return INVALID;
    if (!advertising_session) return 0;
    if (!(gap_roles&5)) return WRONG_ROLE;
    Payload *p=ad_runtime.advertising;
    return write_ad_data(1,3,1,p ? p->length : 0,p ? p->bytes : NULL);
}

unsigned role_scan_response(unsigned size,const void *data)
{
    if (!replace_payload(&ad_runtime.response,size,data,0x4715)) return INVALID;
    if (!advertising_session) return 0;
    if (!(gap_roles&5)) return WRONG_ROLE;
    Payload *p=ad_runtime.response;
    return write_response_data(1,3,1,p ? p->length : 0,p ? p->bytes : NULL);
}

unsigned role_update_scan(unsigned size,const void *data)
{
    if (!replace_payload(&ad_runtime.periodic,size,data,0x4717)) return INVALID;
    if (!advertising_session) return 0;
    if (!(gap_roles&5)) return WRONG_ROLE;
    unsigned setting;
    hid_get_role(0x30d,&setting);
    if (!(setting&0xf0)) return 0;
    Payload *p=ad_runtime.periodic;
    if (!p) return INVALID;
    return write_periodic_data(1,3,p->length,p->bytes);
}

static __attribute__((noinline)) unsigned read_payload(void *out,const Payload *payload)
{
    if (!ad_runtime.advertising || !payload) return INVALID;
    copy_bytes(out,payload->bytes,payload->length);
    return 0;
}

unsigned role_read_advertising(void *out) { return read_payload(out,ad_runtime.advertising); }
unsigned role_read_response(void *out) { return read_payload(out,ad_runtime.response); }
unsigned role_read_scan(void *out) { return read_payload(out,ad_runtime.periodic); }

unsigned set_identity_address(unsigned type,const Address *source)
{
    if (type>3) return INVALID;
    if (ad_gap.ready!=3) return 16;
    Address address;
    if (type==1 || type==2) {
        if (source) {
            fill_bytes(&address,0,sizeof address);
            if (equal_bytes(source,&address,sizeof address)) return INVALID;
            fill_bytes(&address,255,sizeof address);
            if (equal_bytes(source,&address,sizeof address)) return INVALID;
            copy_bytes(&address,source,sizeof address);
        } else gap_random_bytes(address.octet,sizeof address);
    } else if (type==3) {
        unsigned result=make_private_address(ad_gap.identity,&address);
        if (result) return result;
    }
    Byte previous=ad_gap.type;
    ad_gap.type=type;
    clear_task_bits(le_task,ROTATE);
    if (!type) return 0;
    unsigned result=install_private_address(&address);
    if (result) {
        ad_gap.type=previous;
        return result;
    }
    Byte privacy;
    hid_parameter(0x41f,&privacy);
    if (!privacy && type==3 && gap_parameters[17])
        post_periodic_bits(le_task,ROTATE,gap_parameters[17]*1600000u);
    return 0;
}

static __attribute__((noinline)) void register_link_handler(void)
{
    register_peripheral((gap_roles&4) ? &ad_runtime.event : NULL);
    if (gap_roles&4) ad_gap.pending=0xffff;
}

void attach_peripheral(void)
{
    register_link_handler();
}

unsigned advertising_command(const Completion *);
void reset_gap_advertising(void)
{
    ad_runtime.owner=NO_TASK;
    ad_runtime.requester=NO_OVERRIDE;
    ad_runtime.primary=ad_runtime.secondary=0;
    ad_runtime.seconds=0;
    ad_runtime.advertising=ad_runtime.periodic=ad_runtime.response=NULL;
    ad_runtime.event=advertising_link_event;
    gap_adv_handlers=(Handlers){advertising_command,advertising_action,apply_extended_advertising,
                                primary_setup,secondary_setup};
}

static void notice(unsigned task,unsigned status,unsigned opcode)
{
    Notice *msg=message_alloc(sizeof *msg);
    if (!msg) return;
    *msg=(Notice){0xd0,status,opcode};
    message_send(task,msg);
}

void advertising_started(unsigned status)
{
    if (!advertising_session) return;
    notice(advertising_session->task,status,3);
    if (status) discard_advertisement();
}

unsigned advertising_enabled(unsigned status)
{
    if (!advertising_session) return 0;
    if (advertising_session->state!=ENABLING) {
        if (!ad_gap.changing) {
            notice(advertising_session->task,status,4);
            discard_advertisement();
        }
        return 1;
    }
    Payload *ad=ad_runtime.advertising;
    uint16_t size;
    const Byte *flags=ad ? find_ad_field(1,&size,ad->length,ad->bytes) : NULL;
    unsigned delay=gap_parameters[0];
    if (flags && (*flags&1)) {
        unsigned seconds=gap_parameters[1];
        if (seconds>59) {
            post_periodic_bits(le_task,TIMEOUT,96000);
            ad_runtime.seconds=seconds-60;
            delay=0;
        } else delay=seconds*TICKS;
    }
    if (delay) post_delayed_bits(le_task,TIMEOUT,delay);
    advertising_session->state=STARTED;
    if (ad_gap.changing) ad_gap.changing=0;
    else advertising_started(status);
    return 1;
}

static unsigned enable_after_response(unsigned status,int extended)
{
    if (!advertising_session) return 0;
    if (status) advertising_started(status);
    else if (extended) {
        Byte handle=1, count=gap_parameters[32];
        uint16_t duration=gap_parameters[31];
        advertising_session->state=ENABLING;
        controller_advertising_enable(1,1,&handle,&duration,&count);
    } else {
        advertising_session->state=ENABLING;
        legacy_enable(1);
    }
    return 1;
}

unsigned advertising_command(const Completion *event)
{
    unsigned status=*event->reply;
    switch (event->opcode) {
    case 0x2006: case 0x2036: advertising_parameter_status(0,status); break;
    case 0x2008: case 0x2037: advertising_parameter_status(1,status); break;
    case 0x2009: return enable_after_response(status,0);
    case 0x200a: case 0x2039: return advertising_enabled(status);
    case 0x2038:
        if (ad_runtime.requester==NO_OVERRIDE) return enable_after_response(status,1);
        if (ad_runtime.requester!=NO_TASK) notify_parameter(ad_runtime.requester,status,0);
        ad_runtime.requester=NO_OVERRIDE;
        break;
    case 0x203e: advertising_parameter_status(2,status); break;
    case 0x203f:
        if (status) primary_status(status);
        else {
            unsigned settings;
            hid_get_role(0x30d,&settings);
            if ((settings&0xf0)!=0x10) {
                Byte option;
                hid_get_role(0x316,&option);
                periodic_enable(option,1);
            }
        }
        break;
    case 0x2040:
        if (ad_runtime.primary) primary_status(status);
        else if (advertising_session) notice(advertising_session->task,status,20);
        break;
    case 0x2051:
        if (status) secondary_status(status);
        else secondary_enable(1,1);
        break;
    case 0x2052:
        if (ad_runtime.secondary) secondary_status(status);
        else notice(ad_runtime.owner,status,28);
        break;
    default: return 0;
    }
    return 1;
}

static __attribute__((noinline)) unsigned register_advertising_handlers(void)
{
    unsigned enabled=gap_roles&5;
    register_broadcaster(enabled ? &gap_adv_handlers : NULL);
    return enabled ? 19 : 0;
}

unsigned attach_broadcaster(void)
{
    return register_advertising_handlers();
}

extern unsigned bond_gap_parameter(unsigned);
extern unsigned set_periodic_intervals(unsigned,unsigned,unsigned,unsigned);
extern unsigned set_cte_parameters(unsigned,unsigned,unsigned,unsigned,unsigned);

unsigned primary_setup(void)
{
    unsigned lo=bond_gap_parameter(0x37);
    unsigned hi=bond_gap_parameter(0x38);
    unsigned flags=bond_gap_parameter(0x39);
    return set_periodic_intervals(1,lo,hi,flags);
}

unsigned secondary_setup(void)
{
    Byte length=bond_gap_parameter(0x3d);
    Byte type=bond_gap_parameter(0x3c);
    Byte count=bond_gap_parameter(0x3e);
    Byte size=bond_gap_parameter(0x3f);
    /* The local CTE controller consumes only these five arguments. */
    return set_cte_parameters(1,length,type,count,size);
}

static __attribute__((noinline)) void apply_role_stop_primary(void)
{
    ad_runtime.primary=0;
    periodic_enable(0,1);
}
void role_stop_primary(void)
{
    apply_role_stop_primary();
}

static __attribute__((noinline)) unsigned apply_role_enable_secondary(void)
{
    if (!(gap_roles&5)) return 0x12;
    ad_runtime.secondary=1;
    return secondary_setup();
}
unsigned role_enable_secondary(unsigned task)
{
    (void)task;
    return apply_role_enable_secondary();
}

static __attribute__((noinline)) void apply_role_stop_secondary(void)
{
    ad_runtime.secondary=0;
    secondary_enable(1,0);
}
void role_stop_secondary(unsigned enabled,const void *input)
{
    (void)enabled;
    (void)input;
    apply_role_stop_secondary();
}

static void report_ad_state(unsigned opcode,unsigned status)
{
    Notice *message=message_alloc(sizeof *message);
    if (message) {
        message->kind=0xd0;
        message->result=status;
        message->opcode=opcode;
        message_send(ad_runtime.owner,message);
    }
}

void primary_status(unsigned status)
{
    report_ad_state(0x13,status);
}

void secondary_status(unsigned status)
{
    report_ad_state(0x1b,status);
}
