/* GAP connection lifecycle. Message names follow their producer and field
 * layout. Handle 0xfffe selects the pending initiation and 0xffff requests
 * all of a task's links. A successful send transfers the allocation to the
 * scheduler. Unwritten padding is left alone, matching the stack ABI. */
#include "role_callbacks.h"
#include "radio_abi.h"
#include "pairing.h"

enum {
    GAP_EVENT=0xd0, PERIPHERAL=4, CENTRAL=8, NO_TASK=255,
    INVALID_PARAMETER=2, BUSY=0x11, WRONG_STATE=0x12, NO_MEMORY=0x13, NOT_CONNECTED=0x14,
    AUTHENTICATED=2, BONDED=4, ENCRYPTED=16
};
#include "peer.h"
typedef unsigned (*LinkEvent)(unsigned,const void *);
typedef unsigned (*Cancel)(unsigned,unsigned,unsigned);
typedef struct { Cancel cancel; LinkEvent event; } Initiator;
typedef struct {
    unsigned (*complete)(void *);
    void (*advertise)(unsigned,void *);
    void (*changed)(void);
} Rotation;
typedef struct { LinkEvent command; void (*report[4])(void *); } Observer;
typedef struct { LinkEvent event; } Peripheral;
typedef struct {
    void *pending;
    unsigned advertising;
    Observer *observer;
    Initiator *initiator;
    Rotation *rotation;
    Peripheral *peripheral;
    uint16_t parameters[4];
    Byte disconnect_task, reason;
} Routing;
typedef struct {
    Byte ready, buffers, address_type, task, enabled, reserved;
    uint16_t pending_handle, packet_size, padding;
    Byte *identity, *signing;
    unsigned *counter;
    Address local;
    Byte tail[2];
} Gap;
typedef struct {
    void (*reserved[2])(void);
    void (*parameters)(unsigned,unsigned,unsigned,unsigned);
} LeEvents;
typedef struct { Byte event, status, opcode; } Header;
typedef struct { Header header; Byte reserved; uint16_t handle; Byte reason; } Disconnect;
typedef struct {
    Header header;
    Byte reserved;
    uint16_t handle;
    Byte flags, padding;
    Encryption *local;
    Signing *signing;
    Encryption *remote;
    PeerIdentity *identity;
    Byte payload[];
} AuthResult;

_Static_assert(sizeof(Encryption)==28 && sizeof(PeerIdentity)==23 && sizeof(Signing)==20 &&
               sizeof(Peer)==60 && offsetof(Peer,auth)==56 && sizeof(Auth)==44 &&
               sizeof(AuthResult)==24 && sizeof(Gap)==32 && offsetof(Routing,disconnect_task)==32,
               "GAP link ABI");

extern Routing gap_routing;
extern Gap gap_runtime;
extern LeEvents *gap_le_events;
extern Byte gap_link_task, gap_roles, le_task, gap_controller_task;
extern Address gap_pending_address;
extern uint16_t gap_parameters[68];
extern void *pool_reserve(unsigned,unsigned), *message_alloc(unsigned);
extern void pool_release(void *), fill_bytes(void *,unsigned,unsigned), copy_bytes(void *,const void *,unsigned);
extern unsigned message_send(unsigned,void *), post_task_bits(unsigned,unsigned);
extern Byte *clone_bytes(const Byte *,unsigned);
extern Peer *find_peer(unsigned);
extern unsigned connection_mode(unsigned), retire_peer(unsigned), disconnect_next_peer(unsigned,unsigned);
extern void release_link_data(Peer *), release_security_state(Peer *);
extern void post_terminated(unsigned,unsigned,unsigned,unsigned,unsigned);
extern unsigned set_random_address_type(unsigned,Address *), apply_random_address(Address *);
extern unsigned pair_link(unsigned,unsigned,unsigned,Pairing *);
extern void respond_pairing(Peer *,const void *);
extern unsigned start_key_encryption(unsigned,const Byte *,unsigned,const Byte *,unsigned);
extern unsigned submit_pairing_key(const Byte *,unsigned);
typedef unsigned (*Encoder)(const Byte *,Byte *);
extern unsigned send_security_packet(unsigned,unsigned,const Byte *,Encoder);
extern unsigned encode_security_request(const Byte *,Byte *);
extern unsigned issue_disconnect(unsigned,unsigned);
extern unsigned gap_rotation_period(unsigned), gap_controller_param58(unsigned), gap_controller_param59(unsigned);
extern void reset_gap_parameters(void), reset_gap_advertising(void), reset_gap_initiator(void);
extern void reset_gap_controller(void);
extern unsigned register_gap_handler(unsigned,unsigned);

static unsigned recipient(Peer *peer)
{
    Byte override=(Byte)gap_parameters[24];
    return override ? override : peer->task;
}

void advance_sign_counter(void)
{
    ++*gap_runtime.counter;
    if (gap_runtime.task!=NO_TASK) post_task_bits(gap_runtime.task,0x4000);
}

unsigned dispatch_gap_link_event(unsigned handle,unsigned code,const void *event)
{
    LinkEvent callback=NULL;
    if (connection_mode(handle)==PERIPHERAL) {
        if (gap_routing.peripheral) callback=gap_routing.peripheral->event;
    } else if (gap_routing.initiator) callback=gap_routing.initiator->event;
    return callback ? callback(code,event) : 1;
}

void finish_gap_disconnect(const Disconnect *event)
{
    Peer *peer=find_peer(event->handle);
    unsigned task=NO_TASK, role=0;
    if (peer) {
        task=peer->task;
        role=peer->role;
        release_link_data(peer);
        release_security_state(peer);
        retire_peer(event->handle);
    }
    if (gap_routing.disconnect_task && gap_routing.disconnect_task==task) {
        if (!disconnect_next_peer(task,gap_routing.reason)) gap_routing.disconnect_task=0;
    } else if (task!=NO_TASK) {
        post_terminated(event->header.opcode,task,event->handle,event->reason,role);
    }
    /* Role is queried again after removal, as in the controller callback. */
    if (connection_mode(event->handle)==PERIPHERAL && gap_runtime.pending_handle==event->handle)
        gap_runtime.pending_handle=0xffff;
}

void post_auth_result(unsigned status,unsigned handle,unsigned flags,const Encryption *remote)
{
    Peer *peer=find_peer(handle);
    if (!peer || !peer->auth) return;
    Auth *auth=peer->auth;
    unsigned size=sizeof(AuthResult);
    if (auth->local) size+=sizeof(Encryption);
    if (auth->signing) size+=sizeof(Signing);
    if (remote) size+=sizeof(Encryption);
    if (auth->identity) size+=sizeof(PeerIdentity);
    AuthResult *msg=message_alloc(size);
    if (!msg) return;
    fill_bytes(msg,0,sizeof *msg);
    unsigned task=recipient(peer);
    msg->header=(Header){GAP_EVENT,status,10};
    msg->handle=handle;
    msg->flags=flags;
    Byte *cursor=msg->payload;
    if (auth->local) {
        msg->local=(Encryption *)cursor;
        copy_bytes(cursor,auth->local,sizeof *msg->local);
        cursor+=sizeof *msg->local;
    }
    if (auth->signing) {
        msg->signing=(Signing *)cursor;
        copy_bytes(cursor,auth->signing,sizeof *msg->signing);
        cursor+=sizeof *msg->signing;
    }
    if (remote) {
        msg->remote=(Encryption *)cursor;
        copy_bytes(cursor,remote,sizeof *remote);
        cursor+=sizeof *remote;
    }
    if (auth->identity) {
        msg->identity=(PeerIdentity *)cursor;
        copy_bytes(cursor,auth->identity,sizeof *msg->identity);
    }
    message_send(task,msg);
    release_link_data(peer);
}

/* Keep the entry points small enough for the public stack ABI. These
 * helpers are independent operations shared by fixed-size GAP messages. */
static __attribute__((noinline)) void *allocate_for_link(unsigned handle,unsigned size,unsigned *task)
{
    Peer *peer=find_peer(handle);
    if (!peer) return NULL;
    void *msg=message_alloc(size);
    if (!msg) return NULL;
    *task=recipient(peer);
    return msg;
}

static __attribute__((noinline)) void *allocate_notice(unsigned size,unsigned opcode)
{
    Header *header=message_alloc(size);
    if (header) *header=(Header){GAP_EVENT,0,opcode};
    return header;
}

void post_pairing_request(unsigned status,unsigned handle,unsigned io,unsigned oob,
                          unsigned requirements,unsigned key_size,unsigned options)
{
    typedef struct {
        Header header;
        Byte reserved;
        uint16_t handle, pad;
        Byte io, oob, requirements, size;
        unsigned options;
    } Request;
    unsigned task;
    Request *msg=allocate_for_link(handle,sizeof *msg,&task);
    if (!msg) return;
    fill_bytes(msg,0,sizeof *msg);
    msg->header=(Header){GAP_EVENT,status,15};
    msg->handle=handle;
    msg->io=io;
    msg->oob=oob;
    msg->requirements=requirements;
    msg->size=key_size;
    msg->options=options;
    message_send(task,msg);
}

void post_security_request(unsigned task,unsigned handle,const Address *address,unsigned requirements)
{
    typedef struct { Header header; Byte reserved; uint16_t handle; Address peer; Byte requirements; } Request;
    Request *msg=allocate_notice(sizeof *msg,12);
    if (!msg) return;
    msg->handle=handle;
    copy_bytes(&msg->peer,address,sizeof *address);
    msg->requirements=requirements;
    message_send(task,msg);
}

void post_gap_ready(unsigned status)
{
    typedef struct { Header header; Address local; uint16_t size; Byte buffers; } Ready;
    if (gap_runtime.task==NO_TASK) return;
    Ready *msg=message_alloc(sizeof *msg);
    if (!msg) return;
    msg->header=(Header){GAP_EVENT,status,0};
    copy_bytes(&msg->local,&gap_runtime.local,sizeof(Address));
    msg->size=gap_runtime.packet_size;
    msg->buffers=gap_runtime.buffers;
    message_send(gap_runtime.task,msg);
}

static __attribute__((noinline)) unsigned parameter_recipient(unsigned status,unsigned handle,
                                                               unsigned interval,unsigned latency,
                                                               unsigned timeout)
{
    Peer *peer=find_peer(handle);
    unsigned task=gap_runtime.task;
    if (peer && peer->role!=CENTRAL) {
        task=gap_link_task;
        if (!status && gap_le_events->parameters)
            gap_le_events->parameters(handle,interval,latency,timeout);
    }
    return task;
}

void post_gap_parameters(unsigned status,unsigned handle,unsigned interval,
                          unsigned latency,unsigned timeout)
{
    typedef struct { Header header; Byte reserved; uint16_t handle, interval, latency, timeout; } Params;
    Params *msg=message_alloc(sizeof *msg);
    if (!msg) return;
    unsigned task=parameter_recipient(status,handle,interval,latency,timeout);
    msg->header=(Header){GAP_EVENT,status,7};
    msg->handle=handle;
    msg->interval=interval;
    msg->latency=latency;
    msg->timeout=timeout;
    message_send(task,msg);
}

void post_connection_established(unsigned status,unsigned task,unsigned type,const Address *address,
                                 unsigned handle,unsigned role,unsigned interval,unsigned latency,
                                 unsigned timeout,unsigned accuracy)
{
    typedef struct {
        Header header;
        Byte type;
        Address address;
        uint16_t handle;
        Byte role;
        uint16_t interval, latency, timeout;
        Byte accuracy;
    } Established;
    Established *msg=message_alloc(sizeof *msg);
    if (!msg) return;
    msg->header=(Header){GAP_EVENT,status,5};
    msg->type=type;
    if (address) copy_bytes(&msg->address,address,sizeof(Address));
    else fill_bytes(&msg->address,0,sizeof(Address));
    msg->handle=handle;
    msg->role=role;
    msg->interval=interval;
    msg->latency=latency;
    msg->timeout=timeout;
    msg->accuracy=accuracy;
    message_send(task,msg);
}

static __attribute__((noinline)) unsigned commit_address(Address *address)
{
    set_random_address_type(gap_runtime.address_type,address);
    return apply_random_address(address);
}

unsigned install_private_address(const Address *address)
{
    if (!gap_runtime.address_type) return 0;
    copy_bytes(&gap_pending_address,address,sizeof(Address));
    return commit_address(&gap_pending_address);
}

void post_address_change(unsigned status)
{
    typedef struct { Header header; Byte type; Address address; } AddressChange;
    if (gap_runtime.task!=NO_TASK) {
        AddressChange *msg=message_alloc(sizeof *msg);
        if (msg) {
            msg->header=(Header){GAP_EVENT,status,8};
            msg->type=gap_runtime.address_type;
            copy_bytes(&msg->address,&gap_pending_address,sizeof(Address));
            message_send(gap_runtime.task,msg);
        }
    }
    Rotation *rotation=gap_routing.rotation;
    if (gap_runtime.address_type==3 && rotation && rotation->changed) rotation->changed();
}


static int connectionless(void)
{
    return gap_roles==1 || gap_roles==2;
}

unsigned start_authentication(const AuthRequest *request,const void *response)
{
    if (!request) return INVALID_PARAMETER;
    Peer *peer=find_peer(request->handle);
    if (!peer) return NOT_CONNECTED;
    if (connectionless() || (peer->role==CENTRAL && response)) return WRONG_STATE;
    if (peer->auth) return BUSY;
    Auth *auth=pool_reserve(sizeof *auth,0x4714);
    peer->auth=auth;
    if (!auth) return NO_MEMORY;
    fill_bytes(auth,0,sizeof *auth);
    auth->handle=request->handle;
    copy_bytes(&auth->config,&request->config,sizeof(Pairing));
    auth->phase=2;
    unsigned result=pair_link(peer->role==CENTRAL,le_task,request->handle,&auth->config);
    if (response) respond_pairing(peer,response);
    if (result) release_link_data(peer);
    return result;
}

static Encryption *replace_bond(Peer *peer,const Encryption *key)
{
    if (peer->bond) pool_release(peer->bond);
    peer->bond=(Encryption *)clone_bytes((const Byte *)key,sizeof *key);
    return peer->bond;
}

unsigned restore_bond(unsigned handle,unsigned authenticated,const Encryption *key,unsigned activate)
{
    if (connectionless()) return WRONG_STATE;
    if (!key) return INVALID_PARAMETER;
    Peer *peer=find_peer(handle);
    if (!peer) return NOT_CONNECTED;
    Encryption *copy=replace_bond(peer,key);
    if (!copy) return NO_MEMORY;
    unsigned result=0;
    if (peer->role==CENTRAL && activate)
        result=start_key_encryption(handle,copy->key,copy->diversifier,copy->random,copy->size);
    peer->flags|=authenticated ? (BONDED|AUTHENTICATED) : BONDED;
    return result;
}

unsigned supply_passkey(unsigned number,unsigned handle)
{
    if (!find_peer(handle)) return WRONG_STATE;
    if (number>=1000000) return INVALID_PARAMETER;
    Byte key[16];
    fill_bytes(key,0,sizeof key);
    for (unsigned i=0;i<3;i++) key[i]=number>>(8*i);
    return submit_pairing_key(key,handle);
}

/* Record individual components even for a failed exchange. The status goes
 * to the owning task and determines whether the active link changes. */
static void *store_component(void *block,const void *value,unsigned size,unsigned owner)
{
    if (!block) block=pool_reserve(size,owner);
    if (block) copy_bytes(block,value,size);
    return block;
}

void finish_authentication(unsigned status,unsigned use_remote,unsigned handle,unsigned flags,
                           const Encryption *local,const Encryption *remote,
                           const PeerIdentity *identity,const Signing *signing)
{
    Peer *peer=find_peer(handle);
    if (!peer) return;
    if (!status) {
        peer->flags=(peer->flags & ~AUTHENTICATED) | ENCRYPTED | ((flags&4) ? AUTHENTICATED : 0);
        if (local || remote || identity || signing) {
            peer->flags|=BONDED;
            if (signing) {
                peer->signing.counter=signing->counter;
                copy_bytes(peer->signing.key,signing->key,16);
            }
            const Encryption *selected=use_remote ? remote : local;
            if (selected) replace_bond(peer,selected);
        } else peer->flags&=~BONDED;
    }
    Auth *auth=peer->auth;
    if (!auth) return;
    if (local) auth->local=store_component(auth->local,local,sizeof *local,0x4713);
    if (identity) auth->identity=store_component(auth->identity,identity,sizeof *identity,0x4712);
    if (signing) auth->signing=store_component(auth->signing,signing,sizeof *signing,0x4711);
    post_auth_result(status,handle,flags,remote);
}

typedef struct { Header header; Address peer; uint16_t handle; } Prompt;
static void fill_prompt(Prompt *msg,unsigned opcode,unsigned handle,const Peer *peer)
{
    msg->header=(Header){GAP_EVENT,0,opcode};
    copy_bytes(&msg->peer,&peer->address,sizeof(Address));
    msg->handle=handle;
}

void post_passkey_request(unsigned handle,unsigned modes)
{
    typedef struct { Prompt prompt; Byte input, display; } Request;
    Peer *peer=find_peer(handle);
    if (!peer) return;
    Request *msg=message_alloc(sizeof *msg);
    if (!msg) return;
    unsigned task=recipient(peer);
    fill_prompt(&msg->prompt,11,handle,peer);
    msg->input=modes&1;
    msg->display=(modes>>1)&1;
    message_send(task,msg);
}

void post_pairing_inputs(unsigned handle,const Byte *first,const Byte *second)
{
    typedef struct { Prompt prompt; Byte first[16], second[16]; } Inputs;
    Peer *peer=find_peer(handle);
    if (!peer) return;
    Inputs *msg=message_alloc(sizeof *msg);
    if (!msg) return;
    unsigned task=recipient(peer);
    fill_prompt(&msg->prompt,26,handle,peer);
    copy_bytes(msg->first,first,16);
    copy_bytes(msg->second,second,16);
    message_send(task,msg);
}

static __attribute__((noinline)) void discard_pending(void *request)
{
    pool_release(request);
    gap_routing.pending=NULL;
}

void release_gap_pending(void)
{
    if (gap_routing.pending) discard_pending(gap_routing.pending);
}

void post_sign_counter(unsigned handle,unsigned counter)
{
    typedef struct { Header header; Byte type; Address address; unsigned counter; } Update;
    Peer *peer=find_peer(handle);
    if (!peer) return;
    peer->signing.counter=counter;
    unsigned task=recipient(peer);
    Update *msg=message_alloc(sizeof *msg);
    if (!msg) return;
    msg->header=(Header){GAP_EVENT,0,9};
    msg->type=peer->address_type;
    copy_bytes(&msg->address,&peer->address,sizeof(Address));
    msg->counter=peer->signing.counter;
    message_send(task,msg);
}

static __attribute__((noinline)) unsigned send_requirements(unsigned handle,Byte flags)
{
    return send_security_packet(handle,2,&flags,encode_security_request);
}

unsigned request_link_security(unsigned handle,unsigned requirements)
{
    Peer *peer=find_peer(handle);
    if (!peer) return NOT_CONNECTED;
    if (peer->role!=PERIPHERAL) return WRONG_STATE;
    return send_requirements(handle,peer->auth ? peer->auth->config.requirements : (Byte)requirements);
}

unsigned restore_signing_info(unsigned handle,unsigned authenticated,const Signing *value)
{
    if (connectionless()) return WRONG_STATE;
    if (!value) return INVALID_PARAMETER;
    Peer *peer=find_peer(handle);
    if (!peer) return NOT_CONNECTED;
    if (authenticated) peer->flags|=AUTHENTICATED;
    copy_bytes(peer->signing.key,value->key,16);
    peer->signing.counter=value->counter;
    return 0;
}

static __attribute__((noinline)) unsigned disconnect_owned(unsigned task,unsigned handle,unsigned reason)
{
    Peer *peer=find_peer(handle);
    if (!peer) return WRONG_STATE;
    if (peer->task!=task) return 3;
    return issue_disconnect(handle,reason);
}

unsigned disconnect_gap_link(unsigned task,unsigned handle,unsigned reason)
{
    if (handle!=0xfffe && handle!=0xffff)
        return disconnect_owned(task,handle,reason);
    Initiator *initiator=gap_routing.initiator;
    Cancel cancel=initiator ? initiator->cancel : NULL;
    unsigned result=cancel ? cancel(task,handle,reason) : WRONG_STATE;
    if (handle==0xfffe) return result;
    if (result) result=disconnect_next_peer(task,reason);
    if (!result) {
        gap_routing.disconnect_task=task;
        gap_routing.reason=reason;
    }
    return result;
}

unsigned hid_advertising_param(unsigned index,unsigned value)
{
    if (index>66 || value==0xffff) return INVALID_PARAMETER;
    if (index==17) gap_rotation_period(value);
    else if (index==58) gap_controller_param58(value);
    else if (index==59) gap_controller_param59((Byte)value);
    gap_parameters[index]=value;
    return 0;
}

void reset_gap_task(unsigned task)
{
    reset_gap_parameters();
    reset_gap_advertising();
    reset_gap_initiator();
    reset_gap_controller();
    gap_runtime.address_type=0;
    gap_runtime.task=NO_TASK;
    gap_runtime.enabled=0;
    gap_controller_task=NO_TASK;
    le_task=task;
    register_gap_handler(task,5);
}

/* HCI event dispatch. The scheduler returns one event bit per invocation.
 * For each incoming message the destination is either a task that takes
 * ownership of it, or NO_TASK, in which case GAP releases it locally. */
typedef struct {
    uint16_t interval, latency, timeout;
    Byte accuracy;
} Timing;
typedef struct {
    Byte kind, event, subevent, status;
    uint16_t handle;
    Byte role, type;
    Address peer;
    union {
        Timing basic;
        struct { Address local_private, peer_private; Timing timing; } enhanced;
    };
} Established;
typedef struct {
    Byte kind, event, subevent, status;
    uint16_t handle, minimum, maximum, latency, timeout;
} IntervalRequest;
typedef union {
    struct { Byte kind, event, subevent, status; uint16_t opcode, reserved; Byte *data; };
    struct { uint16_t header, handle; } link;
    Established connected;
    Disconnect disconnect;
    IntervalRequest request;
} ControllerMessage;
_Static_assert(offsetof(Established,enhanced.timing)==26 &&
               offsetof(ControllerMessage,data)==8,"controller events");

extern void *take_task_message(unsigned);
extern unsigned release_task_message(void *), post_delayed_bits(unsigned,unsigned,unsigned);
extern unsigned random_address_type(unsigned,const Address *);
extern unsigned query_le_buffers(void);
extern void configure_le_buffers(unsigned,unsigned);
extern unsigned reject_intervals(unsigned,unsigned);
extern unsigned accept_intervals(unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,unsigned);
extern void sync_established(void *), sync_lost(void *), scan_timed_out(unsigned);
extern unsigned make_private_address(Byte *,Address *);

static void advertise(unsigned action,void *message)
{
    Rotation *rotation=gap_routing.rotation;
    if (rotation && rotation->advertise) rotation->advertise(action,message);
}

static void observe(unsigned index,void *message)
{
    Observer *observer=gap_routing.observer;
    if (observer && observer->report[index]) observer->report[index](message);
}

static void connection_complete(Established *event)
{
    unsigned task=gap_runtime.task;
    unsigned role=event->role ? PERIPHERAL : CENTRAL;
    if (role==PERIPHERAL) advertise(0,NULL);
    else if (gap_routing.pending) task=*(const Byte *)gap_routing.pending;

    /* Enhanced events may carry a resolved identity. The app receives
     * the identity address, but the peer table uses the peer's RPA. */
    int enhanced=event->subevent==10;
    int resolved=enhanced && (event->type&2);
    const Address *peer=resolved ? &event->enhanced.peer_private : &event->peer;
    unsigned type=resolved ? event->type&1 : random_address_type(event->type,&event->peer);
    if (!enhanced) event->type=type;
    Timing *timing=enhanced ? &event->enhanced.timing : &event->basic;
    post_connection_established(event->status,task,type,&event->peer,event->handle,role,
                                timing->interval,timing->latency,timing->timeout,timing->accuracy);
    if (!event->status)
        event->status=create_gap_peer(task,event->handle,1,event->type,peer,role,
                                      timing->interval,timing->latency,timing->timeout,23);
    release_gap_pending();
    unsigned waiting=gap_routing.disconnect_task;
    if (waiting && disconnect_next_peer(waiting,gap_routing.reason)) {
        if (event->status!=0x31)
            post_terminated(event->status,gap_routing.disconnect_task,event->handle,event->status,role);
        gap_routing.disconnect_task=0;
    }
}

static void negotiate_intervals(IntervalRequest *request)
{
    uint16_t low,high;
    hid_get_role(0x311,(uint8_t *)&low);
    hid_get_role(0x312,(uint8_t *)&high);
    if (request->minimum>high || request->maximum<low) {
        reject_intervals(request->handle,0x20);
        return;
    }
    if (request->minimum<low) request->minimum=low;
    if (request->maximum>high) request->maximum=high;
    accept_intervals(request->handle,request->minimum,request->maximum,
                     request->latency,request->timeout,0,0);
}

static int accepted(LinkEvent callback,ControllerMessage *msg)
{
    return callback && callback(msg->opcode,msg)==0;
}

static int command_complete(ControllerMessage *msg)
{
    unsigned code=msg->opcode;
    Byte *reply=msg->data;
    switch (code) {
    case 0x1009: /* Read BD_ADDR */
        if (!reply[0]) copy_bytes(&gap_runtime.local,reply+1,sizeof(Address));
        if (gap_runtime.ready!=1) return 1;
        if (reply[0]) {
            gap_runtime.ready=0;
            post_gap_ready(reply[0]);
        } else {
            gap_runtime.ready=2;
            query_le_buffers();
        }
        return 0;
    case 0x2002: /* LE Read Buffer Size */
        if (!reply) return 1;
        if (!reply[0]) {
            gap_runtime.packet_size=reply[1]|(reply[2]<<8);
            gap_runtime.buffers=reply[3];
        }
        if (gap_runtime.ready!=2) return 1;
        gap_runtime.ready=reply[0] ? 0 : 3;
        if (!reply[0]) configure_le_buffers(gap_runtime.packet_size,gap_runtime.buffers);
        post_gap_ready(reply[0]);
        return 0;
    case 0x2005:
        post_address_change(reply[0]);
        return 0;
    case 0x200b: case 0x2041:
        return gap_routing.observer && accepted(gap_routing.observer->command,msg);
    case 0x200c: return reply[0]!=0;
    case 0x200e:
        return gap_routing.initiator && accepted(gap_routing.initiator->event,msg);
    default:
        /* Advertising parameters, data, enable and extended settings. */
        if ((code>=0x2006 && code<=0x200a) || (code>=0x2036 && code<=0x2039) ||
            (code>=0x203e && code<=0x2040) || code==0x2051 || code==0x2052) {
            Rotation *rotation=gap_routing.rotation;
            return rotation && rotation->complete && rotation->complete(msg)==0;
        }
        return 1;
    }
}

static int command_status(ControllerMessage *msg)
{
    if (msg->opcode==0x2013 && gap_runtime.pending_handle!=0xffff)
        return gap_routing.peripheral && accepted(gap_routing.peripheral->event,msg);
    if (msg->opcode==0x200d || msg->opcode==0x2019 || msg->opcode==0x2013)
        return gap_routing.initiator && accepted(gap_routing.initiator->event,msg);
    return 1;
}

static int le_meta_event(ControllerMessage *msg)
{
    switch (msg->subevent) {
    case 1: case 10: connection_complete(&msg->connected); break;
    case 2: observe(0,msg); break;
    case 11: observe(1,msg); break;
    case 13: observe(2,msg); break;
    case 15: observe(3,msg); break;
    case 3: case 12: case 24:
        return dispatch_gap_link_event(msg->opcode,msg->subevent,msg)==0;
    case 6: negotiate_intervals(&msg->request); break;
    case 14: sync_established(msg); break;
    case 16: sync_lost(msg); break;
    case 17: scan_timed_out(0); break;
    case 18: advertise(1,NULL); return 1;
    case 19: advertise(2,msg); return 1;
    default: return 1;
    }
    return 0;
}

static unsigned destination(ControllerMessage *msg)
{
    unsigned task=gap_controller_task;
    if (msg->kind==0xa2) {
        task=gap_runtime.task;
        if (dispatch_gap_link_event(msg->link.handle,0xffff,msg)) return NO_TASK;
    } else if (msg->kind==0x91) {
        switch (msg->event) {
        case 5: finish_gap_disconnect(&msg->disconnect); return NO_TASK;
        case 14: if (!command_complete(msg)) return NO_TASK; break;
        case 15: if (!command_status(msg)) return NO_TASK; break;
        case 62: if (!le_meta_event(msg)) return NO_TASK; break;
        }
    }
    return task;
}

unsigned gap_task_events(unsigned task,unsigned events)
{
    (void)task;
    if (events&0x8000) {
        ControllerMessage *message;
        while ((message=take_task_message(le_task))) {
            unsigned recipient_task=destination(message);
            if (recipient_task==NO_TASK) release_task_message(message);
            else message_send(recipient_task,message);
        }
        return events^0x8000;
    }
    if (events&1) {
        observe(0,NULL);
        return events^1;
    }
    if (events&2) {
        advertise(1,NULL);
        return events^2;
    }
    if (events&4) {
        if (gap_routing.advertising) {
            gap_runtime.enabled=1;
            advertise(1,NULL);
        }
        Address next;
        make_private_address(gap_runtime.identity,&next);
        install_private_address(&next);
        if (gap_parameters[17]) post_delayed_bits(le_task,4,gap_parameters[17]*1600u);
        return events^4;
    }
    return 0;
}

/* Public address is also returned when the caller requests it explicitly
 * while the active advertiser is using a private address. */
const Address *current_gap_address(unsigned public_only)
{
    if(!public_only && gap_runtime.address_type) return &gap_pending_address;
    return &gap_runtime.local;
}

unsigned current_gap_address_type(void) { return gap_runtime.address_type; }
const Byte *gap_identity_key(void) { return gap_runtime.identity; }
const Byte *gap_signing_key(void) { return gap_runtime.signing; }
unsigned gap_signing_counter(void) { return *gap_runtime.counter; }

static __attribute__((noinline)) void apply_register_observer(Observer *observer)
{
    gap_routing.observer=observer;
}
void register_observer(Observer *observer)
{
    apply_register_observer(observer);
}

static __attribute__((noinline)) void apply_register_initiator(Initiator *initiator)
{
    gap_routing.initiator=initiator;
}
void register_initiator(Initiator *initiator)
{
    apply_register_initiator(initiator);
}

static __attribute__((noinline)) void apply_register_broadcaster(Rotation *broadcaster)
{
    gap_routing.rotation=broadcaster;
}
void register_broadcaster(Rotation *broadcaster)
{
    apply_register_broadcaster(broadcaster);
}

static __attribute__((noinline)) void apply_register_peripheral(Peripheral *peripheral)
{
    gap_routing.peripheral=peripheral;
}
void register_peripheral(Peripheral *peripheral)
{
    apply_register_peripheral(peripheral);
}
