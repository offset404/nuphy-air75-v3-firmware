/* GAP parameters and small controller-side services. Only the documented
 * width and observed role of each field are used. Parameter numbers match
 * the runtime getter at 0x3402a and setter at 0x34576. */
#include "radio_abi.h"
#include "peer.h"

typedef struct {
    unsigned pending[2];
    void (*callbacks[4])(void);
    uint16_t parameters[4];
    Byte task, reason;
} SignalState;
typedef struct {
    Byte ready, reserved, address_type, task;
    uint16_t flags, pending_handle;
    Byte reserved8[4];
    Byte *identity, *signing;
    uint32_t *counter;
    Byte tail[8];
} GapState;
typedef struct {
    Byte event, status, opcode, reserved;
    uint16_t handle;
    Byte reason, role;
} Terminated;
_Static_assert(sizeof(GapState)==32 && offsetof(GapState,identity)==12 &&
               sizeof(Terminated)==8 && offsetof(SignalState,task)==32,"GAP state layout");

extern SignalState gap_signal;
extern GapState gap_state;
extern Byte le_task, gap_roles;
extern uint16_t gap_parameters[68];
extern void *message_alloc(unsigned);
extern unsigned message_send(unsigned,void *);
extern void pool_release(void *);
extern void copy_bytes(void *,const void *,unsigned);
extern void fill_bytes(void *,unsigned,unsigned);
extern unsigned next_random_word(void);
extern void role_apply_connection(unsigned,const uint16_t *,unsigned);
extern unsigned low_interval(unsigned);
extern unsigned ble_all_equal(const void *,unsigned,unsigned);
extern unsigned query_controller_address(void);

void reset_gap_parameters(void)
{
    /* Indices 3/4 bound the advertising interval. Index 17 determines
     * the rotation period. The last halfword is outside the public range. */
    static const uint16_t defaults[68] = {
        0,180,16384,160,160,16,16,80,
        80,16,16,16,16,2000,0,0,
        0,900,48000,7,16,1,0xff81,0,
        0,127,1,1,0,0,0,0,
        0,1,16,16,0,0,1,80,
        80,2000,0,0,0,80,80,16,
        16,16,16,2000,0,0,0,160,
        160,0,460,0,0,20,1,0,
        0,0,0xff81,0xffff
    };
    gap_signal.task=gap_signal.reason=0;
    for (unsigned i=0;i<4;i++) gap_signal.callbacks[i]=NULL;
    gap_signal.pending[0]=gap_signal.pending[1]=0;
    copy_bytes(gap_parameters,defaults,sizeof defaults);
}

void post_terminated(unsigned status,unsigned task,unsigned handle,unsigned reason,unsigned role)
{
    Terminated *msg=message_alloc(sizeof *msg);
    if (!msg) return;
    msg->event=0xd0;
    msg->status=status;
    msg->opcode=6;
    msg->handle=handle;
    msg->reason=reason;
    msg->role=role;
    message_send(task,msg);
}

/* The byte count at these call sites is at most 255. */
void gap_random_bytes(Byte *dest,unsigned count)
{
    for (unsigned i=0;i<count;) {
        unsigned word=next_random_word();
        dest[i++]=word>>8;
        if (i<count) dest[i++]=word;
    }
}

static __attribute__((noinline)) void send_parameters(unsigned handle)
{
    role_apply_connection(handle,gap_signal.parameters,le_task);
    gap_state.pending_handle=0xffff;
}

void submit_pending_parameters(void)
{
    unsigned handle=gap_state.pending_handle;
    if (handle!=0xffff) send_parameters(handle);
}

const Byte *find_ad_field(unsigned type,uint16_t *size,unsigned length,const Byte *data)
{
    *size=0;
    if (!data) return NULL;
    uint16_t offset=0;
    while (offset<length) {
        unsigned field=data[offset];
        unsigned type_index=offset+1;
        if (!field || type_index+field>length) break;
        Byte current=data[type_index];
        if (!low_interval(current)) break;
        /* Preserve the last valid field size on a failed lookup. */
        *size=field-1;
        if (current==type) return data+type_index+1;
        /* At 0x33598 the original advances by the length field alone.
         * This reuses the last value byte as the next length. */
        offset+=field;
    }
    return NULL;
}

static void initialize_block(Byte *block)
{
    if (ble_all_equal(block,0xff,16)==1 || ble_all_equal(block,0,16)==1)
        gap_random_bytes(block,16);
}

void gap_attach_identity(Byte *identity,Byte *signing,uint32_t *counter)
{
    gap_state.identity=identity;
    gap_state.signing=signing;
    gap_state.counter=counter;
    initialize_block(signing);
    initialize_block(identity);
}

unsigned gap_start(unsigned task,unsigned roles)
{
    fill_bytes((Byte *)&gap_state,0,sizeof gap_state);
    gap_state.task=task;
    gap_roles=roles;
    gap_state.ready=query_controller_address()==0;
    return gap_state.ready ? 0 : 0x12;
}

enum { STATIC=1, NON_RESOLVABLE=2, RESOLVABLE=3 };

unsigned set_random_address_type(unsigned type,Address *address)
{
    if (!type || !address) return 0;
    Byte *top=&address->octet[5];
    if (type==STATIC) *top|=0xc0;
    if (type==NON_RESOLVABLE) *top&=0x3f;
    if (type==RESOLVABLE) *top=(*top&0x3f)|0x40;
    return 1;
}

unsigned random_address_type(unsigned random,const Address *address)
{
    if (!random || !address) return 0;
    unsigned bits=address->octet[5]&0xc0;
    if (bits==0xc0) return STATIC;
    return bits==0x40 ? RESOLVABLE : NON_RESOLVABLE;
}

void release_link_data(Peer *peer)
{
    Auth *auth=peer->auth;
    if (!auth) return;
    if (auth->local) pool_release(auth->local);
    if (auth->identity) pool_release(auth->identity);
    if (auth->signing) pool_release(auth->signing);
    pool_release(auth);
    peer->auth=NULL;
}
