/* Alternative C model only. This file is not part of the exact image. */
/* Message records prepared for the two controller queues. Padding follows the
 * firmware ABI. Only fields that are written by the original are filled. */
#include <stdint.h>
#include <stddef.h>
typedef uint8_t byte;
typedef uint16_t half;
typedef uint32_t word;
/* bind message_alloc 31d8c */
/* bind message_send 31e3a */
/* bind le_task 20006dd8 */
/* bind security_task 20006ddb */
/* bind copy_bytes 200004b8 */
extern void *message_alloc(word size);
extern unsigned message_send(word task,void *p);
extern byte le_task, security_task;
extern void copy_bytes(void *dst,const void *src,word size);
enum { LE_EVENT=0x3e91, SECURITY_EVENT=0x3e92 };

/* own post_connection_update 3efe4 */
void post_connection_update(byte status,half link,half interval,half latency,half timeout)
{
    typedef struct { half event; byte type,status; half link,interval,latency,timeout; } Update;
    Update *p = message_alloc(sizeof *p);
    if (!p) return;
    p->event = LE_EVENT;
    p->type = 3;
    p->status = status;
    p->link = link;
    p->interval = interval;
    p->latency = latency;
    p->timeout = timeout;
    message_send(le_task,p);
}

/* own post_remote_features 3f044 */
void post_remote_features(byte status,half link,const byte *features)
{
    typedef struct { half event; byte type,status; half link; byte features[8]; } Feature;
    Feature *p = message_alloc(sizeof *p);
    if (!p) return;
    p->event = SECURITY_EVENT;
    p->status = status;
    p->link = link;
    p->type = 4;
    copy_bytes(p->features,features,8);
    message_send(le_task,p);
}

/* own post_request_05 3f0aa */
void post_request_05(half link,const byte *nonce,half id)
{
    typedef struct { half event; byte type,pad; half link; byte nonce[8]; half id; } Request;
    Request *p = message_alloc(sizeof *p);
    if (!p) return;
    p->event = SECURITY_EVENT;
    p->link = link;
    p->type = 5;
    copy_bytes(p->nonce,nonce,8);
    p->id = id;
    message_send(security_task,p);
}

typedef struct { half event; byte type,pad; half link, first,second,third,fourth; } LinkValues;
#define POST_VALUES(name,tag) \
    void name(half link, half first, half second, half third, half fourth) { \
        LinkValues *p = message_alloc(sizeof *p); \
        if (!p) return; \
        p->event = LE_EVENT; \
        p->type = tag; \
        p->link = link; \
        p->first = first; \
        p->second = second; \
        p->third = third; \
        p->fourth = fourth; \
        message_send(le_task,p); \
    }
/* own post_link_parameters 3f10e */
POST_VALUES(post_link_parameters,6)
/* own post_link_lengths 3f1b0 */
POST_VALUES(post_link_lengths,7)

/* own post_phy 3f338 */
void post_phy(byte status,half link,byte tx,byte rx)
{
    typedef struct { half event; byte type,status; half link; byte tx,rx; } Phy;
    Phy *p=message_alloc(sizeof *p);
    if (!p) return;
    p->event=LE_EVENT;
    p->type=12;
    p->status=status;
    p->tx=tx;
    p->rx=rx;
    p->link=link;
    message_send(le_task,p);
}

/* own post_sync 3f390 */
void post_sync(const byte *data)
{
    typedef struct { half event; byte type,status; half id; byte sid,kind,address[6],phy,pad; half interval; byte accuracy; } Sync;
    Sync *p=message_alloc(sizeof *p);
    if (!p) return;
    p->event=LE_EVENT;
    p->type=14;
    p->status=data[1];
    p->id=(data[3]<<8)|data[2];
    p->sid=data[4];
    p->kind=data[5];
    copy_bytes(p->address,data+6,6);
    byte task=le_task;
    p->phy=data[12];
    p->interval=(data[14]<<8)|data[13];
    p->accuracy=data[15];
    message_send(task,p);
}

/* own post_advertising_end 3f4a6 */
void post_advertising_end(byte status,byte slot,half link,byte count)
{
    typedef struct { half event; byte type,status,slot,pad; half link; byte count; } AdvEnd;
    AdvEnd *p=message_alloc(sizeof *p);
    if(!p)return;
    p->event=LE_EVENT;
    p->slot=slot;
    p->type=18;
    p->status=status;
    p->count=count;
    p->link=link;
    message_send(le_task,p);
}

/* own post_scanner 3f4fe */
void post_scanner(byte slot,byte kind,const byte *address)
{
    typedef struct {byte destination,event,type,slot,kind,address[6];} Scanner;
    Scanner *p=message_alloc(sizeof *p);
    if(!p)return;
    p->destination=0x91;
    p->event=0x3e;
    p->slot=slot;
    p->kind=kind;
    p->type=19;
    copy_bytes(p->address,address,6);
    message_send(le_task,p);
}

/* own post_disconnect 3f5b2 */
void post_disconnect(byte status,half link,byte reason)
{
    typedef struct {half event;byte status,pad;half link;byte reason;} Disconnect;
    Disconnect *p=message_alloc(sizeof *p);
    if(!p)return;
    p->event=0x591;
    p->status=status;
    p->reason=reason;
    p->link=link;
    message_send(le_task,p);
}

typedef struct {half event;byte type,pad;half link;byte status,value;} Security;
/* own post_security_state 3f5fa */
void post_security_state(byte status,half link,byte value)
{
    Security *p=message_alloc(sizeof *p);
    if(!p)return;
    p->event=SECURITY_EVENT;
    p->type=8;
    p->status=status;
    p->value=value;
    p->link=link;
    message_send(security_task,p);
}

/* own post_version 3f64a */
void post_version(byte status,half link,byte version,half maker,half subversion)
{
    typedef struct {half event;byte status,pad;half link;byte version,pad2;half maker,subversion;} Version;
    Version *p=message_alloc(sizeof *p);
    if(!p)return;
    p->event=0xc91;
    p->status=status;
    p->version=version;
    p->link=link;
    p->maker=maker;
    p->subversion=subversion;
    message_send(le_task,p);
}

/* own post_completion 3f6a4 */
void post_completion(half opcode,word n,const byte *value)
{
    typedef struct {half event;byte length,pad;half opcode;byte *data;byte tail[];} Packet;
    _Static_assert(offsetof(Packet,tail)==12,"RV32 packet header");
    Packet *p=message_alloc(sizeof *p+n);
    if(!p)return;
    p->length=n;
    p->opcode=opcode;
    p->event=0xe91;
    p->data=p->tail;
    copy_bytes(p->tail,value,n);
    message_send(le_task,p);
}

/* own post_command_status 3f706 */
void post_command_status(byte status,half opcode)
{
    typedef struct {half event;byte status,credits;half opcode;} Status;
    Status *p=message_alloc(sizeof *p);
    if(!p)return;
    p->event=0xf91;
    p->status=status;
    p->credits=1;
    p->opcode=opcode;
    message_send(le_task,p);
}

/* own post_security_refresh 3f78c */
void post_security_refresh(byte status,half link)
{
    Security *p=message_alloc(sizeof *p);
    if(!p)return;
    p->event=SECURITY_EVENT;
    p->type=48;
    p->status=status;
    p->link=link;
    message_send(security_task,p);
}
