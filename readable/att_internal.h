#pragma once
#include "peer.h"

/* Host-side ATT scheduler ABI. Structures containing pointers are not wire PDUs. */
enum {
    ATT_BAD_HANDLE=1, ATT_UNSUPPORTED=6, ATT_NOT_FOUND=10, ATT_INTERNAL=14,
    ATT_MEMORY=17, ATT_PENDING=22, ATT_TIMEOUT=23,
    ATT_FIND=4, ATT_WRITE=18, ATT_PREPARE=22, ATT_COMMIT=24,
    ATT_NOTIFY=27, ATT_INDICATE=29, ATT_CONFIRM=30, ATT_WRITE_CMD=0x52,
    ATT_IDLE=255, ATT_EXPIRED=254, ATT_FREE_HANDLE=0xffff,
    ATT_FRAGMENTS=15
};
typedef struct { uint16_t handle,size; Byte *data; Byte signed_write,command; } AttValue;
typedef struct { uint16_t handle,offset,length,pad; Byte *data; } Fragment;
typedef struct { uint16_t connection,pad; Fragment parts[ATT_FRAGMENTS]; } Prepared;
typedef struct { uint16_t handle; Byte timer,task,pending,pad; } Transaction;
typedef struct { uint16_t start,end; Byte size,uuid[16]; } AttRange;
typedef struct { uint16_t start,end; Byte size,uuid[2],pad; uint16_t length,pad2; Byte *value; } FindValue;
typedef union {
    Byte bytes[24];
    void *pointers[6];
    uint16_t words[12];
    AttValue write;
    Fragment fragment;
    FindValue find;
    AttRange range;
    struct { Byte method,pad; uint16_t handle; Byte code; } error;
    struct { uint16_t count; Byte format,pad; Byte *data; } info;
    struct { uint16_t *handles; uint16_t count; } multiple;
} AttData;
typedef struct { Byte kind,status; uint16_t connection; Byte opcode,pad[3]; AttData body; } AttEvent;
typedef struct { Byte signed_write,command,opcode,pad; uint16_t length,reserved; Byte *data; } AttPdu;
#include "att_record.h"
typedef struct { uint16_t count; Byte key_size,pad; Attr *records; } Service;
typedef struct ServiceNode { struct ServiceNode *next; Service service; } ServiceNode;
typedef unsigned (*Authorizer)(unsigned,Attr *,unsigned);
typedef struct {
    unsigned (*read)(unsigned,Attr *,Byte *,uint16_t *,unsigned,unsigned,unsigned);
    unsigned (*write)(unsigned,Attr *,Byte *,unsigned,unsigned,unsigned);
    Authorizer authorize;
} Methods;
typedef struct {
    uint16_t length;
    Byte registered,pad;
    void *cccd;
    Byte *scratch;
    ServiceNode *head;
    Prepared *prepared;
    Transaction *transactions;
    void *methods;
} AttTables;
_Static_assert(sizeof(AttEvent)==32 && sizeof(Fragment)==12 && sizeof(Prepared)==184 &&
               sizeof(Transaction)==6 && sizeof(Attr)==16 && offsetof(AttTables,methods)==24,"ATT layout");
extern AttTables att_tables;
typedef struct { union { uint16_t length,count; }; uint16_t stride; Byte *data; } AttResponse;
extern AttResponse att_response;
extern const Byte gap_standard_uuids[];
extern void *pool_reserve(unsigned,unsigned), *message_alloc(unsigned);
extern void pool_release(void *),copy_bytes(void *,const void *,unsigned),low_fill(void *,unsigned,unsigned);
extern unsigned message_send(unsigned,void *);
extern unsigned get_att_mtu(unsigned), check_link_parameters(unsigned,unsigned,unsigned);
extern unsigned service_length(unsigned),service_key_size(unsigned),hid_client_config(unsigned,void *);
extern Methods *lookup_methods(unsigned);
extern Authorizer lookup_authorizer(unsigned);
extern unsigned att_uuid_equal(const Byte *,unsigned,const Byte *,unsigned);
unsigned post_to_peer(unsigned,unsigned,unsigned,const AttData *);
Byte *allocate_att(unsigned,unsigned,unsigned,uint16_t *,unsigned);
Transaction *transaction_for(unsigned);
void indication_timeout(unsigned argument);
unsigned send_indication(unsigned,AttValue *,unsigned,unsigned);
Attr *bond_first_attribute(unsigned,unsigned,const Byte *,unsigned,uint16_t *);
static inline unsigned get16(const Byte *p) { return p[0] | p[1]<<8; }
static inline void put16(Byte *p,unsigned value) { p[0]=value; p[1]=value>>8; }
static inline unsigned standard_type(const Attr *a) { return a->type.size==2 ? get16(a->type.uuid):0; }

extern struct {
    Byte queue,subscriber,unused[2];
    AttType service;
    uint16_t next_handle;
    Byte task,properties;
} att_defaults;
extern struct { Attr attrs[4]; Methods methods; } gatt_core_service;
