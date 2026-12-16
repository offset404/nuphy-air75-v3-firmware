#pragma once
#include "peer.h"

/* The same 64-byte slot accepts pairing features and the two coordinates of
 * a P-256 public key. Only the first eight bytes describe negotiated features. */
typedef struct {
    Byte io,oob,requirements,key_size;
    uint16_t distribution,reserved;
    Byte unused[56];
} PairFeatures;
typedef struct {
    Byte check[16],reserved[16],shared[32],remote[64],local[64],private_key[64];
} SecContext;

struct Security {
    uint16_t handle;
    Byte initiator,state,task,method,flags,round;
    Byte tk[16],key[16];
    PairFeatures *requested;
    Byte confirm[16],random[16],peer_confirm[16],peer_random[16];
    union { Pairing *configuration,*config; };
    Encryption *local,*remote;
    PeerIdentity *identity;
    Signing *signing;
    union { SecContext *extra,*context; };
};

typedef struct {
    void (*generate)(Byte *public_key,Byte *private_key);
    unsigned (*derive)(const Byte *x,const Byte *y,const Byte *private_key,Byte *secret);
    unsigned (*f4)(const Byte *,const Byte *,const Byte *,unsigned,Byte *);
    void (*reserved)(void);
    void (*f5)(const Byte *,const Byte *,const Byte *,unsigned,const Byte *,unsigned,const Byte *,Byte *,Byte *);
    void (*f6)(const Byte *,const Byte *,const Byte *,const Byte *,const Byte *,unsigned,const Byte *,unsigned,const Byte *,Byte *);
} SmpEcc;
extern const SmpEcc *smp_ecc;
_Static_assert(sizeof(Security)==132 && offsetof(Security,requested)==0x28 &&
               offsetof(Security,configuration)==0x6c && offsetof(Security,extra)==0x80 &&
               sizeof(PairFeatures)==64 && sizeof(SecContext)==256,"security session layout");
_Static_assert(offsetof(SecContext,remote)==64 && offsetof(SecContext,local)==128 &&
               offsetof(SecContext,private_key)==192 && offsetof(SmpEcc,f6)==20,"pairing hooks");

typedef struct {
    unsigned (*packet)(Peer *,unsigned,const Byte *);
    void (*advance)(Security *);
    union {
        unsigned (*encrypt)(unsigned,const Byte *,unsigned,const Byte *,unsigned);
        unsigned (*lookup)(unsigned,const Byte *,unsigned);
    };
} SecurityOps;
extern SecurityOps *initiator_ops,*responder_ops;
