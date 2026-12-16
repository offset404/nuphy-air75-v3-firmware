#pragma once
#include "radio_abi.h"
#include "pairing.h"

/* Shared by the GAP task, GATT services and bond manager. This is the
 * host's per-peer record. The radio controller owns a separate Connection. */
typedef struct { Byte key[16]; Address address; Byte type; } PeerIdentity;
typedef struct {
    Byte phase, reserved;
    uint16_t handle;
    Pairing config;
    Encryption *local;
    PeerIdentity *identity;
    Signing *signing;
} Auth;
typedef struct Security Security;
typedef struct {
    Byte task, reserved;
    uint16_t handle;
    Byte flags, address_type;
    Address address;
    Byte role, reserved13;
    uint16_t interval,latency,timeout,mtu,reserved22;
    Signing signing;
    Encryption *bond;
    uint16_t timer,reserved50;
    Security *security;
    Auth *auth;
} Peer;
_Static_assert(sizeof(Peer)==60 && offsetof(Peer,bond)==44 &&
               offsetof(Peer,timer)==48 && offsetof(Peer,auth)==56,"peer record");
_Static_assert(sizeof(PeerIdentity)==23 && offsetof(PeerIdentity,address)==16 &&
               offsetof(PeerIdentity,type)==22,"peer identity");
extern Byte max_peers,max_subscriptions;
extern Peer *peers;
Peer *find_peer(unsigned handle);
void visit_peers(void (*callback)(const Peer *));
unsigned create_gap_peer(unsigned task,unsigned handle,unsigned flags,unsigned type,
                         const Address *,unsigned role,unsigned interval,unsigned latency,
                         unsigned timeout,unsigned mtu);
void finish_authentication(unsigned status,unsigned use_remote,unsigned handle,unsigned flags,
                           const Encryption *,const Encryption *,const PeerIdentity *,const Signing *);
void release_security_state(Peer *);
unsigned retire_peer(unsigned);
unsigned connection_mode(unsigned);
