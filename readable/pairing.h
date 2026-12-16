#pragma once
#include <stdint.h>
#include <stddef.h>

/* Byte-for-byte shared by the persistent bond records and GAP messages.
 * marker is persistent metadata and has no meaning to the link controller. */
typedef struct {
    uint8_t key[16];
    uint16_t diversifier;
    uint8_t random[8],size,marker;
} Encryption;
typedef struct {
    uint8_t key[16];
    uint32_t counter;
} Signing;
typedef struct {
    uint8_t io,oob,data[16],requirements,reserved19;
    uint16_t distribution;
    uint8_t reserved22[2],key_size,tail[3];
} Pairing;
typedef struct { uint16_t handle,reserved; Pairing config; } AuthRequest;
_Static_assert(sizeof(Encryption)==28 && offsetof(Encryption,marker)==27 &&
               sizeof(Signing)==20 && offsetof(Signing,counter)==16,"key layout");
_Static_assert(sizeof(AuthRequest)==32 && offsetof(AuthRequest,config.requirements)==22 &&
               offsetof(AuthRequest,config.key_size)==28,"pairing message");

unsigned start_authentication(const AuthRequest *,const void *response);
unsigned restore_bond(unsigned handle,unsigned authenticated,const Encryption *,unsigned activate);
unsigned supply_passkey(unsigned number,unsigned handle);
unsigned restore_signing_info(unsigned handle,unsigned authenticated,const Signing *);
unsigned request_link_security(unsigned handle,unsigned requirements);
unsigned disconnect_gap_link(unsigned task,unsigned handle,unsigned reason);
