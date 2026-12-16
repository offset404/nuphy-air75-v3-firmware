#pragma once
#include <stdint.h>
#include "role_callbacks.h"
#include <stddef.h>

/* Flash items occupy six slots per identity, plus a separate subscription
 * item. Unknown bytes are retained on read-modify-write. */
typedef struct {
    uint8_t address[6], alternate[6];
    uint16_t flags;
    uint8_t remove, address_type;
} BondRecord;
typedef struct {
    uint16_t handle;
    uint8_t value, reserved;
} BondSubscription;
typedef struct {
    uint8_t kind, status, event, reserved;
    uint16_t handle;
    uint8_t auth, pad;
    const uint8_t *local_key, *signing, *peer_key, *identity;
} BondUpdate;
typedef struct {
    uint8_t state, auth, io, distribution, oob, reserved[3];
    uint32_t passcode;
} BondRole;
typedef struct {
    uint8_t reserved0c[3], resolve, filter, selected, reserved12[2];
    BondRecord *records;
    uint8_t remove_all, capacity, task, reserved1b, deferred[7], deferred_flags;
    BondRole central, peripheral;
    uint8_t subscriptions_dirty, reserved3d[3];
    struct Attr *cursor;
    BondUpdate *pending;
    const void *secure_context;
    const BondCallbacks *central_callbacks, *peripheral_callbacks;
} BondState;
typedef struct {
    uint8_t commit, failure_action, retry, central_mode, option, key_size, peripheral_mode, refresh;
} BondSettings;

_Static_assert(sizeof(BondRecord)==16 && offsetof(BondRecord,address_type)==15,"bond item");
_Static_assert(sizeof(BondSubscription)==4 && sizeof(BondRole)==12,"bond record fields");
_Static_assert(offsetof(BondState,records)==8 && offsetof(BondState,central)==0x18 &&
               offsetof(BondState,pending)==0x38 && sizeof(BondState)==0x48,"bond globals");

extern BondState bonds;
extern BondSettings bond_settings;
