#pragma once
#include <stdint.h>

/* Callback tables installed by the HID task and consumed by the BLE role. */
typedef struct {
    void (*passcode)(const uint8_t *,unsigned,unsigned,unsigned);
    void (*state)(unsigned handle, unsigned event, unsigned status);
    void (*exchange)(const uint8_t *,unsigned,const uint8_t *,const uint8_t *);
} BondCallbacks;
typedef struct {
    void (*state)(unsigned,uint8_t *);
    void (*rssi)(unsigned,int);
} RoleCallbacks;
_Static_assert(sizeof(BondCallbacks)==12 && sizeof(RoleCallbacks)==8,"callback layouts");
extern unsigned hid_start_role(unsigned,const BondCallbacks *,const RoleCallbacks *);
extern unsigned hid_set_role(unsigned,unsigned,const void *);
extern unsigned hid_set_bond(unsigned,unsigned,const void *);
extern unsigned hid_get_role(unsigned,uint8_t *);
extern unsigned hid_advertising_param(unsigned,unsigned);
