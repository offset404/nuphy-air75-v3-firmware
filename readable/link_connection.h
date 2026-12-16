#pragma once
#include "ble_host.h"
#include "radio_hw.h"
extern void copy_bytes(void *,const void *,unsigned);
enum { CENTRAL=0, PERIPHERAL=1, IDLE=1, COMPLETE=128, PARAM_REQUEST=0x40, PHY_REQUEST=0x55,
       POWER_REQUEST=0x85, LENGTH_REQUEST=0x50, PING_REQUEST=0x4a, SCA_REQUEST=0x75 };
static inline void ll_read_features(Connection *c)
{
    copy_bytes(c->peer,c->packet+3,8);
    c->negotiated[0]=c->supported[0] & (c->peer[0] | 0x87830d0);
    c->negotiated[1]=c->supported[1] & (c->peer[1] | 0x10);
}
