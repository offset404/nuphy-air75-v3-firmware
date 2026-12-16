#pragma once
#include <stddef.h>
#include "radio_abi.h"

typedef struct {
    Byte selected;
    Address channels[3];
    Byte reserved[6], linked, flags, metadata[21];
} ChannelRecord;

_Static_assert(sizeof(ChannelRecord)==48 && offsetof(ChannelRecord,linked)==25,"record");
extern ChannelRecord radio_record;
extern Byte radio_channel;
extern void update_record(void *),refresh_record(void);
extern unsigned cfg_load_record(void *);
extern int test_link(unsigned);
