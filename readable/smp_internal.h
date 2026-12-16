#pragma once
#include "smp.h"

extern void *pool_reserve(unsigned,unsigned),pool_release(void *);
extern void copy_bytes(void *,const void *,unsigned);
extern int equal_bytes(const void *,const void *,unsigned);
extern unsigned current_gap_address_type(void);
extern const Address *current_gap_address(unsigned);

unsigned send_pair_response(Security *);
unsigned send_pair_random(Security *);
unsigned send_dhkey_check(Security *);
unsigned send_encryption_info(unsigned,const Byte *);
unsigned send_identity_key(unsigned,const Byte *);
unsigned send_identity_address(unsigned,unsigned,const Byte *);
unsigned send_signing_key(unsigned,const Byte *);
unsigned send_master_identity(unsigned,unsigned,const Byte *);
unsigned smp_s1(const Byte *,const Byte *,const Byte *,Byte *);
