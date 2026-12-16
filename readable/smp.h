#pragma once
#include "security.h"
#include "scheduler.h"

/* Fixed-channel Security Manager opcodes. Status codes below belong to the
 * host API. Pairing Failed has a separate one-byte reason on the wire. */
enum {
    PAIR_REQUEST=1, PAIR_RESPONSE, PAIR_CONFIRM, PAIR_RANDOM, PAIR_FAILED,
    ENCRYPTION_INFO, CENTRAL_ID, IDENTITY_INFO, IDENTITY_ADDRESS, SIGNING_INFO,
    SECURITY_REQUEST, PUBLIC_KEY, DHKEY_CHECK, KEYPRESS,
    SMP_CHANNEL=6, SMP_OWNER=0x53, SMP_BAD_KEY_SIZE=0x12, SMP_NO_MEMORY=0x13,
    SMP_BAD_FIELDS=0x18
};
typedef unsigned (*SmpEncoder)(const Byte *,Byte *);
extern unsigned encode_pair_request(const Byte *,Byte *),encode_pair_response(const Byte *,Byte *);
extern unsigned encode_pair_failure(const Byte *,Byte *);
extern unsigned send_pair_confirm(Security *),send_pair_request(Security *),send_public_key(Security *);
extern void low_fill(void *,unsigned,unsigned);
extern unsigned bond_gap_parameter(unsigned);

unsigned send_security_packet(unsigned handle,unsigned size,const Byte *input,SmpEncoder encode);
unsigned fail_pairing(unsigned handle,const Byte *reason);
void get_pair_features(const Security *,PairFeatures *);
unsigned pairing_key_size(const Security *);
void legacy_confirm(Security *,const Byte *tk,const Byte *random,Byte *confirm);
unsigned derive_dhkey(Security *);
unsigned start_key_encryption(unsigned,const Byte *,unsigned,const Byte *,unsigned);
