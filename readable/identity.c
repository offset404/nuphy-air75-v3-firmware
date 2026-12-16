/* Link-layer address initialization and controller callbacks. */
#include "radio_abi.h"

extern RadioConfig ble_config;
extern Address public_address, static_address, private_address;
extern void copy_bytes(void *,const void *,unsigned);
extern unsigned random_range16(unsigned,unsigned),random_range32(unsigned,unsigned);
extern unsigned radio_block_operation(const Byte *,const Byte *,Byte *);

typedef struct {
    int (*poll)(void);
    void (*update)(unsigned);
} ControllerOps;
extern ControllerOps controller_ops;
extern void (*controller_service)(void);
extern void controller_start(void),controller_update(unsigned),controller_process(void);
extern int controller_poll(void);

void register_controller(void)
{
    controller_start();
    controller_ops.poll=controller_poll;
    controller_ops.update=controller_update;
    controller_service=controller_process;
}

/* The block engine consumes the random part most significant byte first.
 * In the six-byte address both halves are little endian. */
void make_resolvable_address(const Byte key[16], Address *out)
{
    unsigned random=random_range32(1,0x3ffffe) | 0x400000;
    _Alignas(4) Byte input[16]={0}, hash[16]={0};
    input[13]=random>>16;
    input[14]=random>>8;
    input[15]=random;
    radio_block_operation(key,input,hash);
    *out=(Address){{hash[15],hash[14],hash[13],random,random>>8,random>>16}};
}

static inline void generate_address(Address *out,Byte kind)
{
    unsigned high,low;
    do {
        high=random_range16(0,0x3fff);
        low=random_range32(0,UINT32_MAX);
    } while ((!low && !high) || (low==UINT32_MAX && high==0x3fff));
    *out=(Address){{low,low>>8,low>>16,low>>24,high,(high>>8)|kind}};
}

static inline int same_address(const Address *a,const Address *b)
{
    for (unsigned i=0;i<6;i++)
        if (a->octet[i]!=b->octet[i]) return 0;
    return 1;
}

void initialize_addresses(void)
{
    copy_bytes(&public_address,&ble_config.address,sizeof public_address);
    generate_address(&static_address,0xc0);
    do {
        generate_address(&private_address,0);
    } while (same_address(&public_address,&private_address));
}
