/* Security Manager block operations. The radio primitive accepts big-endian
 * blocks. Reverse octet strings at BLE field boundaries, not across fields.
 * Temporary blocks use the same pool and allocation order as the controller. */
#include "security.h"

enum { BLOCK=16, OWNER=0x53, NO_MEMORY=19 };
typedef struct { Byte key[BLOCK],in[BLOCK],out[BLOCK]; } BlockJob;
extern void *pool_reserve(unsigned,unsigned),pool_release(void *);
extern void copy_bytes(void *,const void *,unsigned),reverse_sequence(void *,const void *,unsigned);
extern void low_fill(void *,unsigned,unsigned);
extern unsigned radio_block_operation(const Byte *,const Byte *,Byte *);
extern const Byte smp_reduction[BLOCK];

void smp_xor_block(const Byte *a,const Byte *b,Byte *out)
{
    for (unsigned i=0;i<BLOCK;i++) out[i]=a[i]^b[i];
}
void smp_shift_block(const Byte *in,Byte *out)
{
    Byte carry=0;
    for (int i=BLOCK-1;i>=0;i--) {
        out[i]=(in[i]<<1)|carry;
        carry=in[i]>>7;
    }
}
void smp_pad_block(const Byte *in,Byte *out,unsigned n)
{
    for (unsigned i=0;i<BLOCK;i++) out[i]=i<n ? in[i] : i==n ? 0x80:0;
}
static inline void double_block(const Byte *in,Byte *out,Byte *scratch)
{
    if (*in&0x80) {
        smp_shift_block(in,scratch);
        smp_xor_block(scratch,smp_reduction,out);
    } else smp_shift_block(in,out);
}
unsigned smp_subkeys(const Byte *key,Byte *first,Byte *second)
{
    Byte *block=pool_reserve(BLOCK,OWNER);
    Byte *scratch=pool_reserve(BLOCK,OWNER);
    unsigned status=NO_MEMORY;
    if (block && scratch) {
        low_fill(scratch,0,BLOCK);
        status=radio_block_operation(key,scratch,block);
        if (!status) {
            double_block(block,first,scratch);
            double_block(first,second,scratch);
        }
    }
    if (block) pool_release(block);
    if (scratch) pool_release(scratch);
    return status;
}
void smp_mix_block(Byte *out,const Byte *mask)
{
    for (unsigned i=0;i<BLOCK;i++) out[i]^=mask[i];
}

unsigned smp_ah(const Byte *irk,const Byte *random,Byte *hash)
{
    BlockJob *job=pool_reserve(sizeof *job,OWNER);
    if (!job) return NO_MEMORY;
    low_fill(job,0,sizeof *job);
    reverse_sequence(job->key,irk,BLOCK);
    reverse_sequence(job->in+13,random,3);
    unsigned status=radio_block_operation(job->key,job->in,job->out);
    reverse_sequence(hash,job->out+13,3);
    pool_release(job);
    return status;
}

unsigned smp_c1(const Byte *key,const Byte *random,const Byte *response,const Byte *request,
                unsigned initiator_type,const Byte *initiator,unsigned responder_type,
                const Byte *responder,Byte *confirm)
{
    BlockJob *job=pool_reserve(sizeof *job,OWNER);
    if (!job) return NO_MEMORY;
    low_fill(job,0,sizeof *job);
    reverse_sequence(job->key,key,BLOCK);
    Byte p1[BLOCK],p2[BLOCK];
    reverse_sequence(p1,response,7);
    reverse_sequence(p1+7,request,7);
    p1[14]=responder_type!=0;
    p1[15]=initiator_type!=0;
    low_fill(p2,0,BLOCK);
    reverse_sequence(p2+4,initiator,6);
    reverse_sequence(p2+10,responder,6);
    reverse_sequence(job->in,random,BLOCK);
    smp_mix_block(job->in,p1);
    unsigned status=radio_block_operation(job->key,job->in,job->out);
    if (!status) {
        copy_bytes(job->in,job->out,BLOCK);
        smp_mix_block(job->in,p2);
        status=radio_block_operation(job->key,job->in,job->out);
        reverse_sequence(confirm,job->out,BLOCK);
    }
    pool_release(job);
    return status;
}

unsigned smp_s1(const Byte *key,const Byte *first,const Byte *second,Byte *out)
{
    BlockJob *job=pool_reserve(sizeof *job,OWNER);
    if (!job) return NO_MEMORY;
    reverse_sequence(job->key,key,BLOCK);
    reverse_sequence(job->in,first,8);
    reverse_sequence(job->in+8,second,8);
    unsigned status=radio_block_operation(job->key,job->in,job->out);
    reverse_sequence(out,job->out,BLOCK);
    pool_release(job);
    return status;
}

unsigned smp_cmac(const Byte *key,const Byte *message,unsigned size,Byte *tag,unsigned length)
{
    Byte *k1=pool_reserve(BLOCK,OWNER);
    Byte *k2=pool_reserve(BLOCK,OWNER);
    unsigned status=NO_MEMORY;
    if (k1 && k2 && !(status=smp_subkeys(key,k1,k2))) {
        Byte *chain=pool_reserve(BLOCK,OWNER);
        Byte *last=pool_reserve(BLOCK,OWNER);
        if (!chain || !last) status=NO_MEMORY;
        else {
            Byte work[BLOCK];
            uint16_t full=size ? (size-1)/BLOCK:0;
            const Byte *tail=message+full*BLOCK;
            if (!size || size%BLOCK) {
                smp_pad_block(tail,work,size%BLOCK);
                smp_xor_block(work,k2,last);
            } else smp_xor_block(tail,k1,last);
            low_fill(chain,0,BLOCK);
            for (unsigned i=0;i<full && !status;i++) {
                smp_xor_block(chain,message+BLOCK*i,work);
                status=radio_block_operation(key,work,chain);
            }
            if (!status) {
                smp_xor_block(chain,last,work);
                status=radio_block_operation(key,work,chain);
                copy_bytes(tag,chain,length);
            }
        }
        if (chain) pool_release(chain);
        if (last) pool_release(last);
    }
    if (k1) pool_release(k1);
    if (k2) pool_release(k2);
    return status;
}
