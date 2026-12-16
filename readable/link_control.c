/* BLE link-layer control PDUs, scanner state and hardware context loading.
 * The packet includes a two-byte header, opcode at 2, payload at 3.
 * Names and the direction of the two counter pairs are inferred. */
#include "link_connection.h"
extern unsigned ll_limits(Connection *), next_random_word(void);
extern int equal_bytes(const void *,const void *,unsigned);
extern unsigned radio_power_code(int);
extern int radio_power_level(unsigned);
unsigned ll_features_response(Connection *c)
{
    if (c->rx_length!=9 || c->state!=0x30) return 1;
    ll_read_features(c);
    c->state=IDLE;
    c->error=0;
    c->events|=32;
    c->flags|=COMPLETE;
    return 0;
}
unsigned ll_features_request(Connection *c)
{
    if (c->role!=PERIPHERAL || c->rx_length!=9) return 1;
    if (c->state==IDLE) {
        ll_read_features(c);
        c->state=0x31;
    } else c->pending|=16;
    c->flags|=COMPLETE;
    return 0;
}
unsigned ll_channel_map(Connection *c)
{
    if (c->role!=PERIPHERAL || c->rx_length!=8) return 1;
    const uint8_t *p=c->packet;
    copy_bytes(c->map,p+3,5);
    c->instant=p[8] | p[9]<<8;
    c->flags|=COMPLETE|2;
    return 0;
}
static unsigned be32(const uint8_t *p)
{
    return ((unsigned)p[0]<<24) | (p[1]<<16) | (p[2]<<8) | p[3];
}
unsigned ll_encryption_request(Connection *c)
{
    if (c->role!=PERIPHERAL || c->rx_length!=23) return 1;
    const uint8_t *p=c->packet;
    copy_bytes(c->random,p+3,8);
    c->ediv[0]=p[11]; c->ediv[1]=p[12];
    uint32_t words[2];
    words[0]=next_random_word();
    words[1]=next_random_word();
    copy_bytes(c->generated,words,8);
    c->material[3]=be32(p+13);
    c->material[2]=be32(p+17);
    c->material[1]=be32(c->generated);
    c->material[0]=be32(c->generated+4);
    c->local_iv=words[0]*0x343fdu+0x269ec3u;
    c->iv[0]=p[21] | p[22]<<8 | p[23]<<16 | ((unsigned)p[24]<<24);
    c->iv[1]=c->local_iv;
    c->state=0x21;
    return 0;
}
unsigned ll_power_request(Connection *c)
{
    if (c->rx_length!=4) return 1;
    const uint8_t *p=c->packet;
    unsigned mask=p[3];
    int invalid=!mask || (mask & (mask-1)) || mask>8;
    if (invalid || p[5]==0x7e) {
        c->error=invalid ? 0x20 : 0x1e;
        c->opcode=0x23;
        c->pending|=2;
        return 0;
    }
    unsigned phy=1;
    while (mask>1) { ++phy; mask>>=1; }
    c->phy=phy;
    int step=(int8_t)p[4];
    if (step) {
        int target=c->power+step;
        if (step<0 && target<c->minimum) target=c->minimum;
        if (step>0 && target>c->maximum) target=c->maximum;
        c->delta=target-c->power;
        c->drive=radio_power_code((int8_t)target);
        int actual=radio_power_level(c->drive);
        c->delta=actual-c->power;
        c->power=actual;
        c->drive=radio_power_code(actual);
        c->levels[c->phy-1]=c->power;
    }
    c->loss=c->signal>c->reference ? c->signal-c->reference : 0;
    c->remote_level=p[5];
    if (c->state==0x85) c->loss=255;
    else if (c->state!=IDLE) {
        c->pending|=0x2000;
        return 0;
    }
    c->state=0x86;
    return 0;
}
unsigned ll_length_response(Connection *c)
{
    if (c->rx_length!=9 || c->state!=0x50) return 1;
    if (ll_limits(c)) c->reject|=1;
    else {
        c->error=0;
        c->events|=0x100;
    }
    c->flags|=COMPLETE;
    c->state=IDLE;
    return 0;
}
unsigned ll_length_request(Connection *c)
{
    if (c->rx_length!=9 || !(c->negotiated[0]&32) || ll_limits(c)==1) return 1;
    if (c->state==IDLE) c->state=0x51;
    else c->pending|=128;
    return 0;
}

typedef struct Seen {
    uint8_t reserved,type,address[6];
    struct Seen *next;
} Seen;
_Static_assert(offsetof(ScanJob,buffer)==68 && sizeof(Seen)==12,"scan state");
extern volatile Countdown *radio_timer;
extern uint8_t *radio_scan_job, radio_scan_task, seen_count;
extern Seen *seen_head;
extern unsigned cancel_work(unsigned),clear_task_bits(unsigned,unsigned);
extern void radio_operation(unsigned),radio_idle(void),radio_receive_window(unsigned,unsigned,unsigned);
extern void *pool_reserve(unsigned,unsigned);
extern void pool_release(void *);

void radio_restart_scan(void)
{
    ScanJob *job=(ScanJob *)radio_scan_job;
    if (radio_link.mode==5 || radio_link.mode==3) {
        if (!radio_link.previous_valid) {
            radio_link.previous_mode=6;
            radio_link.previous_valid=1;
        }
        return;
    }
    radio_timer->timeout=0;
    radio_timer->acknowledge=0x2000;
    radio_link.wait=0;
    radio_operation(6);
    radio_modem->address=0x8e89bed6;
    radio_modem->code=0x555555;
    if (job->next_phy!=255) {
        job->phy=job->next_phy;
        job->next_phy=255;
    }
    radio_timer->direction|=1;
    job->action=0xa1;
    radio_link.mode=6;
    radio_link.exchange_done=0;
    radio_link.wait=0;
    radio_receive_window(job->phy==2 ? 2 : 0,255,0);
    radio_bank->path_b&=~2u;
    radio_modem->control=(radio_modem->control & ~127u) | (job->channel&127);
    radio_link.pending=0;
    radio_link.receive_done=0;
    radio_timer->command=1;
    radio_modem->control&=~0x180u;
    radio_modem->control=(radio_modem->control&~0x180u)|0x100;
    radio_bank->enables|=0x330000;
    radio_timer->mode=0xd9;
}
void radio_stop_scan(void)
{
    if (radio_link.previous_mode==2) radio_link.previous_valid=0;
    if (radio_link.mode==8 || radio_link.mode==7) {
        radio_link.previous_mode=radio_link.mode;
        radio_link.previous_valid=1;
    }
    radio_idle();
    ScanJob *job=(ScanJob *)radio_scan_job;
    job->action=job->active=job->enabled=0;
    pool_release(job->buffer);
    job->count=0;
    job->buffer=job->tail=NULL;
    clear_task_bits(radio_scan_task,4);
    clear_task_bits(radio_scan_task,8);
    for (int i=1;i>=0;--i) if (job->work[i]!=255) {
        cancel_work(job->work[i]);
        job->work[i]=255;
    }
}
unsigned scan_remember(const Seen *device)
{
    Seen *last=NULL;
    for (Seen *s=seen_head;s;s=s->next) {
        if (s->type==device->type && equal_bytes(s->address,device->address,6)==1)
            return 1;
        last=s;
    }
    Seen *s=pool_reserve(sizeof(Seen),599);
    if (!s) return 0;
    s->type=device->type;
    copy_bytes(s->address,device->address,6);
    if (!seen_head) seen_head=s;
    else if (last) last->next=s;
    s->next=NULL;
    ++seen_count;
    return 1;
}
void scan_forget_all(void)
{
    for (Seen *s=seen_head;s;) {
        Seen *next=s->next;
        pool_release(s);
        s=next;
    }
    seen_head=NULL;
    seen_count=0;
}

extern uint32_t radio_controller;
extern unsigned radio_run_block(const uint8_t *,const uint8_t *,uint8_t *);
unsigned radio_block_operation(const uint8_t *parameter,const uint8_t *input,uint8_t *output)
{
    volatile Countdown *timer=radio_timer;
    timer->mode&=~128u;
    radio_operation(13);
    timer->mode|=128;
    radio_run_block(parameter,input,output);
    return 0;
}
static inline __attribute__((always_inline)) void pulse(void)
{
    radio_timer->mode&=~128u;
    __asm__ volatile ("nop\n\tnop" ::: "memory");
    radio_timer->mode|=128;
}
typedef struct {
    uint32_t control,reserved,iv[2],counter[2],material[8];
} BlockEngine;
static __attribute__((noinline)) void load_context(unsigned mode,const Connection *c,
                                                   const uint32_t *counter)
{
    volatile BlockEngine *engine=(volatile BlockEngine *)radio_controller;
    engine->control=(mode<<5)|128;
    engine->counter[0]=counter[0];
    engine->counter[1]=counter[1];
    for (unsigned i=0;i<8;++i) engine->material[i]=c->material[i];
    engine->iv[0]=c->iv[0];
    engine->iv[1]=c->iv[1];
    engine->control|=64;
}
unsigned radio_rx_context(unsigned mode,const Connection *c)
{
    pulse();
    load_context(mode,c,c->rx_counter);
    return 0;
}
unsigned radio_tx_context(unsigned mode,const Connection *c)
{
    pulse();
    load_context(mode,c,c->tx_counter);
    radio_link.decode_options=128;
    return 0;
}

/* Called before scanning. No list release is performed at this entry. */
void ble_clear_current(void)
{
    seen_head=NULL;
    seen_count=0;
}
