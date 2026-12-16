/* Radio timing, interrupts and channel measurement. These routines are
 * copied to RAM before first use. Volatile accesses preserve the peripheral
 * read and write sequence. Register roles are inferred from those accesses. */
#include "radio_hw.h"

typedef struct {
    uint8_t flags, kind, address[6];
} PeerAddress;
typedef struct PeerNode {
    PeerAddress peer;
    struct PeerNode *next;
} PeerNode;

typedef struct {
    uint32_t command, status, reserved08[4], data[4], parameter[4];
} BlockEngine;

extern PeerNode *radio_peers;
extern unsigned (*link_clock)(void);
extern uint32_t radio_period, rollover_count, radio_controller;
extern volatile Countdown *radio_timer;
extern volatile uint8_t radio_scan_timeout, radio_adv_timeout;
extern int equal_bytes(const void *,const void *,unsigned);
extern void radio_transmit_window(unsigned phy,unsigned length);
extern void radio_select(unsigned channel_or_frequency,unsigned flags);
extern void radio_operation(unsigned operation);
extern void low_fill(void *,unsigned,unsigned);

_Static_assert(sizeof(PeerAddress)==8 && offsetof(PeerNode,next)==8,"address list");
_Static_assert(offsetof(BlockEngine,data)==24 && offsetof(BlockEngine,parameter)==40,
               "16-byte block engine");

unsigned radio_has_peer(PeerAddress peer)
{
    for (PeerNode *p=radio_peers; p; p=p->next)
        if (p->peer.kind==(peer.kind & 1) && equal_bytes(p->peer.address,peer.address,6)==1)
            return 1;
    return 0;
}

static uint32_t le32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}

static inline volatile BlockEngine *engine(void)
{
    return (volatile BlockEngine *)(uintptr_t)radio_controller;
}

unsigned radio_run_block(const uint8_t parameter[16],const uint8_t input[16],uint8_t out[16])
{
    engine()->command = 0x100;
    __asm__ volatile("nop; nop; nop; nop" ::: "memory");
    volatile BlockEngine *b = engine();
    b->command = 0;
    for (unsigned i=0; i<4; ++i) b->parameter[i] = le32(parameter+4*i);
    for (unsigned i=0; i<4; ++i) b->data[i] = le32(input+4*i);
    b->status &= ~2u;
    b->status |= 1;
    b->command |= 1;
    while (b->status & 1) __asm__ volatile("nop" ::: "memory");
    /* The original performs one volatile read per returned byte. */
    for (unsigned i=0; i<16; ++i) out[i] = b->data[i/4] >> (8*(i%4));
    return 0;
}

enum { RX_TIMEOUT=0x2000, WAITING=0x80, ARMED=0x40 };

__attribute__((noinline)) void radio_modem_events(void)
{
    volatile Modem *m=radio_modem;
    if (m->rx_status & 0x40) {
        m->rx_status &= ~0x60u;
        if (radio_link.decode_options==0x80)
            radio_link.decode_options = engine()->command & 0x40;
        if (radio_link.exchange_done & ARMED) {
            radio_link.timestamp=link_clock();
            radio_link.exchange_done &= (uint8_t)~ARMED;
        }
        if (!(radio_link.wait & ARMED)) {
            radio_link.pending=1;
            radio_timer->acknowledge=RX_TIMEOUT;
            radio_link.wait=WAITING|ARMED;
            radio_timer->timeout=radio_link.rx_timeout;
        }
    }
    m=radio_modem;
    if (m->rx_status & 0x10) {
        m->rx_status &= ~0x10u;
        radio_link.wait=1;
    }
    if (m->rx_status & 0x80) {
        m->rx_status &= ~0x80u;
        radio_link.wait=1;
    }
    volatile BlockEngine *b=engine();
    if (b->status & 2) {
        b->status &= ~2u;
        b->status &= ~1u;
    }
}

__attribute__((interrupt)) void radio_irq_a(void) { radio_modem_events(); }

void radio_finish_packet(void)
{
    while (!(radio_link.exchange_done & 1) && !(radio_link.receive_done & 1)) {
        if (!radio_timer->timeout) {
            (void)radio_link.pending;
            radio_link.pending=0;
            return;
        }
    }
    radio_link.wait=0;
    radio_link.pending=0;
}

unsigned radio_decode(uint8_t *packet,unsigned mode,uint8_t *level,int16_t *offset)
{
    if (radio_modem->rx_status & 0x20) return 1;
    if (level) *level=radio_modem->measurement>>15;
    if (offset) {
        /* Signed ten-bit sample in bits 14..5. Average toward zero. */
        int measured=(int)(radio_modem->measurement>>5 & 1023);
        if (measured & 512) measured-=1024;
        *offset = *offset ? (measured + *offset)/2 : measured;
    }
    if (mode && packet[1]) {
        if (!(radio_link.decode_options & 0x40)) return 2;
        uint8_t footer=packet[9+packet[1]];
        if ((footer & 0x6f)!=1) return 6;
        if (footer & 0x80) return 14;
    }
    radio_link.rx_source=(radio_modem->rx_status>>27)&3;
    return 0;
}

static inline void start_modem(void)
{
    radio_modem->control |= 1u<<23;
    radio_modem->flags &= ~3u;
}

void radio_turnaround(unsigned mode,unsigned phy,unsigned length)
{
    volatile Countdown *t=radio_timer;
    if (mode==0) {
        while (t->timeout) {}
        radio_link.sent=0;
        radio_transmit_window(phy,length);
        start_modem();
        radio_link.pending=0;
        radio_link.receive_done=0;
        radio_timer->command=2;
    } else if (mode==3) {
        start_modem();
    } else if (mode==1) {
        uint32_t saved=t->interrupts;
        t->interrupts=saved & ~RX_TIMEOUT;
        __asm__ volatile("fence.i" ::: "memory");
        t=radio_timer;
        t->acknowledge=RX_TIMEOUT;
        radio_link.wait=WAITING;
        t->timeout=!(radio_modem->control & 0x3000) ? 406 :
                   (radio_modem->control & 0x3000)==0x2000 ? 1086 : 446;
        t->interrupts=saved;
    }
    while (!(radio_link.sent & 1)) {
        if (radio_link.reply & 1) {
            radio_link.wait=0;
            break;
        }
        if (!radio_timer->timeout) break;
    }
}

/* Offsets 0x58 and 0x60 expose 16-bit counters. Access only the low half. */
static inline volatile uint16_t *counter(volatile Modem *modem, unsigned offset)
{
    return (volatile uint16_t *)((uintptr_t)modem+offset);
}

int radio_scan_channels(int threshold,uint8_t mask[5])
{
    int8_t peak[40];
    low_fill(peak,0x81,sizeof peak);
    radio_operation(13);
    volatile Modem *m=radio_modem;
    m->address=0;
    m->detector |= 0x3f;
    m->reserved3c[8]=(m->reserved3c[8]&~511u) | ((unsigned)threshold&511);
    m->control &= ~0x3000u;
    m->control &= ~0x180u;
    m->control = (m->control & ~0x180u) | 0x100;
    radio_bank->enables |= 0x330000;
    radio_timer->mode=0xd9;
    int strongest=-127;
    for (unsigned channel=0; channel<40; ++channel) {
        uint8_t bit = 1u << (channel%8);
        uint8_t *group = &mask[channel/8];
        if (!(*group & bit)) continue;
        *counter(m,0x58)=0;
        *counter(m,0x60)=0;
        radio_bank->path_b &= ~2u;
        m->control=(m->control & ~127u) | channel;
        m->shape |= 0x40000;
        unsigned last=0;
        do {
            radio_timer->timeout=600;
            if (last!=*counter(m,0x60)) {
                if (peak[channel] < (int8_t)(m->measurement>>15))
                    peak[channel]=m->measurement>>15;
                last=(uint8_t)*counter(m,0x60);
            }
        } while (radio_timer->timeout && *counter(m,0x58)<5);
        m->shape &= ~0x40000u;
        if (peak[channel]>threshold) *group &= ~bit;
        if (peak[channel]>strongest) strongest=peak[channel];
    }
    return strongest;
}

static unsigned completion_delay(volatile Countdown *t)
{
    if (radio_modem->control & 0x3000) return 0x76;
    unsigned extended=t->mode & 0x20;
    unsigned length=radio_link.rx[1];
    if (!length) return 0x67;
    if (extended || length>3) return 0x75;
    return 0x67 + 4*length;
}

__attribute__((noinline)) void radio_timer_events(void)
{
    volatile Countdown *t=radio_timer;
    if ((t->interrupts & 0x4000) && (t->acknowledge & 0x4000)) {
        t->reserved68[0]=UINT32_MAX;
        ++rollover_count;
        t->acknowledge=0x4000;
    }
    if (t->acknowledge & 8) {
        radio_link.sent |= 1;
        radio_link.wait=WAITING;
        t->acknowledge=8;
    }
    if (t->acknowledge & 1) {
        radio_link.receive_done |= 1;
        t->acknowledge=1;
    }
    if ((t->acknowledge & 4) || (t->acknowledge & 2)) {
        if (t->acknowledge & 4) {
            t->reserved10[3]=completion_delay(t);
            radio_link.exchange_done |= 1;
            t->acknowledge=4;
        } else {
            radio_link.reply |= 1;
            t->acknowledge=2;
        }
        radio_modem->flags=(radio_modem->flags & ~3u) | 1;
    }
    if (t->acknowledge & 0x1000) {
        if (radio_scan_timeout & 16) radio_scan_timeout |= 32;
        else if ((radio_scan_timeout&15)==2 || (radio_scan_timeout&15)==3)
            radio_scan_timeout=4;
        t->acknowledge=0x1000;
    }
    if (t->acknowledge & RX_TIMEOUT) {
        if (radio_link.wait & WAITING) radio_link.wait=1;
        t->acknowledge=RX_TIMEOUT;
    }
    if (t->acknowledge & 0x8000) {
        if (radio_adv_timeout&1) radio_adv_timeout |= 2;
        else if (radio_adv_timeout&4) radio_adv_timeout |= 8;
        t->acknowledge=0x8000;
    }
}

__attribute__((interrupt)) void radio_irq_b(void) { radio_timer_events(); }

__attribute__((noinline)) void radio_hop_step(void)
{
    unsigned step=(exchange.reserved0d+radio_link.probe_delay)&31;
    exchange.reserved0d=step;
    radio_link.channel=step;
    uint32_t mask = (uint32_t)radio_link.reserved30[0] |
           (uint32_t)radio_link.reserved30[1]<<8 |
           (uint32_t)radio_link.reserved30[2]<<16 |
           (uint32_t)radio_link.reserved30[3]<<24;
    if (mask & (1u<<step)) return;
    /* RV32 REMU with zero divisor returns the unmodified numerator. */
    uint8_t count=exchange.reserved11[0];
    if (count) step%=count;
    for (unsigned channel=0; channel<32; ++channel)
        if ((mask & (1u<<channel)) && !step--) {
            radio_link.channel=channel;
            break;
        }
}

static inline unsigned elapsed(unsigned now, unsigned then)
{
    return now-then+(now<then ? radio_period : 0);
}

void radio_follow_hops(void)
{
    if (radio_link.pending) return;
    unsigned now=link_clock();
    if (now==exchange.anchor) return;
    unsigned units=elapsed(now,exchange.anchor)>>5;
    if (units<radio_link.probe_period) return;
    do {
        radio_hop_step();
        unsigned period=radio_link.probe_period;
        exchange.anchor+=period*32;
        units-=period;
    } while (units>=radio_link.probe_period);
    radio_select(radio_link.channel,0);
}

unsigned radio_probe_ready(void)
{
    unsigned now=link_clock();
    if (now==exchange.anchor) return 0;
    unsigned delta=elapsed(now,exchange.anchor);
    unsigned units=delta>>5;
    while (units>=radio_link.probe_period) {
        radio_hop_step();
        unsigned period=radio_link.probe_period;
        uint32_t next=exchange.anchor+period*32;
        if (next<exchange.anchor || next>=radio_period) next-=radio_period;
        exchange.anchor=next;
        units-=period;
    }
    return units*32+(delta&31);
}

static __attribute__((noinline)) void wait_for_sample(void)
{
    while (!(radio_bank->coarse & (1u<<26)) || !(radio_bank->coarse & (1u<<25)))
        if (!radio_timer->timeout) return;
}

void radio_sample_wait(void)
{
    radio_timer->timeout=6000;
    wait_for_sample();
}
