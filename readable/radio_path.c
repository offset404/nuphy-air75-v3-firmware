/* Air75 radio controller setup, timer windows and probe completion.
 * Register and field names describe the observed operations, not a
 * vendor specification. Preserve the order of volatile read/modify/write. */
#include "radio_hw.h"
#include "rf_link.h"

typedef struct {
    volatile uint32_t *tx_on, *tx_off;
    uint32_t tx_mask;
    volatile uint32_t *rx_on, *rx_off;
    uint32_t rx_mask;
} FrontEnd;

extern FrontEnd *radio_front_end;
extern volatile Countdown *radio_timer;
extern volatile uint32_t radio_irq_enable;
extern uint32_t radio_controller, radio_period;
extern uint8_t radio_drive, radio_options;
extern uint16_t received_count;
extern uint8_t *radio_buffers, *radio_scan_job, *radio_adv_job;
extern void radio_restart_scan(void), radio_restart_adv(void);
extern void radio_set_defaults(void), radio_build_curve(void), radio_trim_latch(void);
extern void radio_aux_start(void), enable_controller_flag(void);
extern void radio_irq_a(void), radio_irq_b(void);
extern unsigned radio_exchange_start(const uint8_t *,unsigned,unsigned,unsigned);
extern unsigned radio_probe_ready(void), radio_decode(uint8_t *,unsigned,uint8_t *,int16_t *);
extern void radio_turnaround(unsigned,unsigned,unsigned), radio_maintenance(void);
extern void set_hook_slot(void (*)(void),unsigned);
extern unsigned set_task_events(unsigned, unsigned);
extern unsigned random_range8(unsigned, unsigned), random_range16(unsigned, unsigned);
extern uint32_t (*link_clock)(void);
extern void low_fill(void *,unsigned,unsigned), copy_bytes(void *,const void *,unsigned);
extern void *pool_reserve(unsigned,unsigned);
extern void pool_release(void *);

enum { TWO_WAY=1, CHANNEL_FLAG=2, REPLY=8, DIRECT_TUNING=0x40, KEEP_ID=0x80 };
enum { PROBING=2, SCAN_MODE=6, ADV_MODE=7, EXCHANGE_MODE=8 };
enum { SENT=1, RECEIVED=2, TIMEOUT=17, NO_REPLY=18 };

static inline void field(volatile uint32_t *word, uint32_t mask, uint32_t replacement)
{
    *word=(*word & ~mask) | replacement;
}

static inline unsigned phy(void)
{
    return (radio_link.options>>4) & 3;
}

static __attribute__((noinline)) void assign_irqs(unsigned timer)
{
    if (timer) {
        *(volatile uint8_t *)0xe000e052=21;
        *(volatile uint32_t *)0xe000e068=(uintptr_t)radio_irq_b | 1u;
    } else {
        *(volatile uint8_t *)0xe000e053=20;
        *(volatile uint32_t *)0xe000e06c=(uintptr_t)radio_irq_a | 1u;
    }
}

void radio_restore_path(void)
{
    volatile Modem *m=radio_modem;
    m->control |= 0x800000;
    m->control |= 0x10000000;
    m->delay=0x1d0;
    uint32_t drive=radio_drive;
    m->flags=(drive<<25) | 0x80010e78;
    field(&m->flags,63u<<25,(drive & 63u)<<25);
    volatile uint8_t *unlock=(volatile uint8_t *)0x40001040;
    volatile uint16_t *ctrl=(volatile uint16_t *)0x40001022;
    *unlock=0x57;
    *unlock=0xa8;
    if (radio_drive<14) *ctrl &= ~16u;
    else *ctrl |= 16;
    radio_modem->sync=0x90083;
    assign_irqs(0);
}

/* Signed requested level -> discrete drive code. */
unsigned radio_power_code(int level)
{
    static const uint8_t nonnegative[]={13,15,19,23,29,41};
    if (level < -15) return 1;
    if (level < -11) return 2;
    if (level < -7) return 4;
    if (level < -4) return 7;
    if (level < -2) return 9;
    if (level < 0) return 11;
    return (unsigned)level<sizeof nonnegative ? nonnegative[level] : 61u;
}

void radio_transmit_window(unsigned format, unsigned length)
{
    FrontEnd *f=radio_front_end;
    if (f) {
        *f->rx_off |= f->rx_mask;
        *f->tx_on |= f->tx_mask;
    }
    volatile Modem *m=radio_modem;
    unsigned delay=radio_link.tx_offset;
    if (format==1) {
        m->control &= ~0x3000u;
        delay += 158 + (length+11)*4;
    } else if (format & 2) {
        field(&m->control,0x3000,0x2000);
        field(&m->control,0xc000,format==3 ? 0x4000 : 0);
        unsigned bits=(length+2)*8;
        delay += 190 + (format==3 ? (bits+215)*2 : (bits+74)*8);
    } else {
        field(&m->control,0x3000,0x1000);
        delay += 158 + (length+10)*8;
    }
    uint32_t saved=radio_timer->interrupts;
    radio_timer->interrupts=saved & ~0x2000u;
    /* Stock has one settling pair per format path. The common request
     * sequence uses one copy after the interrupt-mask write. */
    __asm__ volatile ("nop\n\tnop" ::: "memory");
    radio_timer->acknowledge=0x2000;
    radio_link.wait=0x80;
    radio_timer->timeout=delay*2;
    radio_timer->interrupts=saved;
}

static __attribute__((noinline)) void enable_receiver(void)
{
    FrontEnd *f=radio_front_end;
    if (f) {
        *f->tx_off |= f->tx_mask;
        *f->rx_on |= f->rx_mask;
    }
}

void radio_receive_window(unsigned format, unsigned length, unsigned override)
{
    enable_receiver();
    volatile Modem *m=radio_modem;
    unsigned alternate=radio_options & 1u;
    if (format & 2) {
        field(&m->control,0x3000,0x2000);
        m->sync=0x90086;
        m->gain=0x8301ff1;
        m->filter=0x31619;
        m->window=0x28de;
        m->shape=0x1006310;
        m->detector=alternate ? 0x3fa4df : 0x3722df;
        radio_link.rx_timeout=length*128+868;
    } else {
        m->sync=0x90083;
        m->gain=0x8101901;
        m->filter=0x31624;
        m->window=0x28be;
        m->shape=0x1006310;
        m->detector=alternate ? 0x3fa2ce : 0x3722d0;
        field(&m->control,0x3000,format==1 ? 0 : 0x1000);
        radio_link.rx_timeout=(length+5)*(format==1 ? 8u : 16u)+60;
    }
    if (override) radio_link.rx_timeout=override*2;
}

void radio_set_preamble(unsigned enabled, unsigned offset, unsigned pattern, unsigned option)
{
    if (enabled) *(volatile uint16_t *)0x40001018 |= 0x8000;
    radio_link.tx_offset=offset<<3;
    radio_modem->preamble=(pattern<<8) | enabled | (offset<<3) | 0x100000;
    radio_modem->preamble |= 4;
    field(&radio_modem->control,1u<<29,(uint32_t)(option!=0)<<29);
}

void radio_resume(void)
{
    if (radio_link.previous_mode==EXCHANGE_MODE) {
        Frame *f=(radio_link.options & TWO_WAY) ? exchange.frame : NULL;
        if (radio_exchange_start(f ? f->payload : NULL,f ? f->length : 0,
                                 exchange.expected_id,exchange.header))
            radio_link.previous_valid=1;
    }
    if (radio_link.previous_mode==SCAN_MODE) {
        if (!radio_scan_job[11]) return;
        radio_restart_scan();
    }
    if (radio_link.previous_mode==ADV_MODE && radio_adv_job[7]) radio_restart_adv();
}

static inline void standby(void)
{
    field(&radio_modem->control,0x180,0x80);
    radio_bank->enables &= ~0x320000u;
    radio_timer->mode=0x80;
}

void radio_idle(void)
{
    radio_timer->mode &= ~7u;
    radio_timer->command |= 8;
    if (radio_timer->command & 8)
        __asm__ volatile ("nop\n\tnop\n\tnop\n\tnop" ::: "memory");
    standby();
    FrontEnd *f=radio_front_end;
    if (f) {
        *f->tx_off |= f->tx_mask;
        *f->rx_off |= f->rx_mask;
    }
    radio_link.mode=0;
}

void radio_operation(unsigned mode)
{
    if (!(radio_timer->command & 3)) return;
    if (radio_link.mode==3) radio_link.notify(TIMEOUT,0,NULL);
    if (mode==SCAN_MODE || mode==ADV_MODE) {
        if (radio_link.previous_valid && radio_link.previous_mode==(mode==SCAN_MODE ? 6 : 3))
            radio_link.previous_valid=0;
        if (radio_link.mode==EXCHANGE_MODE) {
            radio_link.previous_mode=EXCHANGE_MODE;
            radio_link.previous_valid=1;
        }
    } else if (radio_link.mode>=SCAN_MODE && radio_link.mode<=EXCHANGE_MODE &&
               !radio_link.previous_valid) {
        radio_link.previous_mode=radio_link.mode;
        radio_link.previous_valid=1;
    }
    radio_idle();
}

static inline void enable_modem(void)
{
    radio_modem->control &= ~0x180u;
    field(&radio_modem->control,0x180,0x100);
    radio_bank->enables |= 0x330000;
}

void start_test_channel(unsigned channel, unsigned transmit, unsigned length, unsigned format)
{
    radio_operation(4);
    field(&radio_modem->flags,3,1);
    radio_timer->timeout=160;
    enable_modem();
    radio_timer->mode=0xda;
    radio_bank->path_b &= ~2u;
    field(&radio_modem->control,127,(channel & 127) | (transmit ? 64 : 0));
    radio_modem->address=transmit ? 0x71764129 : 0x8e89bed6;
    radio_modem->code=0x555555;
    radio_timer->packet=(uintptr_t)radio_link.tx;
    radio_link.sent=radio_link.reply=0;
    radio_timer->direction &= ~1u;
    radio_link.mode=4;
    radio_turnaround(0,format,length);
    FrontEnd *f=radio_front_end;
    if (f) *f->tx_off |= f->tx_mask;
    if (radio_link.reply & 1) ++received_count;
}

/* The stock transition test includes the high-to-low wrap from bit 31 to
 * bit 0. Six-bit runs are checked only within the 32-bit word. */
static int usable_address(uint32_t value)
{
    uint32_t edges=value ^ ((value>>1) | (value<<31));
    unsigned transitions=0;
    for (;edges;edges &= edges-1)
        if (++transitions>24) return 0;
    for (unsigned i=0;i<27;++i) {
        unsigned window=(value>>i)&63;
        if (window==0 || window==63) return 0;
    }
    return value!=(value & 255u)*0x1010101u;
}

uint32_t radio_new_address(void)
{
    for (unsigned attempts=0;attempts<255;++attempts) {
        uint32_t middle=random_range16(0,65535);
        uint32_t candidate=(middle<<8) | (middle & 1 ? 0xac0000ce : 0x6a0000e6);
        if (usable_address(candidate)) return candidate;
    }
    return 0x6a00ace6 | (random_range8(16,240)<<16);
}

void radio_prepare_timer(void)
{
    volatile Countdown *t=radio_timer;
    t->reserved10[1]=140;
    t->reserved10[3]=118;
    t->reserved10[5]=140;
    t->reserved10[7]=60;
    t->reserved10[9]=140;
    t->reserved10[11]=60;
    t->reserved10[13]=140;
    t->reserved10[15]=118;
    t->rx_packet=(uintptr_t)radio_link.rx;
    t->acknowledge=0xffff;
    t->interrupts=0xf00f;
    assign_irqs(1);
}

void refresh_radio_state(void)
{
    if (radio_link.mode==9 || radio_link.mode==4 || radio_controller!=0x4000c300) return;
    radio_operation(13);
    radio_prepare_timer();
    radio_set_defaults();
    radio_restore_path();
    radio_modem->control &= ~0x3000u;
    enable_modem();
    radio_timer->mode=0xdd;
    radio_build_curve();
    enable_controller_flag();
    radio_trim_latch();
    radio_aux_start();
    standby();
    radio_link.mode=0;
}

static __attribute__((noinline)) void map_banks(void)
{
    radio_options=0;
    radio_front_end=NULL;
    radio_controller=0x4000c300;
    radio_timer=(volatile Countdown *)0x4000c200;
    radio_bank=(volatile Radio *)0x4000d000;
    radio_modem=(volatile Modem *)0x4000c100;
}

void radio_link_init(void)
{
    map_banks();
    radio_link.mode=1;
    radio_link.rx=radio_buffers;
    radio_link.tx=radio_buffers+0x110;
    refresh_radio_state();
    radio_irq_enable=1u<<20;
    radio_irq_enable=1u<<21;
}

static void set_divider(unsigned khz)
{
    field(&radio_bank->divider,31u<<20,((khz/64000)&31)<<20);
    field(&radio_bank->divider,0x3ffff,(khz%64000)*1024/250);
}

void radio_select(unsigned requested, unsigned flags)
{
    /* The channel/frequency in the active configuration takes precedence. */
    (void)requested;
    unsigned channel=radio_link.channel & 127;
    if (!flags) {
        radio_bank->path_b &= ~2u;
        field(&radio_modem->control,127,channel);
    } else {
        field(&radio_modem->control,127,channel);
        unsigned frequency=radio_link.frequency;
        if (flags & 1) frequency -= (flags & 0x30)==16 ? 2000u : 1000u;
        radio_bank->path_b |= 2;
        set_divider(frequency);
    }
    if (radio_link.options & CHANNEL_FLAG) {
        unsigned value=radio_modem->control & 127;
        field(&radio_modem->control,127,value | 64);
    }
}

unsigned radio_clear(void)
{
    exchange.active=0;
    radio_idle();
    set_hook_slot(NULL,0);
    return 0;
}

void radio_probe_complete(void)
{
    RadioLink *link=&radio_link;
    if (link->options & TWO_WAY) {
        while (!(link->sent & 1)) {
            if (radio_timer->timeout) continue;
            radio_clear();
            radio_maintenance();
            link->wait=0;
            link->notify(TIMEOUT,0,NULL);
            return;
        }
        link->sent=0;
        radio_receive_window(phy(),link->limit,0);
        radio_turnaround(1,phy(),255);
        radio_clear();
        link->notify(SENT,0,NULL);
        if (!(link->reply & 1)) {
            if (!radio_timer->timeout) {
                link->wait=0;
                link->notify(NO_REPLY,0,NULL);
            }
            return;
        }
        link->reply=0;
        link->wait=0;
        uint8_t level=0;
        uint8_t status=radio_decode(link->rx,0,&level,NULL);
        if (!status && link->rx[0]!=255 && exchange.probe_header!=255 &&
            link->rx[0]!=exchange.probe_header)
            status=2;
        if (!(link->options & KEEP_ID)) link->rx[0]=level;
        link->notify(RECEIVED,status,link->rx);
        if (exchange.flags & PROBING) set_task_events(exchange.task,1);
    } else {
        while (!(link->reply & 1) && radio_timer->timeout) {}
        unsigned done=link->reply & 1;
        radio_clear();
        if (done) link->reply=0;
        link->wait=0;
        link->notify(done ? SENT : TIMEOUT,0,NULL);
    }
}

static unsigned frequency_channel(uint32_t khz)
{
    if (khz<2404000) return 37;
    if (khz<2426000) return (khz-2402000)/2000-1;
    if (khz==2426000) return 38;
    if (khz<2480000) return (khz-2402000)/2000-2;
    return 39;
}

/* Both representations below occupy exactly the external 32-byte record.
 * The two final bytes are reserved by the controller. */
_Static_assert(sizeof(RfConfig)==32 && offsetof(RadioLink,options)==28 &&
               offsetof(RadioLink,capacity)==57,"radio configuration ABI");
unsigned rf_set_config(RfConfig *config)
{
    if (!config->callback) return 1;
    if ((config->mode & DIRECT_TUNING) && !config->frequency) return 2;
    RadioLink *link=&radio_link;
    low_fill(&link->options,0,sizeof *config);
    copy_bytes(&link->options,config,sizeof *config);
    if (!link->interval) link->interval=40;
    if (!link->probe_period) link->probe_period=8;
    if (!link->probe_delay) link->probe_delay=17;
    if (!link->limit) link->limit=251;
    if (!link->capacity) link->capacity=251;
    if (config->mode & DIRECT_TUNING)
        link->channel=frequency_channel(link->frequency);
    if (exchange.frame) pool_release(exchange.frame);
    exchange.frame=NULL;
    if (link->options & TWO_WAY)
        exchange.frame=pool_reserve(link->capacity+2,0x49);
    exchange.saved_channel=link->channel;
    exchange.saved_address=link->address;
    return 0;
}

static void wait_for_probe_slot(void)
{
    for (;;) {
        unsigned offset=radio_probe_ready();
        if (offset>=16 && offset<=radio_link.probe_period*32u-16) break;
    }
}

static unsigned add_timestamp(unsigned length)
{
    while (radio_timer->timeout) {}
    unsigned now=link_clock();
    unsigned elapsed=now-exchange.anchor;
    if (now<exchange.anchor) elapsed+=radio_period;
    uint8_t stamp=elapsed>>3;
    uint8_t *tx=radio_link.tx;
    if (radio_link.options & REPLY) {
        *(uint32_t *)tx=0x8002ff | (uint32_t)stamp<<24;
        return 2;
    }
    length=(uint8_t)(length+2);
    tx[1]=length;
    tx[length]=0;
    tx[length+1]=stamp;
    return length;
}

unsigned radio_probe(unsigned data, unsigned length, unsigned id, unsigned header)
{
    RadioLink *link=&radio_link;
    if (!link->address) return 1;
    standby();
    if (exchange.flags & PROBING) wait_for_probe_slot();
    radio_operation(13);
    field(&radio_modem->flags,3,1);
    if (!(exchange.flags & PROBING) && (link->options & DIRECT_TUNING))
        radio_select(link->frequency,2);
    else
        radio_select(link->channel,0);
    enable_modem();
    radio_timer->mode=0xda;
    unsigned outside=link->frequency-2390000u>100000u;
    radio_timer->timeout=(link->options & DIRECT_TUNING) && outside ? 200 : 160;
    radio_modem->address=link->address;
    radio_modem->code=link->code;
    field(&radio_timer->direction,1,link->options & TWO_WAY);
    exchange.active |= 2;
    exchange.probe_header=header;
    exchange.probe_id=id;
    if (data) {
        link->tx[0]=id;
        link->tx[1]=length;
        copy_bytes(link->tx+2,(const void *)(uintptr_t)data,length);
    } else {
        *(uint32_t *)link->tx=id;
    }
    radio_timer->packet=(uintptr_t)link->tx;
    link->reply=0;
    link->wait=0;
    set_hook_slot(radio_probe_complete,0);
    link->mode=3;
    if (exchange.flags & PROBING) length=add_timestamp(length);
    radio_turnaround(0,phy(),length);
    if (radio_bank->path_b & 2) set_divider(link->frequency-1000u);
    return 0;
}
