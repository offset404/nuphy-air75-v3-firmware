/* Radio service initialization and the 48-byte channel record.
 * Slot 3 is the alternate transport. Only slots 0..2 keep 6-byte
 * addresses in this record. The service table has four slots. */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "channel_record.h"
typedef struct {
    Address address;
    Byte reserved[2];
    unsigned page;
} RadioSlot;

_Static_assert(sizeof(RadioSlot)==12 && offsetof(RadioSlot,page)==8,"radio slots");

extern unsigned radio_running;
extern Byte radio_heap[];
extern RadioSlot radio_slots[4];
extern void start_services(uint32_t,unsigned),wireless_defaults(void);
extern unsigned radio_mode(unsigned);
extern void radio_parameters(unsigned,unsigned,unsigned,unsigned),radio_apply(void);
extern void radio_start_task(void),wireless_stop(void),restart_device(void);
extern void radio_adc_defaults(void);
extern unsigned page_operation(unsigned,unsigned,void *,unsigned);
extern unsigned samples_flash(void),rand31(void),radio_sleep(unsigned);
extern void radio_seed(unsigned),startup_radio_idle(void),radio_callback(void (*)(void));
extern unsigned radio_read_words(unsigned,unsigned,void *);
extern unsigned radio_initialize(RadioConfig *);
extern uint64_t counter64(void);
extern unsigned length_bytes(const char *);
extern int equal_bytes(const void *,const void *,unsigned);
extern void high_print(const char *,...), copy_bytes(void *,const void *,unsigned);
extern int radio_hex(char *,const char *,...);
extern const char radio_library[],radio_header[],radio_header_error[],radio_init_error[];
extern const char radio_hex_format[],radio_channel_message[];
extern void *memset(void *,int,unsigned);

void restart_radio_services(void)
{
    if (radio_running) {
        radio_running=0;
        wireless_stop();
        if (radio_running) return;
    }
    start_services(3,0);
    wireless_defaults();
    radio_mode(2);
    radio_parameters(0x71764129,8,2480000,0);
    radio_apply();
    radio_start_task();
    radio_running=1;
}

/* The vendor callback receives words, while the page service uses bytes.
 * It reports success unconditionally, including after an erase failure. */
unsigned radio_write_words(unsigned address,unsigned count,void *words)
{
    page_operation(9,address,NULL,count*4);
    page_operation(10,address,words,count*4);
    return 0;
}

typedef struct {
    Byte reserved,power,channel,config,control,temperature;
    uint16_t result;
} Adc;
extern volatile Adc radio_adc;

static __attribute__((noipa)) unsigned sample_adc(volatile Adc *adc)
{
    Byte power=adc->power;
    Byte temperature=adc->temperature;
    Byte channel=adc->channel;
    Byte config=adc->config;
    radio_adc_defaults();
    adc->control|=1;
    while (adc->control&1) {}
    unsigned sample=adc->result;
    adc->temperature=temperature;
    adc->channel=channel;
    adc->config=config;
    adc->power=power;
    return sample;
}

unsigned radio_sample_adc(void)
{
    return sample_adc(&radio_adc);
}

/* The factory checks three sentinels, including ff:ff:ff:ff:00:ff. */
static bool empty_address(const Address *address)
{
    const Byte *p=address->octet;
    Byte common=p[0]&p[1]&p[2]&p[3]&p[5];
    if (common==255 && (p[4]==0 || p[4]==255)) return true;
    return !(p[0]|p[1]|p[2]|p[3]|p[4]|p[5]);
}

void reset_radio_channels(void)
{
    ChannelRecord record;
    page_operation(9,0x7800,NULL,0x400);
    cfg_load_record(&record);
    record.selected=3;
    for (unsigned i=0;i<3;i++) {
        Address *address=&record.channels[i];
        if (empty_address(address)) memset(address,255,sizeof *address);
        else address->octet[4]++;
    }
    record.linked=0;
    update_record(&record);
    restart_device();
}

static __attribute__((noinline)) void persist_channel(unsigned channel)
{
    ChannelRecord record;
    cfg_load_record(&record);
    if (record.selected!=radio_channel) {
        record.selected=channel;
        update_record(&record);
    }
}

void remember_radio_slot(unsigned channel)
{
    radio_channel=channel;
    persist_channel(channel);
}

void set_channel_linked(unsigned linked)
{
    refresh_record();
    unsigned channel=radio_channel;
    if (!!test_link(channel)==!!linked) return;
    unsigned mask=1u<<(channel&31);
    if (linked) radio_record.linked|=mask;
    else radio_record.linked&=~mask;
    update_record(&radio_record);
}

static unsigned suffix(const Address *address)
{
    return (address->octet[4]<<8)|address->octet[5];
}

static uint16_t random_suffix(void)
{
    radio_seed(samples_flash());
    return rand31();
}

static void new_address(ChannelRecord *record,unsigned slot,bool empty)
{
    if (empty_address(&record->channels[0]) && empty_address(&record->channels[1]) &&
        empty_address(&record->channels[2])) record->linked=record->flags=0;

    Address factory={{0}};
    page_operation(6,0x7f018,&factory,0);
    if (factory.octet[0]==255) page_operation(6,0x7f018,&factory,0);
    Address *chosen=&record->channels[slot];
    copy_bytes(chosen,&factory,sizeof factory);
    unsigned candidate;
    if (empty) candidate=random_suffix();
    else {
        candidate=suffix(chosen);
        record->linked&=~(1u<<slot);
    }
    /* Include the selected slot itself, now holding the factory suffix. */
    while (candidate==suffix(&record->channels[0]) ||
           candidate==suffix(&record->channels[1]) ||
           candidate==suffix(&record->channels[2])) candidate=random_suffix();
    chosen->octet[4]=candidate>>8;
    chosen->octet[5]=candidate;
}

typedef struct { unsigned control,reserved,counter_low,counter_high,compare_low,compare_high; } RadioTimer;
extern volatile RadioTimer radio_clock_registers;
extern volatile unsigned radio_irq_enable,radio_irq_disable;

static void start_radio_timer(void)
{
    radio_clock_registers.compare_low=0xfffffffe;
    radio_clock_registers.compare_high=0xffffffff;
    radio_irq_enable=1u<<12;
    radio_clock_registers.control=0x2f;
    radio_irq_disable=1u<<12;
    /* The stock writes two C.NOP instructions immediately after IRQ disable. */
    __asm__ volatile ("nop\n\tnop" ::: "memory");
}

static __attribute__((noipa)) bool valid_pool(const RadioConfig *config)
{
    return config->heap && config->heap_size>=4096;
}

void configure_services(uint32_t requested,unsigned renew)
{
    if (!equal_bytes(radio_library,radio_header,length_bytes(radio_header))) {
        high_print(radio_header_error);
        for (;;) {}
    }
    start_radio_timer();
    RadioConfig config={0};
    config.heap=radio_heap;
    config.heap_size=0x1800;
    config.tx_packets_per_event=20;
    config.tx_power_code=61;
    config.packet_size=40;
    config.buffers=40;

    ChannelRecord record;
    cfg_load_record(&record);
    unsigned slot=requested==UINT32_MAX ? record.selected : requested;
    if (slot>3) slot=3;
    record.selected=slot;
    /* The in-memory snapshot is made before renewal, as in the original. */
    copy_bytes(&radio_record,&record,sizeof record);
    radio_channel=slot;
    RadioSlot *active=&radio_slots[slot];
    if (slot<3) {
        bool empty=empty_address(&record.channels[slot]);
        if (empty || renew) new_address(&record,slot,empty);
        copy_bytes(&active->address,&record.channels[slot],sizeof(Address));
        update_record(&record);
        active->page=0x7800+slot*0x100;
    } else {
        active->page=0x7b00;
        update_record(&record);
    }
    config.page=active->page;
    char text[100];
    memset(text,0,sizeof text);
    for (unsigned i=0;i<6;i++)
        radio_hex(text+2*i,radio_hex_format,active->address.octet[i]);
    high_print(radio_channel_message,slot+1,active->page,text);
    config.page_size=256;
    config.page_count=1;
    config.read=radio_read_words;
    config.write=radio_write_words;
    config.packed_links=13;
    config.address=radio_slots[radio_channel].address;
    config.clock=counter64;
    config.adc=radio_sample_adc;
    config.wake_lead_ticks=46;
    config.sleep=radio_sleep;
    if (!valid_pool(&config)) for (;;) {}
    unsigned error=radio_initialize(&config);
    if (error) {
        high_print(radio_init_error,error);
        for (;;) {}
    }
    radio_callback(startup_radio_idle);
}
