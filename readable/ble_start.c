/* Wireless transport startup. The application type and the keyboard's
 * channel number are distinct fields. Range 2c8cc..2d04a, RV32 ILP32. */
#include <stdint.h>
#include <stddef.h>

typedef uint8_t Byte;
typedef uint32_t Word;
enum { BLE = 1, RECEIVER = 2, NAME_CAPACITY = 200 };

typedef struct {
    Byte prefix[20];
    Word address;
    Byte slot;
    Byte tail[23];
} ChannelRecord;

typedef struct {
    Word reserved, type, start_ble, option;
    Word receiver_address;
    Byte receiver_mode, reserved15[3];
    Word receiver_frequency_khz, reuse_driver;
    signed char name[NAME_CAPACITY];
} WirelessConfig;

typedef struct {
    const signed char *name;
    Word name_length;
    Byte renew_address;
} BleStart;

typedef void (*StopReceiver)(void);
typedef Word (*StartReceiver)(Word address, Word reuse);

_Static_assert(sizeof(ChannelRecord)==48 && offsetof(ChannelRecord,slot)==24,
               "record layout");
_Static_assert(sizeof(WirelessConfig)==232 && offsetof(WirelessConfig,name)==32,
               "configuration layout");

extern WirelessConfig wireless_config;
extern StopReceiver receiver_shutdown;
extern StartReceiver receiver_start;
extern Byte renew_address;
extern const char missing_app[], keep_slot[], change_slot[], renew_slot[];

extern unsigned load_record(void *record);
extern void update_record(void *record);
extern void fill_bytes(void *dest, unsigned value, unsigned count);
extern void copy_bytes(Byte *dest, const Byte *src, unsigned count);
extern unsigned length_bytes(const signed char *name);
extern unsigned elapsed_ms(void);
extern unsigned read_wireless_status(Byte *out, unsigned capacity);
extern void receiver_shutdown_default(void);
extern Word receiver_start_default(Word address, Word reuse);
extern void start_services(Word slot, Word options);
extern unsigned selected_slot(void);
extern void run_if_registered(void), start_transport_stack(void), reset_progress(void);
extern void hid_stop_peripheral(void), stop_ble_services(void);
extern void start_task(void), radio_save_one(Word callback);
extern void clear_name(void *buffer, int fill, unsigned count);
extern int device_name(unsigned slot, char *out);
extern void wireless_log(const char *message, ...);
extern void prepare_ble_controller(void), hid_task_init(void);
extern void begin_advertising(const BleStart *settings);

void wireless_store_slot(unsigned slot, Word address)
{
    ChannelRecord record;
    load_record((Byte *)&record);
    if (record.slot != slot || record.address != address) {
        record.slot = slot;
        record.address = address;
        update_record(&record);
    }
}

unsigned wireless_start_receiver(Word address, Word reuse)
{
    if (!reuse) {
        receiver_shutdown = receiver_shutdown_default;
        receiver_start = receiver_start_default;
    }
    return (Byte)receiver_start(address,reuse);
}

static __attribute__((noinline)) void configure_defaults(WirelessConfig *cfg)
{
    fill_bytes((Byte *)cfg,0,sizeof *cfg);
    cfg->option = 2;
    cfg->type = BLE;
    cfg->start_ble = 1;
}

void wireless_defaults(void)
{
    configure_defaults(&wireless_config);
}

void wireless_snapshot(WirelessConfig *out)
{
    copy_bytes((Byte *)out,(const Byte *)&wireless_config,sizeof *out);
}

/* Status data travels as bytes. The timestamp is a wrapping 32768 Hz
 * service clock converted to milliseconds by the existing clock routine. */
unsigned wireless_status(Byte *out, unsigned capacity)
{
    unsigned ready = read_wireless_status(out,capacity);
    if (ready) {
        Word ms = elapsed_ms();
        for (unsigned i=0; i<4; ++i) out[48+i] = ms >> (8*i);
    }
    return ready;
}

/* Both conditions are checked independently. A handler may switch type. */
void wireless_resume(void)
{
    if (wireless_config.type == BLE) reset_progress();
    if (wireless_config.type == RECEIVER) start_transport_stack();
    renew_address = 0;
}

int wireless_open(void)
{
    unsigned slot = selected_slot();
    WirelessConfig *cfg = &wireless_config;
    if (cfg->type == RECEIVER) {
        wireless_start_receiver(cfg->receiver_address,cfg->reuse_driver);
    } else if (cfg->type == BLE) {
        signed char text[NAME_CAPACITY];
        clear_name(text,0,sizeof text);
        device_name(slot,(char *)text);
        fill_bytes((Byte *)cfg->name,0,sizeof cfg->name);
        unsigned length = length_bytes(text);
        if (length > sizeof cfg->name) length = sizeof cfg->name;
        copy_bytes((Byte *)cfg->name,(const Byte *)text,length);
        prepare_ble_controller();
        if (cfg->start_ble == 1) {
            hid_task_init();
            BleStart settings = {cfg->name,length_bytes(cfg->name),renew_address};
            begin_advertising(&settings);
        }
    } else {
        wireless_log(missing_app);
        return -1;
    }
    return 0;
}

void wireless_boot(void)
{
    start_services(selected_slot(),0);
    wireless_open();
    start_task();
}

void wireless_stop(void)
{
    if (wireless_config.type == BLE) {
        hid_stop_peripheral();
        stop_ble_services();
    }
    if (wireless_config.type == RECEIVER) run_if_registered();
}

unsigned wireless_pair_receiver(Word slot, Word address, Word callback)
{
    /* The caller supplies an address, but the original always programs the
     * fixed value here. Keep the three-argument interface used by the keys. */
    (void)address;
    wireless_stop();
    start_services(slot,0);
    start_task();
    wireless_config.type = RECEIVER;
    wireless_config.receiver_address = 0x71764129;
    wireless_config.receiver_frequency_khz = 0x25d780;
    wireless_config.reuse_driver = 0;
    wireless_config.receiver_mode = 8;
    wireless_open();
    radio_save_one(callback);
    return 1;
}

unsigned wireless_select_ble(unsigned slot, unsigned renew)
{
    unsigned current = selected_slot();
    renew_address = renew;
    if (current == slot && !renew) {
        wireless_log(keep_slot,current,current);
        return 0;
    }
    wireless_log(renew ? renew_slot : change_slot,slot+1);
    wireless_stop();
    start_services(slot,renew);
    wireless_config.type = BLE;
    wireless_open();
    start_task();
    return 0;
}

#include "report_queue.h"
extern Word queue_parameter_errors;

void wireless_queue_reset(TxQueue *queue)
{
    for (unsigned i=0; i<QUEUE_SLOTS; ++i) {
        TxEntry *entry = &queue->items[i];
        /* The original leaves old lengths intact until the next enqueue. */
        entry->tag = 0;
        entry->status = 0;
        entry->progress = 0;
        entry->destination = 0;
        fill_bytes(entry->payload,0,PAYLOAD_MAX);
    }
    queue->tail = queue->head = 0;
}

int wireless_enqueue(TxQueue *queue, Word tag, const Byte *data,
                     unsigned length, Word destination)
{
    if (!queue || length > PAYLOAD_MAX || (length && !data)) {
        ++queue_parameter_errors;
        return -2;
    }
    unsigned next = (queue->tail + 1) % QUEUE_SLOTS;
    if (next == queue->head) return -1;
    TxEntry *entry = &queue->items[queue->tail];
    entry->tag = tag;
    entry->status = 0;
    entry->progress = 0;
    entry->length = length;
    entry->destination = destination;
    fill_bytes(entry->payload,0,PAYLOAD_MAX);
    if (length) copy_bytes(entry->payload,data,length);
    queue->tail = next;
    return 0;
}
