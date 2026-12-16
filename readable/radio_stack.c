/* Board-to-library boundary. The task slab contains a 576-byte control
 * area, a function-pointer vector, then one 16-bit event mask per task. */
#include "scheduler.h"
extern Byte ble_selected_task;
extern void low_fill(void *,unsigned,unsigned);
extern void ble_pool_begin(void);
extern unsigned ble_setup_pages(void), ble_all_equal(const void *,unsigned,unsigned);

enum { BASE_TASKS=14, TASKS_PER_LINK=3, PERIPHERAL_MASK=3,
       DEFAULT_POWER_CODE=13, DEFAULT_GUARD_TICKS=40,
       DEFAULT_WAKE_TICKS=45, DEFAULT_WIDENING_US=60 };

void initialize_radio_tasks(void)
{
    active_timers=NULL;
    elapsed_clock=link_clock=NULL;
    low_fill(ble_timers,0,sizeof ble_timers);
    low_fill(&ble_runtime,0,sizeof ble_runtime);
    ble_pool_begin();
    unsigned links=ble_config.packed_links;
    unsigned capacity=BASE_TASKS+TASKS_PER_LINK*((links>>2)+(links&PERIPHERAL_MASK));
    ble_runtime.capacity=capacity;
    unsigned bytes=sizeof(Work)*WORK_COUNT+capacity*(sizeof(TaskHandler)+sizeof(uint16_t));
    Byte *block=pool_reserve(bytes,1);
    ble_work=(Work *)block;
    if (!block) return;
    low_fill(block,0,bytes);
    ble_handlers=(TaskHandler *)(block+sizeof(Work)*WORK_COUNT);
    ble_events=(uint16_t *)(ble_handlers+capacity);
    ble_reset_pending();
    ble_setup_pages();
    /* Counts are cleared above and at least 14 entries are available. */
    TaskHandler *initial=ble_handlers+ble_runtime.count;
    initial[0]=ble_primary_task;
    initial[1]=ble_auxiliary_task;
    ble_runtime.count+=3;
    initial[2]=ble_auxiliary_task;
}

static void apply_defaults(RadioConfig *config)
{
    /* The default guard here is already in ticks. select_task_clock
     * converts 40 us only if it still sees a zero guard. */
    if (!config->page_size) config->page_size=256;
    if (!config->page_count) config->page_count=1;
    if (!config->packet_size) config->packet_size=27;
    if (!config->buffers) config->buffers=5;
    if (!config->tx_packets_per_event) config->tx_packets_per_event=1;
    if (!config->rx_packets_per_event) config->rx_packets_per_event=config->buffers;
    if (!config->tx_power_code) config->tx_power_code=DEFAULT_POWER_CODE;
    if (!config->event_guard_ticks) config->event_guard_ticks=DEFAULT_GUARD_TICKS;
    if (!config->wake_lead_ticks) config->wake_lead_ticks=DEFAULT_WAKE_TICKS;
    if (!config->rx_window_widening_us) config->rx_window_widening_us=DEFAULT_WIDENING_US;
}

unsigned radio_initialize(RadioConfig *settings)
{
    if (((uintptr_t)settings->heap>>16)!=0x2000 || !settings->heap_size) return 2;
    if (ble_all_equal(&settings->address,255,sizeof(Address))==1) return 3;
    if (settings->page && (!settings->read || !settings->write)) return 6;

    low_fill(&ble_config,0,sizeof ble_config);
    copy_bytes(&ble_config,settings,sizeof ble_config);
    apply_defaults(&ble_config);
    if (ble_config.adc) ble_runtime.sample=ble_config.adc();
    ble_selected_task=255;
    /* The sample is collected before the task initializer clears the
     * runtime block. Preserve both operations and the ADC side effects. */
    initialize_radio_tasks();
    return 0;
}
