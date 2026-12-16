/* Clock registration, relative time and sleep scheduling. The timestamp
 * returned by the counter is in cycles. Elapsed time uses 625 us units. */
#include "scheduler.h"
#include "radio_hw.h"

extern unsigned read_downcounter(void), read_stable_clock(void);
extern const uint16_t sleep_accuracy_ppm[8];
extern const uint32_t *rx_dma;
extern void radio_prepare_timer(void), radio_restore_path(void), refresh_radio_state(void);
extern unsigned random_seed;

static __attribute__((noinline)) unsigned prime_elapsed_clock(ClockRead read)
{
    elapsed_clock=read;
    ble_runtime.last_time=read();
    return 0;
}

/* Keep the original public address. GCC can place the larger body
 * in another free part of the same execution region. */
unsigned install_tick_source(ClockRead read)
{
    return prime_elapsed_clock(read);
}

void set_scheduler_hook(SchedulerHook hook,unsigned slot)
{
    if (slot<7) ble_timers[slot]=hook;
}

unsigned clock_delta(void)
{
    unsigned now=task_clock.read();
    unsigned hz=task_clock.hz;
    unsigned units=ticks_to_units(now,hz);
    unsigned last=ble_runtime.last_time;
    if (last==units) return 0;
    unsigned delta=units-last;
    if (units<last) delta+=ticks_to_units(task_clock.wrap,hz);
    ble_runtime.last_time=units;
    return delta;
}

unsigned elapsed_units(void)
{
    if (elapsed_clock) {
        unsigned delta=elapsed_clock();
        ble_runtime.elapsed+=delta;
    }
    return ble_runtime.elapsed;
}

unsigned select_task_clock(const void *settings)
{
    const ClockConfig *config=settings;
    if (ble_config.prepare_clock) ble_config.prepare_clock();
    if (config) {
        if (!config->read || !config->wrap || !config->hz || !config->ppm || config->mode)
            return 1;
        copy_bytes(&task_clock,config,sizeof *config);
    } else {
        enum { RTC_32_KHZ = 1, USE_BLE_TIMER = 0x80 };
        unsigned choice=ble_config.clock_select;
        if (choice&USE_BLE_TIMER) {
            ble_runtime.overflows=0;
            task_clock.read=read_downcounter;
            task_clock.wrap=UINT32_MAX;
            task_clock.hz=31250;
            task_clock.ppm=50;
            task_clock.mode=0;
            *(volatile uint32_t *)0x4000c268=UINT32_MAX;
        } else {
            task_clock.hz=(choice&RTC_32_KHZ) ? 32000 : 32768;
            task_clock.ppm=choice ? 800 : 50;
            task_clock.wrap=0xa8c00000;
            task_clock.read=read_stable_clock;
            task_clock.mode=0;
        }
    }
    link_clock=task_clock.read;
    if (!ble_config.event_guard_ticks) ble_config.event_guard_ticks=task_clock.hz*40u/1000000u;
    install_tick_source(clock_delta);
    return 0;
}

unsigned sleep_accuracy_class(void)
{
    unsigned i=7;
    while (i && task_clock.ppm>sleep_accuracy_ppm[i]) --i;
    return i;
}

unsigned clock_drift_divisor(unsigned unused,unsigned peer)
{
    (void)unused;
    if (peer>=8) return UINT32_MAX;
    unsigned ppm=task_clock.ppm+sleep_accuracy_ppm[peer];
    return ppm ? 1000000u/ppm : UINT32_MAX;
}

void radio_maintenance(void)
{
    if (!ble_config.adc) return;
    unsigned value=ble_config.adc();
    unsigned last=ble_runtime.sample;
    if (!last) return;
    int delta=value>=last ? (int)(uint16_t)value-(int)last : (int)last-(int)value;
    if (delta>20) {
        if (ble_config.prepare_clock) ble_config.prepare_clock();
        refresh_radio_state();
        ble_runtime.sample=value;
    }
}

void run_idle_sleep(void)
{
    const unsigned mask=0x330000;
    int idle=ble_runtime.idle_ticks==task_clock.wrap;
    unsigned now=link_clock();
    unsigned ticks=idle ? task_clock.wrap-LATE_WINDOW :
                          ble_runtime.idle_ticks-ble_config.wake_lead_ticks;
    unsigned wake=add_ticks(now,ticks);
    if (rx_dma) radio_bank->enables&=~mask;
    if (!ble_config.sleep(wake ? wake : task_clock.wrap) && rx_dma) {
        radio_prepare_timer();
        radio_restore_path();
    }
    if (rx_dma) radio_bank->enables|=mask;
}

/* The low word of the board clock is preferred. The stock generator also
 * returns the updated seed; callers use the high product for scaling. */
unsigned next_random_word(void)
{
    unsigned entropy=0;
    if (ble_config.clock) entropy=ble_config.clock();
    else if (link_clock) entropy=link_clock();
    random_seed=(random_seed+entropy)*214013u+2531011u;
    return random_seed;
}

static inline unsigned random_signed_span(unsigned low,unsigned high)
{
    int32_t distance=(int32_t)(high-low);
    int64_t product=(int64_t)distance*next_random_word();
    return low+(uint32_t)((uint64_t)product>>32);
}

unsigned random_range8(unsigned low,unsigned high)
{
    return (uint8_t)random_signed_span(low,high);
}

unsigned random_range16(unsigned low,unsigned high)
{
    return (uint16_t)random_signed_span(low,high);
}

unsigned random_range32(unsigned low,unsigned high)
{
    uint64_t product=(uint64_t)(high-low)*next_random_word();
    return low+(uint32_t)(product>>32);
}
