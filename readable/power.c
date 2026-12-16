/* Air75 supply sensing and matrix wake-up. Bit names reflect how the
 * firmware uses the signals, not measurements of their electrical levels. */
#include <stdint.h>
#include <stddef.h>

extern int measure_adc_offset(void);
extern uint16_t power_adc_sample(void);
extern void power_gpio_a(unsigned, unsigned);
extern void power_gpio_b(unsigned, unsigned);
extern void configure_irq_a(unsigned, unsigned);
extern void configure_irq_b(unsigned, unsigned);
extern void configure_wake_sources(unsigned, unsigned, unsigned);
extern unsigned ticks(void);
extern unsigned elapsed_ticks(unsigned);
struct ReportTransport;
extern const struct ReportTransport *power_selected_transport(void);
extern int battery_report(unsigned);
extern unsigned battery_full_flag(void);
extern void battery_resample(void);
extern unsigned __fixunssfsi(float);  /* Image ABI saturates negatives to zero. */
/* Keep these bindings synchronized with src/datanext/application.c and
 * src/tables/battery.c. The curve and gain can be edited at those definitions.
 * Scale 1/(20*1024), reference 1.0, gain 2.112, minimum magnitude 0.1 V. */
typedef struct { float scale, unit; double gain, tenth; } Calibration;
extern const Calibration data_measurement_scale;
extern const float data_millivolt_scale;
extern const uint16_t data_charge_mv[101];
extern uint16_t battery_adc_values[20];

typedef struct {
    uint32_t settle_start;
    uint32_t last_sample;
    uint8_t at_least_4100;
    uint8_t reserved[3];
    uint32_t phase;
} BatterySampler;

typedef struct {
    uint32_t interval_start, supply_checked;
    uint16_t reserved;
    uint8_t supplied;
    uint8_t reserved2[5];
    const struct ReportTransport *last_transport;
    uint16_t active_count;
    uint8_t reserved3[18];
    uint16_t warmup_count, offline_count;
} PowerTimers;

typedef struct {
    uint8_t transport;
    uint8_t reserved[2];
    uint8_t link_state;
    uint8_t supply_state;
    uint8_t reserved2;
    uint8_t percentage;
    uint8_t reserved3[3];
    uint8_t reset_intervals;
} PowerStatus;

_Static_assert(sizeof(Calibration) == 24, "Calibration data block");
_Static_assert(offsetof(BatterySampler, phase) == 12, "Sampler phase");
_Static_assert(offsetof(PowerStatus, percentage) == 6, "Battery percentage");
_Static_assert(offsetof(PowerStatus, reset_intervals) == 10, "Timer reset");
_Static_assert(offsetof(PowerTimers, supplied) == 10, "Supply latch");
_Static_assert(offsetof(PowerTimers, active_count) == 20, "Active interval count");
_Static_assert(offsetof(PowerTimers, offline_count) == 42, "Offline interval count");

extern volatile PowerStatus power_status;
extern volatile BatterySampler battery_sampler;
extern PowerTimers power_timers;
extern volatile uint8_t gauge_sensor_present, power_active;
#define INPUT_A (*(volatile uint32_t *)0x400010a4u)
enum { SUPPLY = 0x10, FULL = 0x80, WIRED = 4, CONNECTED = 3 };

unsigned battery_measure_percent(void)
{
    uint16_t offset = measure_adc_offset();
    for (unsigned i = 0; i < 20; ++i)
        battery_adc_values[i] = power_adc_sample() + offset;
    int sum = 0;
    for (unsigned i = 0; i < 20; ++i) sum += battery_adc_values[i];
    /* Preserve binary32 rounding before and after the binary64 gain. */
    float normalized = sum * data_measurement_scale.scale - data_measurement_scale.unit;
    float volts = (float)(normalized * data_measurement_scale.gain);
    uint16_t millivolts = __fixunssfsi(volts * data_millivolt_scale);
    battery_sampler.at_least_4100 = millivolts >= 4100;
    /* Cell zero is compared with the embedded minimum. After the first
     * crossing the search returns the next ceiling, saturating at 100. */
    unsigned percentage = 0;
    if (millivolts > 3000) {
        percentage = 1;
        while (percentage < 100 && millivolts > data_charge_mv[percentage])
            ++percentage;
    }
    gauge_sensor_present = (double)__builtin_fabsf(volts) >= data_measurement_scale.tenth;
    return percentage;
}

enum Phase { INIT, WAIT, SETTLE, READ };
void battery_poll(void)
{
    switch (battery_sampler.phase) {
    case INIT:
        battery_sampler.last_sample = 0;
        battery_sampler.phase = WAIT;
        break;
    case WAIT:
        if (elapsed_ticks(battery_sampler.last_sample) >= 400000) {
            battery_sampler.settle_start = ticks();
            battery_sampler.phase = SETTLE;
        }
        break;
    case SETTLE:
        if (elapsed_ticks(battery_sampler.settle_start) >= 2000)
            battery_sampler.phase = READ;
        break;
    case READ: {
        uint8_t percentage = battery_measure_percent();
        if (!percentage) (void)INPUT_A; /* Additional read on the empty path. */
        battery_sampler.last_sample = ticks();
        if (power_status.percentage != percentage) power_status.percentage = percentage;
        if (power_status.transport != WIRED && !(INPUT_A & SUPPLY)) battery_report(percentage);
        battery_sampler.phase = WAIT;
        break;
    }
    default:
        battery_sampler.phase = INIT;
    }
}

void power_accumulate_intervals(void)
{
    if (power_status.reset_intervals) {
        power_status.reset_intervals = 0;
        power_timers.interval_start = ticks();
        power_timers.last_transport = power_selected_transport();
    }
    if (elapsed_ticks(power_timers.interval_start) < 10) return;
    if (elapsed_ticks(power_timers.interval_start) <= 20) power_timers.interval_start += 10;
    else power_timers.interval_start = ticks();

    if (power_timers.warmup_count < 300) ++power_timers.warmup_count;
    if (power_timers.active_count != UINT16_MAX) {
        if (power_active) ++power_timers.active_count;
        else if (power_timers.active_count) power_timers.active_count = 0;
    }
    if (power_status.transport == WIRED || power_status.link_state == CONNECTED) {
        if (power_timers.offline_count) power_timers.offline_count = 0;
    } else if (power_timers.offline_count != UINT16_MAX) ++power_timers.offline_count;
}

void power_poll_supply(void)
{
    if (elapsed_ticks(power_timers.supply_checked) < 500 && power_timers.supply_checked) return;
    if (power_status.supply_state == 3 && ((INPUT_A & FULL) || battery_full_flag() == 1))
        power_status.supply_state = 1;
    /* The second GPIO read is intentional. The pin may change between reads. */
    if ((INPUT_A & SUPPLY) && !power_timers.supplied) {
        power_timers.supplied = 1;
        power_status.supply_state = 3;
        battery_report(100);
    } else if (!(INPUT_A & SUPPLY) && power_timers.supplied) {
        power_timers.supplied = 0;
        power_status.supply_state = 0;
        battery_resample();
    }
    power_timers.supply_checked = ticks();
}

static __attribute__((noinline)) void apply_enable_matrix_wakeup(void)
{
    volatile uint32_t *irq = (volatile uint32_t *)0xe000e000;
    volatile uint8_t *io = (volatile uint8_t *)0x40001000;
    volatile uint16_t *edge_flags = (volatile uint16_t *)(io + 0x9c);
    power_gpio_b(0xf0300, 3);
    *(volatile uint32_t *)(io + 0xcc) |= 0xf0300;
    power_gpio_a(0xf00f, 1);
    configure_irq_a(0xf00f, 2);
    edge_flags[0] = 0xf00f;
    irq[0x280/4] = 1u << 17;
    irq[0x100/4] = 1u << 17;
    configure_wake_sources(1, 0x10, 1);
    power_gpio_b(0xff, 1);
    configure_irq_b(0xff, 2);
    edge_flags[1] = 0xff;
    irq[0x280/4] = 1u << 18;
    irq[0x100/4] = 1u << 18;
    configure_wake_sources(1, 0x10, 1);
}
void enable_matrix_wakeup(void)
{
    apply_enable_matrix_wakeup();
}
