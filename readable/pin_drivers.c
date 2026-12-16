/* Board I/O, converter and USB device initialization. */
#include "protected_write.h"
#include <stddef.h>
typedef uint8_t Byte;
#define IO8(off) (*(volatile Byte *)(0x40001000u+(off)))
#define IO16(off) (*(volatile uint16_t *)(0x40001000u+(off)))
#define IO32(off) (*(volatile uint32_t *)(0x40001000u+(off)))
#define IRQ_MASK(bank) (*(volatile unsigned *)(0xe000e180u+4*(bank)))
#define IRQ_ENABLE(bank) (*(volatile unsigned *)(0xe000e100u+4*(bank)))
#define IRQ_STATE(bank) (*(volatile unsigned *)(0xe000e000u+4*(bank)))

void adc_configure(unsigned channel, unsigned divider)
{
    IO8(0x57) &= ~1;
    IO8(0x59) = channel<<6 | divider<<4 | 3;
}

static __attribute__((noinline)) void apply_radio_adc_defaults(void)
{
    IO8(0x57) &= ~1;
    IO8(0x5b) = 0x80;
    IO8(0x58) = 15;
    IO8(0x59) = 53;
}
void radio_adc_defaults(void)
{
    apply_radio_adc_defaults();
}

static __attribute__((noinline)) uint16_t apply_power_adc_sample(void)
{
    IO8(0x5a) = 1;
    while (IO8(0x5a) & 1) { /* wait for conversion */ }
    return IO16(0x5c) & 0xfff;
}
uint16_t power_adc_sample(void)
{
    return apply_power_adc_sample();
}

static __attribute__((noinline)) void apply_protected_set_mode(unsigned option)
{
    Byte value = (IO8(0x4e) & ~3u) | (option & 3);
    begin_protected_write();
    IO8(0x4e) = value;
    IO8(0x40) = 0;
}
void protected_set_mode(unsigned option)
{
    apply_protected_set_mode(option);
}

unsigned rf_raw_tick(void)
{
    unsigned count;
    do count = IO32(0x38); while (count != IO32(0x38));
    return count;
}

/* The pull-down and drive-strength fields share a register. Changing
 * output mode must not alter the pull-up setting. */
typedef struct {
    volatile unsigned direction, input, output, clear, pull_up, drive;
} PinBank;
enum { FLOATING, PULL_UP, PULL_DOWN, OUTPUT_LOW_DRIVE, OUTPUT_HIGH_DRIVE };
static void configure_gpio(PinBank *bank,unsigned mask,unsigned mode)
{
    if (mode > OUTPUT_HIGH_DRIVE) return;
    if (mode == PULL_DOWN || mode == OUTPUT_HIGH_DRIVE) bank->drive |= mask;
    else bank->drive &= ~mask;
    if (mode <= PULL_DOWN) {
        if (mode == PULL_UP) bank->pull_up |= mask;
        else bank->pull_up &= ~mask;
        bank->direction &= ~mask;
    } else bank->direction |= mask;
}

void power_gpio_a(unsigned mask, unsigned mode)
{
    configure_gpio((PinBank *)0x400010a0,mask,mode);
}

void power_gpio_b(unsigned mask, unsigned mode)
{
    configure_gpio((PinBank *)0x400010c0,mask,mode);
}

static __attribute__((noinline)) void apply_cfg_save_irq(unsigned *out)
{
    unsigned low=IRQ_STATE(0), high=IRQ_STATE(1);
    *out = (low >> 8) | (high << 24);
    IRQ_MASK(0) = ~0u;
    IRQ_MASK(1) = ~0u;
}
void cfg_save_irq(unsigned *out)
{
    apply_cfg_save_irq(out);
}

void cfg_restore_irq(unsigned mask)
{
    IRQ_ENABLE(0) = mask << 8;
    IRQ_ENABLE(1) = mask >> 24;
}

uint64_t counter64(void)
{
    return *(volatile uint64_t *)0xe000f008;
}

void write_mode(void)
{
    IO8(0x2401) = 0x80;
}

void set_boot_mode(void)
{
    IO8(0x47) = 5;
}

void adc_select_input(void)
{
    power_gpio_a(1u<<8,FLOATING);
    adc_configure(0,1);
    IO8(0x58) = 12;
}

unsigned enable_switch(void)
{
    power_gpio_a(1u<<6,PULL_UP);
    return !(IO32(0xa4) & (1u<<6));
}

unsigned pin_state(void)
{
    return IO32(0xa4) >> 4 & 1;
}

extern Byte side_platform, transport_mode, switch_monitoring;
extern Byte wake_pending, switch_sample, side_sleep;
extern Byte *endpoint_buffers[4];

unsigned read_switch(void)
{
    if (side_platform == 0xa2) return 0;
    if (side_platform == 0xa1) return 1;
    return !(IO32(0xa4) & (1u<<6));
}

static unsigned mode_switch(void)
{
    return IO32(0xc4) >> 21 & 1;
}

void sample_mode_switch(void)
{
    switch_sample = mode_switch();
}

static __attribute__((noinline)) unsigned apply_update_switch(void)
{
    if (!switch_monitoring || transport_mode == 4) return 0;
    unsigned next = mode_switch();
    if (switch_sample == next) return 0;
    switch_sample = next;
    IO16(0x9c) = 0xf00f;
    IO16(0x9e) = 255;
    side_sleep = 0;
    return 1;
}
unsigned update_switch(void)
{
    return apply_update_switch();
}

extern void battery_resample(void), usb_initialize(void);

static inline void disable_irq(unsigned irq)
{
    IRQ_MASK(0) = 1u << irq;
    /* Two-cycle guard after masking each source in the stock firmware. */
    __asm__ volatile("nop\n\tnop" ::: "memory");
}

void prepare_usb(void)
{
    disable_irq(17);
    disable_irq(18);
    switch_monitoring = 0;
    IO32(0xc8) |= 0xf0300;
    power_gpio_a(96,PULL_UP);
    adc_select_input();
    battery_resample();
    usb_initialize();
    wake_pending = 0;
}
typedef struct {
    volatile uint8_t transmit_length;
    uint8_t reserved;
    volatile uint8_t control;
    uint8_t unused;
} UsbEndpoint;
typedef struct {
    volatile uint8_t mode, port, interrupts, address;
    uint8_t reserved1[2];
    volatile uint8_t interrupt_flags;
    uint8_t reserved2[5];
    volatile uint8_t modes_4_1, modes_2_3;
    uint8_t reserved3[2];
    struct { volatile uint16_t offset; uint16_t reserved; } dma[4];
    UsbEndpoint endpoint[5];
} UsbController;
_Static_assert(offsetof(UsbController, endpoint[4].control) == 0x32, "USB MMIO layout");
#define usb ((UsbController *)0x40008000u)
enum {
    TX_NAK=2, AUTO_TOGGLE=0x10, BOTH_DIRECTIONS=0xcc,
    DEVICE_MODE=0x29, PORT_ENABLED=0x81, RESET_TRANSFER_SUSPEND=7
};
static inline void arm(unsigned number, unsigned size)
{
    UsbEndpoint *ep = &usb->endpoint[number];
    ep->transmit_length = size;
    ep->control &= ~3;
}
void usb_arm_primary(unsigned size) { arm(1,size); }
void usb_arm_bitmap(unsigned size) { arm(2,size); }
void usb_arm_pointer_controls(unsigned size) { arm(3,size); }
void usb_arm_config_channel(unsigned size) { arm(4,size); }

void usb_start_controller(void)
{
    usb->mode = 0;
    usb->modes_4_1 = BOTH_DIRECTIONS;
    usb->modes_2_3 = BOTH_DIRECTIONS;
    for (unsigned i=0;i<4;i++) usb->dma[i].offset = (uint16_t)(uintptr_t)endpoint_buffers[i];
    usb->endpoint[0].control = TX_NAK;
    for (unsigned i=1;i<=3;i++) usb->endpoint[i].control = TX_NAK|AUTO_TOGGLE;
    usb->endpoint[4].control = TX_NAK;
    usb->address = 0;
    usb->mode = DEVICE_MODE;
    IO16(0x1a) |= 0xc0;
    usb->interrupt_flags = 0xff;
    usb->port = PORT_ENABLED;
    usb->interrupts = RESET_TRANSFER_SUSPEND;
}
