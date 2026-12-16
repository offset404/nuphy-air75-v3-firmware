/* Device-side HID and configuration transmit path. EP1 through EP3 use
 * separate double buffers. EP4 shares the control endpoint's DMA area. */
#include <stdbool.h>
#include <stdint.h>
#include "report_transport.h"
#include "usb_transfer.h"

extern void signal_event(void), radio_start_task(void), write_mode(void);
extern void usb_start_controller(void), low_wake_usb(void);
extern void usb_arm_primary(unsigned), usb_arm_bitmap(unsigned);
extern void usb_arm_pointer_controls(unsigned), usb_arm_config_channel(unsigned);
extern void cfg_save_irq(unsigned *), cfg_restore_irq(unsigned);
extern void copy_bytes(void *,const void *,unsigned);
extern unsigned ticks(void);
extern void rtc_delay(unsigned), repeat_delay(unsigned), soft_reset(void);
extern bool wireless_mode(void);
extern unsigned read_switch(void), wireless_select_ble(unsigned, unsigned);
extern void high_print(const char *, ...);
extern const char usb_restart_message[], ble_disabled_message[];
extern volatile uint8_t serial_status;
extern volatile uint32_t usb_irq_enable;
typedef struct {
    uint32_t direction, reserved[3], pull_up, pull_down;
} PinBank;
extern volatile PinBank usb_pins;
extern uint8_t usb_leds;
extern uint8_t manufacturer[], model_name[];
extern uint8_t hid_dma[3][128];

/* A reserved, single-return operation in the original USB interface. */
void usb_no_action(void) {}
void usb_register(void)
{
    signal_event();
    radio_start_task();
}

void usb_prepare_pins(void)
{
    while (!(serial_status & 0x40))
        __asm__ volatile ("nop" ::: "memory");
    write_mode();
    for (unsigned pin=0x100; pin<=0x200; pin<<=1) {
        usb_pins.pull_down |= pin;
        usb_pins.pull_up &= ~pin;
        usb_pins.direction &= ~pin;
    }
}

void usb_reboot(void)
{
    repeat_delay(10);
    high_print(usb_restart_message);
    soft_reset();
}

void io_ble_select(unsigned slot,unsigned pair)
{
    if (wireless_mode()) wireless_select_ble(slot,pair);
    else high_print(ble_disabled_message);
}

unsigned alternate_slot(void)
{
    return (uint8_t)read_switch();
}

/* The original checks only the first character. Preserve any customized
 * suffix if the initial matches, including the descriptor's length. */
static __attribute__((noinline)) void restore_names(void)
{
    if (manufacturer[2]!='N') {
        uint16_t *name=(uint16_t *)(manufacturer+2);
        name[0]='N'; name[1]='u'; name[2]='P'; name[3]='h'; name[4]='y';
    }
    if (model_name[2]!='A') {
        uint16_t *name=(uint16_t *)(model_name+2);
        model_name[0]=18;
        name[0]='A'; name[1]='i'; name[2]='r'; name[3]='7'; name[4]='5';
        name[5]=' '; name[6]='V'; name[7]='3';
    }
}

__attribute__((noinline))
void usb_initialize(void)
{
    restore_names();
    endpoint_buffers[0]=control_buffer;
    for (unsigned i=0;i<3;++i) endpoint_buffers[i+1]=hid_dma[i];
    usb_start_controller();
    usb_irq_enable=1u<<22;
}
void usb_open(void) { usb_initialize(); }
static __attribute__((noinline)) unsigned apply_usb_is_suspended(void)
{
    return state.suspended;
}
unsigned usb_is_suspended(void)
{
    return apply_usb_is_suspended();
}
static __attribute__((noinline)) void apply_usb_led_update(uint8_t leds)
{
    usb_leds=leds;
}
void usb_led_update(uint8_t leds)
{
    apply_usb_led_update(leds);
}
static __attribute__((noinline)) uint8_t apply_usb_led_read(void)
{
    return usb_leds;
}
uint8_t usb_led_read(void)
{
    return apply_usb_led_read();
}

/* IN completion clears the busy byte in the IRQ. If the initial polling
 * budget is exhausted, a second clock spans retries. Expiration releases
 * the channel for a subsequent caller, never the current packet. */
static bool available(unsigned index)
{
    if (!state.ready) return false;
    unsigned start=ticks();
    while (state.busy[index]) {
        if (ticks()-start>2) {
            if (!state.busy[index]) break;
            if (!state.timeout[index]) state.timeout[index]=ticks();
            else {
                unsigned now=ticks();
                if (now-state.timeout[index]>2) {
                    state.busy[index]=0;
                    state.timeout[index]=0;
                }
            }
            return false;
        }
        rtc_delay(100);
    }
    return true;
}

typedef void (*ArmEndpoint)(unsigned);
static int send_hid(unsigned endpoint,ArmEndpoint arm,const void *packet,unsigned size)
{
    low_wake_usb();
    if (!available(endpoint-1)) return 0;
    uint8_t *buffer=endpoint_buffers[endpoint]+64;
    state.busy[endpoint-1]=1;
    copy_bytes(buffer,packet,size);
    arm((uint8_t)size);
    return 1;
}

__attribute__((noinline)) int usb_ep1(const void *packet,unsigned size)
{
    return send_hid(1,usb_arm_primary,packet,size);
}
__attribute__((noinline)) int usb_ep2(const void *packet,unsigned size)
{
    return send_hid(2,usb_arm_bitmap,packet,size);
}
__attribute__((noinline)) int usb_ep3(const void *packet,unsigned size)
{
    return send_hid(3,usb_arm_pointer_controls,packet,size);
}
unsigned usb_ep4(const void *packet,uint8_t size)
{
    if (!available(3)) return 0;
    state.busy[3]=1;
    copy_bytes(endpoint_buffers[0]+128,packet,size);
    usb_arm_config_channel(size);
    return 1;
}

/* Nonblocking trace path. Do not wake a suspended host here. */
unsigned try_ep4(const void *packet,uint8_t size)
{
    enum { SENT, OFFLINE, BUSY, BAD_ARGUMENT };
    if (!packet || !size || size>64) return BAD_ARGUMENT;
    unsigned flags, result;
    cfg_save_irq(&flags);
    if (!state.ready) result=OFFLINE;
    else if (state.busy[3]) result=BUSY;
    else {
        state.busy[3]=1;
        state.timeout[3]=0;
        copy_bytes(endpoint_buffers[0]+128,packet,size);
        usb_arm_config_channel(size);
        result=SENT;
    }
    cfg_restore_irq(flags);
    return result;
}

int send_primary(const SixKeyReport *r) { return usb_ep1(r,sizeof *r); }
int send_nkro(const BitmapReport *r) { return usb_ep2(&r->modifier,sizeof *r-1); }
int send_control(const ControlReport *r) { return usb_ep3(r,sizeof *r); }
int send_mouse(const PointerPayload *r)
{
    uint8_t packet[1+sizeof *r];
    packet[0]=REPORT_MOUSE;
    copy_bytes(packet+1,r,sizeof *r);
    return usb_ep3(packet,sizeof packet);
}
