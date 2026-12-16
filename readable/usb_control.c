/* Air75 V3 USB interrupt and control endpoint.
 * Addresses are assigned in the linker map. All USB packet lengths here are
 * measured in bytes. The control stage and data stage share the same DMA page.
 * This is a reconstruction of the stock four-interface layout. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "usb_transfer.h"

enum { USB_PACKET = 64 };
enum { BUS_RESET = 1, TRANSFER = 2, SUSPEND_CHANGE = 4 };
enum { PENDING_SETUP = 0x80, TOGGLE_OK = 0x40, PID_MASK = 0x30,
       PID_SETUP = 0x30, PID_IN = 0x20, PID_OUT = 0, ENDPOINT = 15 };
enum { TX_TOGGLE = 0x40, RX_TOGGLE = 0x80, TX_NAK = 2,
       TX_STALL = 3, RX_STALL = 12, BOTH_STALL = 0xcf };
enum { HOST_READ = 0x80, TYPE = 0x60, STANDARD = 0, CLASS = 0x20,
       RECIPIENT = 31, DEVICE = 0, EP = 2 };
enum { GET_STATUS = 0, CLEAR_FEATURE = 1, SET_FEATURE = 3, SET_ADDRESS = 5,
       GET_DESCRIPTOR = 6, GET_CONFIG = 8, SET_CONFIG = 9, GET_INTERFACE = 10,
       SET_INTERFACE = 11 };
enum { GET_IDLE = 2, GET_PROTOCOL = 3, SET_REPORT = 9, SET_IDLE = 10, SET_PROTOCOL = 11 };
enum { REMOTE_WAKE = 1, ASLEEP = 2, RESUMED = 4 };

typedef struct {
    uint8_t reserved[3], address, reserved4, bus_status, flags, token, received;
    uint8_t reserved9[0x20-9];
    struct { uint8_t length, unused1, control, unused3; } ep[5];
} Controller;

typedef struct { uint8_t type, request; uint16_t value, index, length; } Setup;
_Static_assert(offsetof(Controller, ep[4].control)==0x32, "USB register layout");
_Static_assert(sizeof(Setup)==8, "setup packet length");

extern volatile Controller usb;
extern const uint8_t device_desc[], config_desc[], languages[], serial[];
extern uint8_t manufacturer[], model_name[];
extern const uint8_t key_report[], bitmap_report[], mouse_report[], config_report[];
extern void copy_bytes(void *, const void *, unsigned);
extern bool wireless_mode(void);
extern void usb_led_update(uint8_t);
extern void accept_configuration_packet(uint8_t *, unsigned);

static uint16_t smaller(uint16_t a, uint16_t b) { return a < b ? a : b; }

/* Install a descriptor and prime the first packet. EP0 IN advances cursor
 * on subsequent completions. The four HID class records live in config_desc. */
static bool get_descriptor(const Setup *s)
{
    const uint8_t *data;
    unsigned length;
    uint8_t iface = s->index;
    switch (s->value >> 8) {
    case 1: data=device_desc; length=18; break;
    case 2: data=config_desc; length=123; break;
    case 3:
        switch ((uint8_t)s->value) {
        case 0: data=languages; length=4; break;
        case 1: data=manufacturer; length=data[0]; break;
        case 2: data=model_name; length=data[0]; break;
        case 3: data=serial; length=38; break;
        default: return false;
        }
        break;
    case 0x21:
        if (iface >= INTERFACES) return false;
        data=config_desc + (iface < 2 ? 18 : 25) + 25*iface;
        length=9;
        break;
    case 0x22:
        switch (iface) {
        case 0: data=key_report; length=62; break;
        case 1: data=bitmap_report; length=57; break;
        case 2: data=mouse_report; length=123; break;
        case 3: data=config_report; length=34; state.ready=1; break;
        default: return false;
        }
        break;
    default: return false;
    }
    state.remaining=smaller(s->length,length);
    unsigned packet=smaller(state.remaining,USB_PACKET);
    copy_bytes(endpoint_buffers[0],data,packet);
    state.cursor=data+packet;
    return true;
}

static bool hid_request(const Setup *s)
{
    if (s->request == SET_REPORT) return true;  /* bytes arrive at OUT */
    if (s->index >= INTERFACES) return false;
    switch (s->request) {
    case GET_IDLE:     control_buffer[0]=state.idle[s->index]; break;
    case SET_IDLE:     state.idle[s->index]=s->value >> 8; break;
    case GET_PROTOCOL: control_buffer[0]=state.protocol[s->index]; break;
    case SET_PROTOCOL: state.protocol[s->index]=s->value; break;
    default: return false;
    }
    return true;
}

static bool endpoint_halted(unsigned address)
{
    unsigned ep=address & 0x7f;
    if (ep==0 || ep>3 || address>0x83) return false;
    unsigned ctl=usb.ep[ep].control;
    return (address & 0x80) ? (ctl & 0x43)==TX_STALL : (ctl & 0x8c)==RX_STALL;
}
static bool feature(const Setup *s, bool set)
{
    unsigned who=s->type & RECIPIENT;
    if (who==DEVICE) {
        if (s->value==1) {
            if (set) state.power |= REMOTE_WAKE;
            else state.power &= ~REMOTE_WAKE;
        }
        return true;
    }
    unsigned addr=set ? s->index : (uint8_t)s->index;
    unsigned ep=addr & 0x7f;
    if (who!=EP || ep==0 || ep>3 || addr>0x83) return false;
    volatile uint8_t *ctrl=&usb.ep[ep].control;
    if (addr & 0x80) *ctrl=(*ctrl & ~0x43) | (set ? TX_STALL : TX_NAK);
    else             *ctrl=(*ctrl & ~0x8c) | (set ? RX_STALL : 0);
    return true;
}
static bool standard_request(const Setup *s)
{
    uint8_t *reply=endpoint_buffers[0];
    switch (s->request) {
    case GET_STATUS:
        if ((s->type & RECIPIENT)==EP) reply[0]=endpoint_halted(s->index);
        else if ((s->type & RECIPIENT)==DEVICE) reply[0]=state.power ? 2 : 0;
        reply[1]=0;
        state.remaining=smaller(state.remaining,2);
        return true;
    case CLEAR_FEATURE: return feature(s,false);
    case SET_FEATURE: return feature(s,true);
    case SET_ADDRESS: state.remaining=(uint8_t)s->value; return true;
    case GET_DESCRIPTOR:
        if (get_descriptor(s)) return true;
        state.remaining=0;
        return false;
    case GET_CONFIG: case GET_INTERFACE:
        reply[0]=(s->request==GET_CONFIG) ? state.configuration : 0;
        state.remaining=smaller(state.remaining,1);
        return true;
    case SET_CONFIG: state.configuration=s->value; return true;
    case SET_INTERFACE: return true;
    default: return false;
    }
}

static void setup_transaction(void)
{
    usb.ep[0].control=0xc2;
    /* A response may overwrite the original 8-byte setup packet. */
    Setup s;
    copy_bytes((uint8_t *)&s,endpoint_buffers[0],sizeof s);
    state.remaining=s.length;
    state.request=s.request;
    bool accepted=true;
    switch (s.type & TYPE) {
    case STANDARD: accepted=standard_request(&s); break;
    case CLASS:    accepted=hid_request(&s); break;
    default: break;  /* observed vendor behavior for other request types */
    }
    if (!accepted) {
        state.ready=1;
        usb.flags=TRANSFER;
        usb.ep[0].control=BOTH_STALL;
        return;
    }
    unsigned count=(s.type & HOST_READ) ? smaller(state.remaining,USB_PACKET) : 0;
    state.remaining-=count;
    usb.ep[0].length=count;
    usb.ep[0].control=TX_TOGGLE|RX_TOGGLE;
    usb.flags=TRANSFER;
}
static void control_in(void)
{
    switch (state.request) {
    case SET_ADDRESS:
        state.ready=0;
        for (unsigned i=0;i<INTERFACES;i++) state.busy[i]=0;
        usb.address=(usb.address & 0x80) | state.remaining;
        usb.ep[0].control=TX_NAK;
        break;
    case GET_DESCRIPTOR: {
        unsigned count=smaller(state.remaining,USB_PACKET);
        copy_bytes(endpoint_buffers[0],state.cursor,count);
        state.remaining-=count;
        state.cursor+=count;
        usb.ep[0].control ^= TX_TOGGLE;
        usb.ep[0].length=count;
        break;
    }
    case SET_FEATURE: break;
    default:
        usb.ep[0].length=0;
        usb.ep[0].control=TX_NAK;
        state.ready=1;
    }
}
static void finish_token(uint8_t token)
{
    unsigned ep=token & ENDPOINT;
    if (ep>4) return;
    if ((token & PID_MASK)==PID_IN) {
        if (ep==0) control_in();
        else {
            /* The toggle and NAK transitions are separate MMIO transactions. */
            usb.ep[ep].control ^= TX_TOGGLE;
            usb.ep[ep].control=(usb.ep[ep].control & ~3u) | TX_NAK;
            state.busy[ep-1]=0;
        }
    } else if ((token & PID_MASK)==PID_OUT) {
        if (ep==0) {
            if (state.request==SET_REPORT && !wireless_mode())
                usb_led_update(*endpoint_buffers[0]);
        } else if (usb.token & TOGGLE_OK) {
            usb.ep[ep].control ^= RX_TOGGLE;
            /* A successful OUT samples the length even on endpoints 1–3. */
            unsigned length=usb.received;
            if (ep==4) accept_configuration_packet(endpoint_buffers[0]+USB_PACKET,length);
        }
    }
}
void usb_control_irq(void)
{
    uint8_t flags=usb.flags;
    if (flags & TRANSFER) {
        uint8_t token=usb.token;
        if ((token & PID_MASK)!=PID_SETUP) {
            /* Hardware updates this register between phases. The stock ISR
             * samples it again for dispatch, toggle and pending SETUP. */
            finish_token(usb.token);
            usb.flags=TRANSFER;
        }
        if (usb.token & PENDING_SETUP) setup_transaction();
    } else if (flags & BUS_RESET) {
        usb.address=0;
        for (unsigned ep=0;ep<4;ep++) usb.ep[ep].control=TX_NAK;
        usb.flags=BUS_RESET;
    } else if (flags & SUSPEND_CHANGE) {
        if (usb.bus_status & 4) {
            if (state.ready==1) state.suspended=1;
            state.power|=ASLEEP;
        } else {
            state.suspended=0;
            state.power&=~ASLEEP;
            if (!(state.power & REMOTE_WAKE)) state.power|=RESUMED;
        }
        usb.flags=SUSPEND_CHANGE;
    } else {
        /* Acknowledge any other asserted bits, even when no PID is pending. */
        usb.flags=flags;
    }
}
