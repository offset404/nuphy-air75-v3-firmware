/* RAM-side peer matching, reset and fast interrupt handlers. */
#include "radio_hw.h"
#include "protected_write.h"

typedef struct {
    uint8_t flags, kind, address[6];
} PeerAddress;
typedef struct RadioSession {
    uint8_t prefix[2];
    PeerAddress peer;
    uint8_t state[16];
    uint8_t first_key[16], second_key[16], reserved3a[2];
    struct RadioSession *next;
} RadioSession;

_Static_assert(offsetof(RadioSession,peer.address)==4 && offsetof(RadioSession,next)==60,
               "session peer list");
_Static_assert(offsetof(RadioSession,first_key)==26 && offsetof(RadioSession,second_key)==42,
               "private address fields");
extern RadioSession *radio_sessions;
extern volatile Countdown *radio_timer;
extern volatile uint8_t wake_pending, side_caps_suppressed, side_sleep;
extern volatile uint8_t led_release_pending, led_bus_busy;
extern unsigned radio_run_block(const uint8_t parameter[16],const uint8_t input[16],uint8_t out[16]);
extern int equal_bytes(const void *,const void *,unsigned);

void radio_wait_timeout(void)
{
    while (radio_timer->timeout) {}
}

/* Private addresses store a 24-bit hash and a 24-bit random portion.
 * Their byte order is reversed relative to the block engine's buffers. */
unsigned radio_address_matches(const uint8_t parameter[16],const uint8_t address[6])
{
    uint8_t input[16]={0}, hash[16]={0};
    input[15]=address[3];
    input[14]=address[4];
    input[13]=address[5];
    radio_run_block(parameter,input,hash);
    return hash[15]==address[0] && hash[14]==address[1] && hash[13]==address[2];
}

RadioSession *radio_find_session(const PeerAddress *peer)
{
    for (RadioSession *p=radio_sessions; p; p=p->next)
        if (p->peer.kind==(peer->kind & 1) &&
            equal_bytes(peer->address,p->peer.address,6)==1)
            return p;
    return NULL;
}

/* Both lookups use the same address transform. The fields are known
 * by position, but the local/remote identity assignment is unconfirmed. */
RadioSession *radio_match_first_key(const PeerAddress *peer)
{
    for (RadioSession *p=radio_sessions; p; p=p->next)
        if (radio_address_matches(p->first_key,peer->address)==1) return p;
    return NULL;
}

RadioSession *radio_match_second_key(const PeerAddress *peer)
{
    for (RadioSession *p=radio_sessions; p; p=p->next)
        if (radio_address_matches(p->second_key,peer->address)==1) return p;
    return NULL;
}

extern unsigned page_operation(unsigned,unsigned,void *,unsigned);
static volatile uint8_t *const sys=(volatile uint8_t *)0x40001000;
enum { RESET_STORAGE=4, LOCK=0x40, RESET_CONTROL=0x46 };

static __attribute__((noinline)) void request_reset(volatile uint8_t *regs)
{
    begin_protected_write_at(regs);
    regs[RESET_CONTROL] |= 1;
    regs[LOCK]=0;
}

void soft_reset(void)
{
    page_operation(RESET_STORAGE,0,NULL,0);
    request_reset(sys);
}

/* Machine reset is terminal even if the reset peripheral does not respond. */
_Noreturn void reset_and_halt(void)
{
    page_operation(RESET_STORAGE,0,NULL,0);
    volatile uint8_t *regs=sys;
    begin_protected_write_at(regs);
    *(volatile uint16_t *)(regs+0x2c)=0xffff;
    regs[LOCK]=0;
    request_reset(regs);
    for (;;) {}
}

extern void notify_enabled(uint8_t state);
extern void release_led_bus(void), usb_control_irq(void);

/* Stock hook consists solely of a return. Keep the call site editable. */
__attribute__((noipa)) void led_dma_done(void) {}

/* The vector ABI requires machine return. The CPU is expected to save
 * caller-saved context on entry as in the factory image. The four veneers
 * contain basic assembly only. Ordinary C handles all peripheral operations.
 * A generated-code audit checks their call targets and exact MRET endings. */
static inline __attribute__((always_inline)) void finish_wake(void)
{
    side_sleep=0;
    if (wake_pending==1) {
        wake_pending=0;
        notify_enabled(1);
    }
}

static __attribute__((used,noipa)) void gpio_a_body(void)
{
    side_caps_suppressed=0;
    volatile uint16_t *flags=(volatile uint16_t *)(sys+0x9c);
    (void)*flags;
    *flags=0xf00f;
    finish_wake();
}

__attribute__((naked)) void gpio_a_interrupt(void)
{
    __asm__("call gpio_a_body\n\tmret");
}

static __attribute__((used,noipa)) void gpio_b_body(void)
{
    side_caps_suppressed=0;
    *(volatile uint16_t *)(sys+0x9e)=0xff;
    finish_wake();
}

__attribute__((naked)) void gpio_b_interrupt(void)
{
    __asm__("call gpio_b_body\n\tmret");
}

static __attribute__((used,noipa)) void led_dma_body(void)
{
    volatile uint8_t *spi=(volatile uint8_t *)0x40004000;
    enum { CONTROL=1, INTERRUPTS=2, STATUS=6, COMPLETE=1 };
    spi[INTERRUPTS]=0;
    if (spi[STATUS] & COMPLETE) {
        spi[CONTROL] &= ~1;
        spi[STATUS] |= COMPLETE;
        if (led_release_pending) {
            release_led_bus();
            led_release_pending=0;
        }
        led_dma_done();
        led_bus_busy=0;
    }
}

__attribute__((naked)) void led_dma_interrupt(void)
{
    __asm__("call led_dma_body\n\tmret");
}

__attribute__((naked)) void usb_fast_interrupt(void)
{
    __asm__("call usb_control_irq\n\tmret");
}

extern void (*volatile main_callback)(void);
_Noreturn void run_main_callback(void)
{
    void (*callback)(void);
    while ((callback=main_callback)) callback();
    for (;;) {}
}
