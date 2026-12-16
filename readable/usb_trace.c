/* Nonblocking trace messages use the configuration endpoint. */
#include <stdint.h>
#include <stdarg.h>

typedef struct {
    unsigned sent, busy, disconnected, other, truncated, format_error;
} TraceStats;
extern TraceStats trace_stats;
extern unsigned high_logging(void), try_ep4(const void *,uint8_t);
extern int format_trace(char *,unsigned,const char *,va_list);
extern void low_fill(void *,unsigned,unsigned), copy_bytes(void *,const void *,unsigned);

void high_print(const char *format,...)
{
    if (!high_logging()) return;
    char text[64];
    int length=-1;
    if (format) {
        va_list args;
        va_start(args,format);
        length=format_trace(text,62,format,args);
        va_end(args);
    }
    if (length<0) { trace_stats.format_error++; return; }
    if (!length) return;
    if (length>61) {
        length=61;
        trace_stats.truncated++;
    }
    uint8_t report[64];
    low_fill(report,0,sizeof report);
    report[0]=0xfe;
    report[1]=1;
    copy_bytes(report+3,text,length);
    switch (try_ep4(report,sizeof report)) {
    case 0: trace_stats.sent++; break;
    case 1: trace_stats.disconnected++; break;
    case 2: trace_stats.busy++; break;
    default: trace_stats.other++; break;
    }
}

typedef struct {
    volatile uint8_t control, port, interrupt_enable;
} PortControl;
extern PortControl usb_port;
extern volatile uint16_t clock_control;
extern volatile uint32_t usb_irq_disable;
extern uint8_t usb_suspended;
extern void usb_configure_pins_b(unsigned mask,unsigned mode);
extern void repeat_delay(unsigned duration);

/* Preserve the two explicit RVC settling cycles after the interrupt
 * disable write. The chip's interrupt latency is not modeled by Unicorn. */
static __attribute__((noinline)) void mask_usb_interrupt(void)
{
    usb_irq_disable=1u<<22;
    __asm__ volatile ("nop\n\tnop" ::: "memory");
}

void disable_usb_port(void)
{
    clock_control&=~0xc0u;
    usb_port.port=0;
    usb_port.control=0;
    usb_port.interrupt_enable=0;
    usb_configure_pins_b(0xc00,2);
    mask_usb_interrupt();
}

static __attribute__((noinline)) void set_resume_signal(unsigned level)
{
    usb_port.port=(usb_port.port&~4u)|level;
}

void low_wake_usb(void)
{
    if (!usb_suspended) return;
    clock_control&=~0x40u;
    set_resume_signal(4);
    repeat_delay(2);
    set_resume_signal(0);
    clock_control|=0x40;
}
