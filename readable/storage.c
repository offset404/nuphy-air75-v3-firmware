/* RAM-only serial storage driver. These routines cannot fetch instructions
 * from flash while the serial port owns the bus. The small public helpers
 * still sit at the old call addresses. They now name the MMIO registers
 * directly instead of assuming a controller base passed implicitly in s0. */
#include <stdint.h>

typedef struct {
    volatile uint32_t word;
    volatile uint8_t data, reserved, status;
} SerialPort;
#define SERIAL (*(SerialPort *)0x40001800u)
#define SYS ((volatile uint8_t *)0x40001000u)
#define IRQ ((volatile uint32_t *)0xe000e000u)

enum {
    RESET_DEVICE=4, READ_ID=6, FOLD_ID=7, UPDATE_STATUS=8,
    ERASE_CONFIG=9, PROGRAM_CONFIG=10, READ_CONFIG=11, WAKE=12, STANDBY=13,
    ERASE_REGION=1, PROGRAM_REGION=2, VERIFY_REGION=3,
    WRITE_ENABLE=6, READ_STATUS=5, FAST_READ=11, READ_UNIQUE=0x4b,
    PROGRAM=2, WINDOW=0x80000, PAGE=256, SECTOR=4096, BLOCK=65536,
    BUSY_BIT=0x80, COMMAND_MODE=5, WORD_MODE=0x15
};
enum { TIMEOUT=-1, OUT_OF_RANGE=-2, UNKNOWN=-4 };

_Noreturn void default_trap(void) { for (;;) {} }

static inline __attribute__((always_inline)) void wait_serial(void)
{
    while (SERIAL.status&BUSY_BIT) {}
}

/* Only the interface is constrained to the small original slot. */
static __attribute__((noinline)) void start_transfer(uint8_t command)
{
    SERIAL.status=0;
    SERIAL.status=COMMAND_MODE;
    __asm__ volatile("nop" ::: "memory");
    SERIAL.data=command;
}
static __attribute__((noinline)) void finish_transfer(void)
{
    wait_serial();
    SERIAL.status=0;
}
static __attribute__((noinline)) uint8_t read_serial_byte(void)
{
    wait_serial();
    return SERIAL.data;
}
static __attribute__((noinline)) void write_serial_byte(uint8_t value)
{
    wait_serial();
    SERIAL.data=value;
}

__attribute__((noipa)) void serial_begin(uint8_t command) { start_transfer(command); }
__attribute__((noipa)) void serial_stop(void) { finish_transfer(); }
__attribute__((noipa)) uint8_t serial_receive(void) { return read_serial_byte(); }
__attribute__((noipa)) void serial_send(uint8_t value) { write_serial_byte(value); }

static void enable_write(void)
{
    serial_begin(WRITE_ENABLE);
    serial_stop();
}

void serial_address(uint8_t command,unsigned address)
{
    unsigned count=5;
    if ((command&0xbf)!=FAST_READ) {
        enable_write();
        count=3;
    }
    serial_begin(command);
    /* Fast reads send the three address bytes plus two dummy bytes. */
    while (count--) {
        serial_send(address>>16);
        address<<=8;
    }
}

unsigned serial_poll(void)
{
    serial_stop();
    for (unsigned tries=0;tries<0x80000;++tries) {
        serial_begin(READ_STATUS);
        serial_receive();
        unsigned status=serial_receive();
        serial_stop();
        if (!(status&1)) return status|1;
    }
    return 0;
}

static int erase_span(unsigned address,unsigned n,unsigned largest)
{
    unsigned mask=largest/16-1;
    n=(n+(address&mask)+mask)&~mask;
    address&=~mask;
    /* Once a smaller erase size has been chosen the original never switches
     * back to a larger one, even when the next address is block aligned. */
    for (unsigned size=largest;size>=PAGE;size/=16) {
        if (address&(size-1)) continue;
        unsigned command=size==BLOCK ? 0xd8 : size==SECTOR ? 0x20 : 0x81;
        while (n>=size) {
            serial_address(command,address);
            if (!serial_poll()) return TIMEOUT;
            address+=size;
            n-=size;
        }
    }
    return 0;
}

static int program_bytes(unsigned address,const uint8_t *src,unsigned n)
{
    while (n) {
        serial_address(PROGRAM,address);
        do {
            serial_send(*src++);
            --n;
            ++address;
        } while (n && (address&(PAGE-1)));
        if (!serial_poll()) return TIMEOUT;
    }
    return 0;
}

static int program_words(unsigned address,const uint32_t *src,unsigned n)
{
    n/=4;
    while (n) {
        serial_address(PROGRAM,address);
        do {
            SERIAL.word=*src++;
            for (unsigned i=0;i<4;++i) {
                wait_serial();
                SERIAL.status=WORD_MODE;
            }
            --n;
            address+=4;
        } while (n && (address&(PAGE-1)));
        if (!serial_poll()) return TIMEOUT;
    }
    return 0;
}

static int verify_words(unsigned address,const uint32_t *words,unsigned n)
{
    serial_address(FAST_READ,address);
    while (n) {
        serial_receive();
        if (!((n-1)&3) && SERIAL.word!=*words++) return n;
        --n;
    }
    return 0;
}

static int special_request(unsigned op,unsigned address,uint8_t *data)
{
    uint32_t *words=(uint32_t *)data;
    switch (op) {
    case 0: break;
    case WAKE: serial_begin(0xab); break;
    case STANDBY: serial_begin(0xb9); break;
    case RESET_DEVICE:
        serial_begin(0x66);
        serial_stop();
        serial_begin(0x99);
        break;
    case READ_ID:
        serial_address(FAST_READ,address|WINDOW);
        for (unsigned i=0;i<8;++i) {
            serial_receive();
            if (i==3) words[0]=SERIAL.word;
        }
        if (address&0x2000) *(uint16_t *)(data+4)=SERIAL.word;
        else words[1]=SERIAL.word;
        break;
    case FOLD_ID:
        serial_address(READ_UNIQUE,0);
        words[0]=words[1]=0;
        for (unsigned i=16;i;--i) data[(i-1)&7]^=serial_receive();
        break;
    case UPDATE_STATUS: {
        unsigned bits=!address ? 0 : address==3 ? 0x3c : address==2 ? 0x50 : 0x44;
        if ((serial_poll()&0x7c)==bits) break;
        enable_write();
        serial_begin(1);
        serial_send(bits);
        serial_send(2);
        if (!serial_poll()) return TIMEOUT;
        break;
    }
    default: return UNKNOWN;
    }
    return 0;
}

static int transfer(unsigned op,unsigned address,void *data,unsigned count)
{
    if ((uint8_t)(op-ERASE_CONFIG)<3) {
        address+=0x70000;
        if (address>=0x78000 || address+count>0x78000) return OUT_OF_RANGE;
        address|=WINDOW;
        if (op==ERASE_CONFIG) return erase_span(address,count,SECTOR);
        if (op==PROGRAM_CONFIG) return program_bytes(address,data,count);
        serial_address(FAST_READ,address);
        uint8_t *p=data;
        while (count--) *p++=serial_receive();
        return 0;
    }
    if ((uint8_t)(op-ERASE_REGION)<3) {
        if (SYS[0x41]==0x83 && address>=WINDOW && address+count<2*WINDOW)
            address^=WINDOW;
        else {
            unsigned limit=(SYS[0x45]&0x20) ? WINDOW : 0x78000;
            if (address>=limit || address+count>limit) return OUT_OF_RANGE;
        }
        if (op==ERASE_REGION) return erase_span(address,count,BLOCK);
        if (op==PROGRAM_REGION) return program_words(address,data,count);
        return verify_words(address,data,count);
    }
    return special_request(op,address,data);
}

static inline void authorize_serial(void)
{
    SYS[0x40]=0x57;
    SYS[0x40]=0xa8;
}

unsigned page_operation(unsigned op,unsigned address,void *data,unsigned count)
{
    unsigned irq_low=IRQ[0];
    unsigned irq_high=IRQ[1];
    IRQ[0x180/4]=UINT32_MAX;
    IRQ[0x184/4]=UINT32_MAX;
    authorize_serial();
    int writing=op==ERASE_REGION || op==PROGRAM_REGION || (uint8_t)(op-ERASE_CONFIG)<2;
    SYS[0x44]|=writing ? 0xe0 : 0x20;
    SERIAL.status=4;
    serial_begin(0xff);
    serial_stop();
    int result=transfer(op,address,data,count);
    if (result!=TIMEOUT && result!=OUT_OF_RANGE) serial_stop();
    authorize_serial();
    SYS[0x44]&=0x10;
    IRQ[0x100/4]=irq_low;
    IRQ[0x104/4]=irq_high;
    return (unsigned)result;
}
