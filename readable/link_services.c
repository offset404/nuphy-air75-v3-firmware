/* Radio callback installation and GAP task dispatch. */
#include "rf_link.h"
#include "peer.h"
typedef void (*RadioNotice)(unsigned);
extern Byte rf_save_task;
extern unsigned post_delayed_bits(unsigned,unsigned,unsigned);
extern void receiver_shutdown_default(void);
extern Peer *peer_for_task(unsigned);
extern unsigned issue_disconnect(unsigned,unsigned),active_peer_count(void);
extern unsigned fail_pairing(unsigned,const Byte *);
extern unsigned match_private_address(const Byte *,const Address *);
extern void *message_alloc(unsigned);
extern unsigned message_send(unsigned,void *);
extern Byte gap_controller_task;

static __attribute__((noinline)) void apply_radio_request_save(RadioNotice connected)
{
    rf_state.connected=connected;
    post_delayed_bits(rf_save_task,0x100,0);
}
void radio_request_save(RadioNotice connected)
{
    apply_radio_request_save(connected);
}

static __attribute__((noinline)) void apply_radio_set_callbacks(RadioNotice connected,RadioNotice disconnected,RadioNotice leds,RadioNotice held)
{
    rf_state.connected=connected;
    rf_state.disconnected=disconnected;
    rf_state.leds=leds;
    rf_state.long_hold=held;
}
void radio_set_callbacks(RadioNotice connected,RadioNotice disconnected,RadioNotice leds,RadioNotice held)
{
    apply_radio_set_callbacks(connected,disconnected,leds,held);
}

static __attribute__((noinline)) void apply_mark_and_start(void)
{
    rf_state.buffer=1;
    receiver_shutdown_default();
}
void mark_and_start(void)
{
    apply_mark_and_start();
}

/* The stock close hook returns immediate success (0x332f0). */
unsigned bond_close_store(void)
{
    return 0;
}

unsigned disconnect_next_peer(unsigned task,unsigned reason)
{
    Peer *p=peer_for_task(task);
    return p ? issue_disconnect(p->handle,reason) : 0x12;
}

unsigned low_interval(unsigned value)
{
    /* Test the original low octet after the full-width zero check. */
    return value && (Byte)(value-23)>=232;
}

typedef struct {
    Byte kind,reserved,opcode,status;
    uint16_t handle;
    Byte tx,rx;
} PhyNotice;

void notify_phy(unsigned task,const PhyNotice *event)
{
    PhyNotice *m=message_alloc(sizeof *m);
    if (!m) return;
    m->kind=0xd0;
    m->opcode=0x11;
    m->status=event->status;
    m->handle=event->handle;
    m->tx=event->tx;
    m->rx=event->rx;
    message_send(task,m);
}

void role_initialize_links(unsigned task)
{
    gap_controller_task=task;
}

unsigned bond_compare_identity(const Byte *irk,const Address *address)
{
    return match_private_address(irk,address);
}

unsigned bond_reject(unsigned handle,unsigned status)
{
    Byte reason=status;
    if (!find_peer(handle)) return 0x14;
    return fail_pairing(handle,&reason);
}

unsigned bond_links_active(void)
{
    return active_peer_count();
}

extern unsigned bond_gap_parameter(unsigned),set_extended_scan(unsigned,unsigned,unsigned,unsigned);
unsigned controller_scan_enable(unsigned enable)
{
    unsigned duplicates=bond_gap_parameter(0x15);
    unsigned duration=bond_gap_parameter(0x24);
    unsigned period=bond_gap_parameter(0x25);
    return set_extended_scan(enable,duplicates!=0,duration,period);
}

/* Inverse controller power scale. The thresholds are inclusive. */
static __attribute__((noinline)) int apply_radio_power_level(unsigned code)
{
    if (code>=61) return 6;
    if (code>=41) return 5;
    if (code>=29) return 4;
    if (code>=23) return 3;
    if (code>=19) return 2;
    if (code>=15) return 1;
    if (code>=13) return 0;
    if (code>=11) return -1;
    if (code>=9) return -3;
    if (code>=7) return -5;
    if (code>=4) return -8;
    if (code>=2) return -12;
    return -16;
}
int radio_power_level(unsigned code)
{
    return apply_radio_power_level(code);
}
