/* Controller command completion and status events. Other HCI requests
 * (extended advertising parameters and inbound packets) have dedicated parsers. */
#include "hci_commands.h"
#include "radio_hw.h"

extern void forward_46d8c(uint16_t opcode,unsigned size,const uint8_t *reply);
extern void hci_event_status(uint8_t status,uint16_t opcode);
extern uint8_t host_flow_mode;
extern uint16_t host_buffer_limit;

static __attribute__((noinline)) void apply_enable_controller_flag(void)
{
    radio_bank->control |= 1u<<8;
}
void enable_controller_flag(void)
{
    apply_enable_controller_flag();
}

static __attribute__((noinline)) unsigned apply_hci_disconnect(unsigned handle,unsigned reason)
{
    unsigned status=ble_disconnect(handle,reason);
    hci_event_status(status,0x0406);
    return 0;
}
unsigned hci_disconnect(unsigned handle,unsigned reason)
{
    return apply_hci_disconnect(handle,reason);
}

unsigned hci_link_command(unsigned handle,unsigned op)
{
    return ble_link_command(handle,op);
}

static __attribute__((noinline)) unsigned apply_hci_validate_counts(unsigned count,const uint16_t *handles,const uint16_t *packets)
{
    if (count && handles && packets && *packets) return 0;
    uint8_t error=0x12;
    forward_46d8c(0x0c35,1,&error);
    return error;
}
unsigned hci_validate_counts(unsigned count,const uint16_t *handles,const uint16_t *packets)
{
    return apply_hci_validate_counts(count,handles,packets);
}

unsigned hci_flow_mode(unsigned mode)
{
    host_flow_mode=mode;
    uint8_t status=0;
    forward_46d8c(0x0c49,1,&status);
    return status;
}

unsigned hci_public_address(void)
{
    uint8_t reply[7];
    reply[0]=ble_read_address(reply+1);
    forward_46d8c(0x1009,sizeof reply,reply);
    return reply[0];
}

unsigned hci_read_buffer_size(void)
{
    uint8_t reply[4];
    reply[0]=ble_read_limits(reply+1);
    forward_46d8c(0x2002,sizeof reply,reply);
    return reply[0];
}

unsigned hci_random_address(const uint8_t *address)
{
    uint8_t status=ble_set_random_address(address);
    forward_46d8c(0x2005,1,&status);
    return status;
}

unsigned hci_advertising_enable(unsigned enable)
{
    uint8_t status=ble_advertising_enable(enable);
    forward_46d8c(0x200a,1,&status);
    return status;
}

unsigned hci_cancel_connection(void)
{
    uint8_t status=ble_cancel_connection();
    forward_46d8c(0x200e,1,&status);
    return 0;
}

unsigned hci_clear_filter(void)
{
    uint8_t status=ble_allow_clear();
    forward_46d8c(0x2010,1,&status);
    return status;
}

unsigned hci_add_filter(unsigned kind,const uint8_t *address)
{
    uint8_t status=ble_allow_peer(kind,address);
    forward_46d8c(0x2011,1,&status);
    return status;
}

static __attribute__((noinline)) unsigned apply_hci_connection_update(unsigned handle,unsigned lo,unsigned hi,unsigned latency, unsigned timeout,unsigned min_ce,unsigned max_ce)
{
    unsigned status=ble_change_parameters(handle,lo,hi,latency,timeout,min_ce,max_ce);
    hci_event_status(status,0x2013);
    return status;
}
unsigned hci_connection_update(unsigned handle,unsigned lo,unsigned hi,unsigned latency, unsigned timeout,unsigned min_ce,unsigned max_ce)
{
    return apply_hci_connection_update(handle,lo,hi,latency,timeout,min_ce,max_ce);
}

unsigned hci_random_bytes(void)
{
    uint8_t reply[9];
    reply[0]=ble_random_octets(reply+1);
    forward_46d8c(0x2018,sizeof reply,reply);
    return 0;
}

static __attribute__((noinline)) unsigned apply_hci_start_encryption(unsigned handle,const uint8_t *random,unsigned ediv, const uint8_t *key)
{
    unsigned status=ble_begin_encryption(handle,random,ediv,key);
    hci_event_status(status,0x2019);
    return 0;
}
unsigned hci_start_encryption(unsigned handle,const uint8_t *random,unsigned ediv, const uint8_t *key)
{
    return apply_hci_start_encryption(handle,random,ediv,key);
}

unsigned hci_long_key(unsigned handle,const uint8_t *key)
{
    uint8_t reply[]={ ble_long_key(handle,key),handle,handle>>8 };
    forward_46d8c(0x201a,sizeof reply,reply);
    return 0;
}

unsigned hci_reject_key(unsigned handle)
{
    uint8_t reply[]={ ble_no_key(handle),handle,handle>>8 };
    forward_46d8c(0x201b,sizeof reply,reply);
    return 0;
}

unsigned hci_parameter_reply(unsigned handle,unsigned lo,unsigned hi,unsigned latency, unsigned timeout,unsigned min_ce,unsigned max_ce)
{
    uint8_t reply[]={ ble_parameters_reply(handle,lo,hi,latency,timeout,min_ce,max_ce),handle,handle>>8 };
    forward_46d8c(0x2020,sizeof reply,reply);
    return 0;
}

unsigned hci_reject_parameters(unsigned handle,unsigned reason)
{
    uint8_t reply[]={ ble_parameters_reject(handle,reason),handle,handle>>8 };
    forward_46d8c(0x2021,sizeof reply,reply);
    return 0;
}

unsigned hci_add_resolving(unsigned kind,const uint8_t *address, const uint8_t *peer_key,const uint8_t *local_key)
{
    uint8_t status=ble_resolving_add(kind,address,peer_key,local_key);
    forward_46d8c(0x2027,1,&status);
    return status;
}

unsigned hci_clear_resolving(void)
{
    uint8_t status=ble_resolving_clear();
    forward_46d8c(0x2029,1,&status);
    return status;
}

unsigned hci_resolution_enable(unsigned on)
{
    uint8_t status=ble_resolution_enable(on);
    forward_46d8c(0x202d,1,&status);
    return status;
}

unsigned hci_private_timeout(unsigned seconds)
{
    uint8_t status=ble_private_timeout(seconds);
    forward_46d8c(0x202e,1,&status);
    return status;
}

unsigned hci_default_phy(unsigned all,unsigned tx,unsigned rx)
{
    uint8_t status=ble_default_phy(all,tx,rx);
    forward_46d8c(0x2031,1,&status);
    return status;
}

static __attribute__((noinline)) unsigned apply_hci_set_phy(unsigned handle,unsigned all,unsigned tx,unsigned rx,unsigned coding)
{
    unsigned status=ble_update_phy(handle,all,tx,rx,coding);
    hci_event_status(status,0x2032);
    return status;
}
unsigned hci_set_phy(unsigned handle,unsigned all,unsigned tx,unsigned rx,unsigned coding)
{
    return apply_hci_set_phy(handle,all,tx,rx,coding);
}

unsigned hci_extended_data(unsigned handle,unsigned operation,unsigned preference, unsigned length,const uint8_t *data)
{
    uint8_t status=ble_extended_data(handle,operation,preference,length,data);
    forward_46d8c(0x2037,1,&status);
    return status;
}

unsigned hci_scan_response(unsigned handle,unsigned operation,unsigned preference, unsigned length,const uint8_t *data)
{
    uint8_t status=ble_extended_response(handle,operation,preference,length,data);
    forward_46d8c(0x2038,1,&status);
    return status;
}

unsigned hci_extended_enable(unsigned enable,unsigned count,const uint8_t *handles, const uint16_t *durations,const uint8_t *limits)
{
    uint8_t status=ble_extended_enable(enable,count,handles,durations,limits);
    forward_46d8c(0x2039,1,&status);
    return status;
}

unsigned hci_periodic_parameters(unsigned handle,unsigned lo,unsigned hi,unsigned flags)
{
    uint8_t status=ble_periodic_parameters(handle,lo,hi,flags);
    forward_46d8c(0x203e,1,&status);
    return status;
}

unsigned hci_periodic_payload(unsigned handle,unsigned operation,unsigned size,const uint8_t *data)
{
    uint8_t status=ble_periodic_data(handle,operation,size,data);
    forward_46d8c(0x203f,1,&status);
    return status;
}

unsigned hci_periodic_enable(unsigned enable,unsigned handle)
{
    uint8_t status=ble_periodic_enable(enable,handle);
    forward_46d8c(0x2040,1,&status);
    return status;
}

unsigned hci_extended_scan_enable(unsigned enable,unsigned duplicates,unsigned duration,unsigned period)
{
    uint8_t status=ble_extended_scan(enable,duplicates,duration,period);
    forward_46d8c(0x2042,1,&status);
    return status;
}

unsigned hci_buffer_limit(unsigned size)
{
    host_buffer_limit=size;
    return 0;
}

unsigned hci_cte_parameters(unsigned handle,unsigned length,unsigned type,unsigned count,unsigned size)
{
    uint8_t status=ble_cte_parameters(handle,length,type,count,size);
    forward_46d8c(0x2051,1,&status);
    return status;
}

unsigned hci_cte_enable(unsigned handle,unsigned enable)
{
    uint8_t status=ble_cte_enable(handle,enable);
    forward_46d8c(0x2052,1,&status);
    return status;
}

