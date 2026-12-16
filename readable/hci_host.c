/* GAP and SMP call these public entry points. Keep separate addresses for
 * callback tables. EDIV arrives as two little-endian octets, possibly unaligned. */
#include "hci_commands.h"

unsigned issue_disconnect(unsigned handle,unsigned reason)
{
    return hci_disconnect(handle,reason);
}

unsigned smp_disconnect(unsigned handle,unsigned op)
{
    return hci_link_command(handle,op);
}

unsigned gap_controller_param58(unsigned size)
{
    return hci_buffer_limit(size);
}

unsigned gap_controller_param59(unsigned mode)
{
    return hci_flow_mode(mode);
}

unsigned host_credit_update(unsigned count,const uint16_t *handles,const uint16_t *packets)
{
    hci_validate_counts(count,handles,packets);
    return 0;
}

unsigned query_controller_address(void)
{
    return hci_public_address();
}

unsigned query_le_buffers(void)
{
    return hci_read_buffer_size();
}

unsigned apply_random_address(const uint8_t *address)
{
    return hci_random_address(address);
}

unsigned legacy_enable(unsigned enable)
{
    return hci_advertising_enable(enable);
}

unsigned cancel_le_create(void)
{
    return hci_cancel_connection();
}

unsigned clear_accept_list(void)
{
    return hci_clear_filter();
}

unsigned accept_identity(unsigned kind,const uint8_t *address)
{
    return hci_add_filter(kind,address);
}

unsigned update_peer_intervals(unsigned handle,unsigned lo,unsigned hi,unsigned latency, unsigned timeout,unsigned min_ce,unsigned max_ce)
{
    return hci_connection_update(handle,lo,hi,latency,timeout,min_ce,max_ce);
}

unsigned request_le_random(void)
{
    return hci_random_bytes();
}

static __attribute__((noinline)) unsigned apply_host_start_encryption(unsigned handle,const uint8_t *random,const uint8_t *ediv, const uint8_t *key)
{
    return hci_start_encryption(handle,random,ediv[0] | ediv[1]<<8,key);
}
unsigned host_start_encryption(unsigned handle,const uint8_t *random,const uint8_t *ediv, const uint8_t *key)
{
    return apply_host_start_encryption(handle,random,ediv,key);
}

unsigned smp_key_reply(unsigned handle,const uint8_t *key)
{
    return hci_long_key(handle,key);
}

unsigned smp_key_unavailable(unsigned handle)
{
    return hci_reject_key(handle);
}

unsigned accept_intervals(unsigned handle,unsigned lo,unsigned hi,unsigned latency, unsigned timeout,unsigned min_ce,unsigned max_ce)
{
    return hci_parameter_reply(handle,lo,hi,latency,timeout,min_ce,max_ce);
}

unsigned reject_intervals(unsigned handle,unsigned reason)
{
    return hci_reject_parameters(handle,reason);
}

unsigned resolve_identity(unsigned kind,const uint8_t *address, const uint8_t *peer_key,const uint8_t *local_key)
{
    return hci_add_resolving(kind,address,peer_key,local_key);
}

unsigned clear_resolving_list(void)
{
    return hci_clear_resolving();
}

unsigned bond_enable_resolver(unsigned on)
{
    return hci_resolution_enable(on);
}

unsigned gap_rotation_period(unsigned seconds)
{
    return hci_private_timeout(seconds);
}

unsigned role_configure_phy(unsigned all,unsigned tx,unsigned rx)
{
    return hci_default_phy(all,tx,rx);
}

unsigned gap_phy_update(unsigned handle,unsigned all,unsigned tx,unsigned rx,unsigned coding)
{
    return hci_set_phy(handle,all,tx,rx,coding);
}

unsigned write_ad_data(unsigned handle,unsigned operation,unsigned preference, unsigned length,const uint8_t *data)
{
    return hci_extended_data(handle,operation,preference,length,data);
}

unsigned write_response_data(unsigned handle,unsigned operation,unsigned preference, unsigned length,const uint8_t *data)
{
    return hci_scan_response(handle,operation,preference,length,data);
}

unsigned controller_advertising_enable(unsigned enable,unsigned count,const uint8_t *handles, const uint16_t *durations,const uint8_t *limits)
{
    return hci_extended_enable(enable,count,handles,durations,limits);
}

unsigned set_periodic_intervals(unsigned handle,unsigned lo,unsigned hi,unsigned flags)
{
    return hci_periodic_parameters(handle,lo,hi,flags);
}

unsigned write_periodic_data(unsigned handle,unsigned operation,unsigned size,const uint8_t *data)
{
    return hci_periodic_payload(handle,operation,size,data);
}

unsigned periodic_enable(unsigned enable,unsigned handle)
{
    return hci_periodic_enable(enable,handle);
}

unsigned set_extended_scan(unsigned enable,unsigned duplicates,unsigned duration,unsigned period)
{
    return hci_extended_scan_enable(enable,duplicates,duration,period);
}

unsigned set_cte_parameters(unsigned handle,unsigned length,unsigned type,unsigned count,unsigned size)
{
    return hci_cte_parameters(handle,length,type,count,size);
}

unsigned secondary_enable(unsigned handle,unsigned enable)
{
    return hci_cte_enable(handle,enable);
}

unsigned submit_acl_packet(unsigned handle,unsigned type,unsigned size,uint8_t *data)
{
    return ble_submit_acl(handle,type,size,data);
}

