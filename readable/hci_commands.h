#pragma once
#include <stdint.h>

/* Shared RV32 HCI interface. A status event returns immediately. A completion
 * event may update the first byte of its reply before returning. */
extern unsigned ble_disconnect(unsigned handle,unsigned reason);
unsigned hci_disconnect(unsigned handle,unsigned reason);
extern unsigned ble_link_command(unsigned handle,unsigned op);
unsigned hci_link_command(unsigned handle,unsigned op);
unsigned hci_validate_counts(unsigned count,const uint16_t *handles,const uint16_t *packets);
unsigned hci_flow_mode(unsigned mode);
extern unsigned ble_read_address(uint8_t *address);
unsigned hci_public_address(void);
extern unsigned ble_read_limits(uint8_t *out);
unsigned hci_read_buffer_size(void);
extern unsigned ble_set_random_address(const uint8_t *address);
unsigned hci_random_address(const uint8_t *address);
extern unsigned ble_advertising_enable(unsigned enable);
unsigned hci_advertising_enable(unsigned enable);
extern unsigned ble_cancel_connection(void);
unsigned hci_cancel_connection(void);
extern unsigned ble_allow_clear(void);
unsigned hci_clear_filter(void);
extern unsigned ble_allow_peer(unsigned kind,const uint8_t *address);
unsigned hci_add_filter(unsigned kind,const uint8_t *address);
extern unsigned ble_change_parameters(unsigned handle,unsigned lo,unsigned hi,unsigned latency,
                                unsigned timeout,unsigned min_ce,unsigned max_ce);
unsigned hci_connection_update(unsigned handle,unsigned lo,unsigned hi,unsigned latency, unsigned timeout,unsigned min_ce,unsigned max_ce);
extern unsigned ble_random_octets(uint8_t *out);
unsigned hci_random_bytes(void);
extern unsigned ble_begin_encryption(unsigned handle,const uint8_t *random,unsigned ediv,
                              const uint8_t *key);
unsigned hci_start_encryption(unsigned handle,const uint8_t *random,unsigned ediv, const uint8_t *key);
extern unsigned ble_long_key(unsigned handle,const uint8_t *key);
unsigned hci_long_key(unsigned handle,const uint8_t *key);
extern unsigned ble_no_key(unsigned handle);
unsigned hci_reject_key(unsigned handle);
extern unsigned ble_parameters_reply(unsigned handle,unsigned lo,unsigned hi,unsigned latency,
                              unsigned timeout,unsigned min_ce,unsigned max_ce);
unsigned hci_parameter_reply(unsigned handle,unsigned lo,unsigned hi,unsigned latency, unsigned timeout,unsigned min_ce,unsigned max_ce);
extern unsigned ble_parameters_reject(unsigned handle,unsigned reason);
unsigned hci_reject_parameters(unsigned handle,unsigned reason);
extern unsigned ble_resolving_add(unsigned kind,const uint8_t *address,
                           const uint8_t *peer_key,const uint8_t *local_key);
unsigned hci_add_resolving(unsigned kind,const uint8_t *address, const uint8_t *peer_key,const uint8_t *local_key);
extern unsigned ble_resolving_clear(void);
unsigned hci_clear_resolving(void);
extern unsigned ble_resolution_enable(unsigned on);
unsigned hci_resolution_enable(unsigned on);
extern unsigned ble_private_timeout(unsigned seconds);
unsigned hci_private_timeout(unsigned seconds);
extern unsigned ble_default_phy(unsigned all,unsigned tx,unsigned rx);
unsigned hci_default_phy(unsigned all,unsigned tx,unsigned rx);
extern unsigned ble_update_phy(unsigned handle,unsigned all,unsigned tx,unsigned rx,unsigned coding);
unsigned hci_set_phy(unsigned handle,unsigned all,unsigned tx,unsigned rx,unsigned coding);
extern unsigned ble_extended_data(unsigned handle,unsigned operation,unsigned preference,
                            unsigned length,const uint8_t *data);
unsigned hci_extended_data(unsigned handle,unsigned operation,unsigned preference, unsigned length,const uint8_t *data);
extern unsigned ble_extended_response(unsigned handle,unsigned operation,unsigned preference,
                                unsigned length,const uint8_t *data);
unsigned hci_scan_response(unsigned handle,unsigned operation,unsigned preference, unsigned length,const uint8_t *data);
extern unsigned ble_extended_enable(unsigned enable,unsigned count,const uint8_t *handles,
                             const uint16_t *durations,const uint8_t *limits);
unsigned hci_extended_enable(unsigned enable,unsigned count,const uint8_t *handles, const uint16_t *durations,const uint8_t *limits);
extern unsigned ble_periodic_parameters(unsigned handle,unsigned lo,unsigned hi,unsigned flags);
unsigned hci_periodic_parameters(unsigned handle,unsigned lo,unsigned hi,unsigned flags);
extern unsigned ble_periodic_data(unsigned handle,unsigned operation,unsigned size,const uint8_t *data);
unsigned hci_periodic_payload(unsigned handle,unsigned operation,unsigned size,const uint8_t *data);
extern unsigned ble_periodic_enable(unsigned enable,unsigned handle);
unsigned hci_periodic_enable(unsigned enable,unsigned handle);
extern unsigned ble_extended_scan(unsigned enable,unsigned duplicates,unsigned duration,unsigned period);
unsigned hci_extended_scan_enable(unsigned enable,unsigned duplicates,unsigned duration,unsigned period);
unsigned hci_buffer_limit(unsigned size);
extern unsigned ble_cte_parameters(unsigned handle,unsigned length,unsigned type,unsigned count,unsigned size);
unsigned hci_cte_parameters(unsigned handle,unsigned length,unsigned type,unsigned count,unsigned size);
extern unsigned ble_cte_enable(unsigned handle,unsigned enable);
unsigned hci_cte_enable(unsigned handle,unsigned enable);
unsigned ble_submit_acl(unsigned handle,unsigned type,unsigned size,uint8_t *data);
