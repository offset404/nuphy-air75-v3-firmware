/* Fixed controller callback entry points. Each passes typed HCI event
 * arguments to its host-side handler. The final three unused hooks are
 * each one return instruction in the original firmware. */
#include <stdint.h>
extern void post_disconnect(uint8_t, uint16_t, uint8_t);
extern void post_security_state(uint8_t, uint16_t, uint8_t);
extern void post_version(uint8_t, uint16_t, uint8_t, uint16_t, uint16_t);
extern void post_completion(uint16_t, unsigned, const uint8_t *);
extern void post_command_status(uint8_t, uint16_t);
extern void post_completed_packets(unsigned, uint16_t, uint16_t);
extern void post_hardware_error(uint8_t);
extern void post_security_refresh(uint8_t, uint16_t);
extern unsigned deliver_inbound_packet(uint16_t, unsigned, unsigned, uint16_t *);
extern void post_connected(unsigned, uint16_t, uint8_t, uint8_t, const uint8_t *, uint16_t, uint16_t, uint16_t, uint8_t);
extern void post_connection_update(uint8_t, uint16_t, uint16_t, uint16_t, uint16_t);
extern void post_remote_features(uint8_t, uint16_t, const uint8_t *);
extern void post_request_05(uint16_t, const uint8_t *, uint16_t);
extern void post_link_parameters(uint16_t, uint16_t, uint16_t, uint16_t, uint16_t);
extern void reply_link_parameters(unsigned, uint16_t, uint16_t, uint16_t, uint16_t);
extern void post_link_lengths(uint16_t, uint16_t, uint16_t, uint16_t, uint16_t);
extern void post_enhanced_connected(unsigned, uint16_t, uint8_t, uint8_t, const uint8_t *, const uint8_t *, const uint8_t *, uint16_t, uint16_t, uint16_t, uint8_t);
extern void post_phy(uint8_t, uint16_t, uint8_t, uint8_t);
extern void post_sync(const uint8_t *);
extern void post_sync_lost(uint16_t);
extern void post_scan_timeout(void);
extern void post_advertising_end(uint8_t, uint8_t, uint16_t, uint8_t);
extern void post_scanner(uint8_t, uint8_t, const uint8_t *);
extern void post_channel_selection(uint16_t, uint8_t);

void hci_event_disconnect(uint8_t status, uint16_t link, uint8_t reason)
{
    post_disconnect(status, link, reason);
}

void hci_event_security(uint8_t status, uint16_t link, uint8_t value)
{
    post_security_state(status, link, value);
}

void hci_event_version(uint8_t status, uint16_t link, uint8_t version, uint16_t maker, uint16_t revision)
{
    post_version(status, link, version, maker, revision);
}

void forward_46d8c(uint16_t opcode, unsigned length, const uint8_t *data)
{
    post_completion(opcode, length, data);
}

void hci_event_status(uint8_t status, uint16_t opcode)
{
    post_command_status(status, opcode);
}

void hci_event_completed_packets(unsigned count, uint16_t link, uint16_t packets)
{
    post_completed_packets(count, link, packets);
}

void hci_event_error(uint8_t reason)
{
    post_hardware_error(reason);
}

void hci_event_refresh(uint8_t status, uint16_t link)
{
    post_security_refresh(status, link);
}

unsigned hci_event_inbound_packet(uint16_t link, unsigned type, unsigned length, uint16_t *data)
{
    return deliver_inbound_packet(link, type, length, data);
}

void hci_event_connected(unsigned status, uint16_t link, uint8_t role, uint8_t kind, const uint8_t *peer, uint16_t interval, uint16_t latency, uint16_t timeout, uint8_t accuracy)
{
    post_connected(status, link, role, kind, peer, interval, latency, timeout, accuracy);
}

void hci_event_parameters(uint8_t status, uint16_t link, uint16_t interval, uint16_t latency, uint16_t timeout)
{
    post_connection_update(status, link, interval, latency, timeout);
}

void hci_event_features(uint8_t status, uint16_t link, const uint8_t *features)
{
    post_remote_features(status, link, features);
}

void hci_event_key_request(uint16_t link, const uint8_t *nonce, uint16_t id)
{
    post_request_05(link, nonce, id);
}

void hci_event_remote_parameters(uint16_t link, uint16_t minimum, uint16_t maximum, uint16_t latency, uint16_t timeout)
{
    post_link_parameters(link, minimum, maximum, latency, timeout);
}

void hci_event_reply_parameters(unsigned link, uint16_t minimum, uint16_t maximum, uint16_t latency, uint16_t timeout)
{
    reply_link_parameters(link, minimum, maximum, latency, timeout);
}

void hci_event_lengths(uint16_t link, uint16_t tx, uint16_t tx_time, uint16_t rx, uint16_t rx_time)
{
    post_link_lengths(link, tx, tx_time, rx, rx_time);
}

void hci_event_enhanced_connected(unsigned status, uint16_t link, uint8_t role, uint8_t kind, const uint8_t *peer, const uint8_t *local_rpa, const uint8_t *peer_rpa, uint16_t interval, uint16_t latency, uint16_t timeout, uint8_t accuracy)
{
    post_enhanced_connected(status, link, role, kind, peer, local_rpa, peer_rpa, interval, latency, timeout, accuracy);
}

void hci_event_phy(uint8_t status, uint16_t link, uint8_t tx, uint8_t rx)
{
    post_phy(status, link, tx, rx);
}

void hci_event_sync(const uint8_t *data)
{
    post_sync(data);
}

void hci_event_sync_lost(uint16_t link)
{
    post_sync_lost(link);
}

void hci_event_scan_timeout(void)
{
    post_scan_timeout();
}

void hci_event_advertising_end(uint8_t status, uint8_t slot, uint16_t link, uint8_t count)
{
    post_advertising_end(status, slot, link, count);
}

void hci_event_scanner(uint8_t slot, uint8_t kind, const uint8_t *address)
{
    post_scanner(slot, kind, address);
}

void hci_event_channel_selection(uint16_t link, uint8_t method)
{
    post_channel_selection(link, method);
}

void hci_unused_46da0(unsigned handle) { (void)handle; }
void hci_unused_46dfa(const uint8_t *report) { (void)report; }
void hci_unused_46dfc(const uint8_t *report) { (void)report; }
