#ifndef AIR75_RADIO_ABI_H
#define AIR75_RADIO_ABI_H
/* 60-byte interface shared between the board and the BLE runtime.
 * The target identifies its BLE library as V2.0. The field order agrees
 * with WCH CH58xBLE_ROM.h (V2.1). Cross-checked against the V2.0 board
 * defaults and the individual byte consumers at ble_config + 18..25. */
#include <stdint.h>
#include <stddef.h>

typedef uint8_t Byte;
typedef struct { Byte octet[6]; } Address;
typedef unsigned (*WordTransfer)(unsigned address,unsigned count,void *words);
typedef struct {
    Byte *heap;
    uint16_t heap_size, reserved;
    unsigned page;
    uint16_t page_size;
    Byte page_count, buffers;
    uint16_t packet_size;
    Byte tx_packets_per_event, rx_packets_per_event;
    Byte tx_power_code;        /* Encoded power level, not dBm. */
    Byte wake_lead_ticks;      /* Subtracted from idle time to wake early. */
    Byte clock_select;         /* Bit 7 selects the BLE timer. */
    Byte packed_links;         /* Low two bits count peripheral links. */
    Byte rx_window_widening_us, event_guard_ticks;
    Address address;
    uint64_t (*clock)(void);
    unsigned (*sleep)(unsigned);
    unsigned (*adc)(void);
    void (*prepare_clock)(void);
    void (*on_error)(unsigned reason,unsigned detail);
    WordTransfer read, write;
} RadioConfig;

_Static_assert(offsetof(RadioConfig,tx_packets_per_event)==18 &&
               offsetof(RadioConfig,rx_packets_per_event)==19 &&
               offsetof(RadioConfig,tx_power_code)==20 &&
               offsetof(RadioConfig,wake_lead_ticks)==21 &&
               offsetof(RadioConfig,clock_select)==22 &&
               offsetof(RadioConfig,packed_links)==23 &&
               offsetof(RadioConfig,rx_window_widening_us)==24 &&
               offsetof(RadioConfig,event_guard_ticks)==25,
               "BLE event timing and radio control layout");
_Static_assert(sizeof(RadioConfig)==60 && offsetof(RadioConfig,address)==26 &&
               offsetof(RadioConfig,clock)==32 && offsetof(RadioConfig,sleep)==36 &&
               offsetof(RadioConfig,adc)==40 && offsetof(RadioConfig,prepare_clock)==44 &&
               offsetof(RadioConfig,on_error)==48 && offsetof(RadioConfig,read)==52 &&
               offsetof(RadioConfig,write)==56,"BLE ABI");

#endif
