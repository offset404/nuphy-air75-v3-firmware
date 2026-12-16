#pragma once
#include <stdint.h>
#include <stddef.h>

/* Controller RAM layouts. Reserved intervals are fixed by the shared
 * firmware ABI. Units for interval and timeout fields depend on the PDU. */
typedef struct Packet {
    struct Packet *next;
    uint8_t *data;
    uint8_t type, flags;
    uint16_t tag, remaining;
    uint8_t reserved[2];
} Packet;

/* Channel changes are staged in map[] until instant, then used through
 * channel_map[]. The ACL and link-control paths share the same object. */
typedef struct {
    uint16_t rx_bytes,rx_time,tx_bytes,tx_time;
} DataLimits;

typedef struct IsoSchedule {
    uint8_t r00[24];
    uint16_t handle,r1a;
    union { uint16_t instant; struct { uint8_t mode,stream; }; };
    uint8_t r1e[22];
    uint32_t airtime,offset;
    uint8_t r3c[28];
} IsoSchedule;
typedef struct {
    uint8_t r00[4],current,r05[35];
    IsoSchedule *entries;
} IsoTable;
_Static_assert(sizeof(IsoSchedule)==88 && offsetof(IsoTable,entries)==40,"iso event table");

typedef struct Connection {
    struct Connection *next;
    uint32_t r04;
    uint16_t handle;
    uint8_t features,role,tx_header,rx_header,radio_state,radio_flags,state,flags;
    uint8_t receiving,awaiting_ack,pending_update,tx_length,rx_length,rx_opcode,phase,suspended,rx_queued,tx_stage,align_update;
    uint8_t update,request_phy,skipped;
    uint16_t remainder_us;
    uint16_t fractional_us,fraction_event;
    uint8_t update_timer,control_timer,data_timer,task_bit;
    uint8_t reject,error,opcode,unknown_opcode,version_flags,power_timer,sca,completion_queued;
    int16_t frequency_error;
    int8_t signal;
    uint8_t hop,round,window_size;
    uint16_t window_offset;
    uint16_t interval,current_latency,current_timeout,event_counter,rx_count,completed_packets,deadline,timeout_events,response_timeout;
    uint8_t encrypted,refresh_key,tx_capacity,version;
    uint16_t company,subversion;
    uint8_t reason,window;
    uint16_t offset,new_interval,latency,timeout,update_event;
    union { uint16_t previous_latency,r60; };
    uint16_t unchanged,spacing,reference_event,offsets[6],interval_min,interval_max,ce_min,ce_max;
    uint8_t limits_changed,r7d[3];
    uint16_t missed,listen_us,margin_us,advance_us;
    uint32_t anchor,period_ticks,next_event,drift_divisor;
    uint32_t access_address;
    union { uint32_t r9c,crc; };
    uint32_t events,requests,pending;
    uint32_t replacement[4],material[8],iv[2],rx_counter[2],tx_counter[2],rf4;
    uint32_t supported[2],peer[2],negotiated[2];
    uint8_t *tx_buffer;
    const uint8_t *packet;
    Packet *tx,*tx_tail,*rx_head,*rx_tail;
    uint8_t map[5],enabled_count;
    uint16_t instant;
    uint8_t missed_channels[5],minimum_enabled,channel,unmapped;
    uint32_t channel_map[2];
    union { uint8_t selection_algorithm,r140; };
    uint8_t min_channels,drive;
    int8_t power;
    uint8_t prefer_tx,prefer_rx,tx_phy,rx_phy;
    uint16_t coding;
    uint8_t next_tx,next_rx;
    uint16_t phy_instant;
    uint8_t cte_flags,r14f[3],pattern,cte_len,cte_type,r155[3];
    uint8_t reporting,report_reason,phy,remote_flags,loss;
    int8_t delta,minimum,maximum;
    uint8_t remote_level;
    int8_t last_signal;
    int8_t reference;
    union { int8_t high_signal,r163; };
    int8_t acceptable,recent_delta,levels[4];
    uint8_t path_flags;
    union {
        uint8_t r16b[9];
        struct __attribute__((packed)) {
            uint8_t high_loss,high_hysteresis,low_loss,low_hysteresis,r16f;
            uint16_t loss_duration,loss_countdown;
        };
    };
    uint8_t channel_flags,report_spacing;
    uint16_t next_classification;
    uint8_t r178[5],classification[10],r187;
    uint32_t pending_packets;
    uint8_t r18c[3],random[8],ediv[2],r199[15],generated[8];
    uint32_t local_iv;
    DataLimits local,remote,effective;
    uint32_t reserved1cc;
} Connection;
_Static_assert(offsetof(Connection,offsets)==0x68 && offsetof(Connection,requests)==0xa4 &&
               offsetof(Connection,packet)==0x114 && offsetof(Connection,prefer_tx)==0x144 && offsetof(Connection,tx_phy)==0x146 &&
               offsetof(Connection,effective)==0x1c4 && offsetof(Connection,classification)==0x17d &&
               offsetof(Connection,local_iv)==0x1b0,"connection record");

typedef struct Identity {
    uint8_t timer,rotation_flags,reserved02,kind,address[6],active,own_type,private_address[6];
    uint8_t peer_active,peer_type,peer_private[6],own_irk[16],peer_irk[16],r3a[2];
    struct Identity *next;
} Identity;
/* Equal-kind duplicates compare a 16-byte window, not just the address. */
enum { IDENTITY_COMPARE_START=offsetof(Identity,address), IDENTITY_COMPARE_BYTES=16,
       IDENTITY_COMPARE_END=IDENTITY_COMPARE_START+IDENTITY_COMPARE_BYTES };
_Static_assert(sizeof(Identity)==64 && offsetof(Identity,kind)==3 &&
               IDENTITY_COMPARE_START==4 && offsetof(Identity,active)==10 &&
               IDENTITY_COMPARE_END==offsetof(Identity,peer_private) &&
               offsetof(Identity,own_irk)==26 && offsetof(Identity,peer_irk)==42 &&
               offsetof(Identity,next)==60,"resolving list ABI");

typedef struct Advertiser {
    struct Advertiser *next;
    uint8_t r04[4],handle,ready,channel,transmitting,active,policy,type,channels;
    uint8_t pdu,tx_length,rx_length,request;
    int8_t signal;
    int8_t power;
    uint8_t timer,status,channel_count,second,third,r1b;
    uint16_t length[2],interval,r22;
    uint32_t timestamp;
    const uint8_t *payload[2];
    Identity *identity;
    uint8_t address_source,own_type,address[6],has_peer,peer_type,peer[6];
    uint8_t sender_valid,sender_type,sender[6];
    uint8_t *tx,*rx;
    uint32_t flags;
    uint8_t random[6],mode,kind,properties,sid,auxiliary_channel,secondary_phy,primary_phy;
    uint8_t skip,options,notify,drive,max_events,primary_coding,secondary_coding;
    uint16_t data_id,duration,elapsed;
    uint16_t remaining,airtime,guard;
    const uint8_t *continuation;
    uint8_t periodic_state,periodic_timer,periodic_channel,periodic_sid,periodic_phy,usable_channels;
    uint16_t map_instant;
    uint16_t periodic_length,periodic_interval,periodic_event,periodic_id;
    uint32_t access_address,crc,periodic_anchor,next_periodic,r9c;
    uint8_t map[5],ra5[3];
    uint8_t *periodic_data;
    uint8_t cte_types,cte_length,cte_type,cte_count,switch_length,rb1[7];
} Advertiser;
_Static_assert(offsetof(Advertiser,flags)==0x54 && offsetof(Advertiser,periodic_timer)==0x7d &&
               offsetof(Advertiser,usable_channels)==0x81 && offsetof(Advertiser,switch_length)==0xb0,"advertising set");
typedef struct {
    uint8_t reserved[8],enabled,channel,action,active,r0c[4],policy,r11,duplicates,r13[3];
    uint16_t interval,window,r1a;
    uint32_t flags;
    uint8_t r20,phy,next_phy,r23[13],work[2],r32[6];
    uint16_t duration,period,r3c[2],count,reserved42;
    void *buffer,*tail;
    uint8_t r4c,options,r4e[26];
    unsigned (*start)(void);
    void (*advance)(void),(*resume)(void);
} ScanJob;
typedef struct {
    uint8_t r00[4],action,channel,state,active,r08[5],policy,r0e[12];
    uint16_t latency,r1c[2],timeout;
    uint8_t r22[23],phy,next_phy,r3b[5],timer,r41[15];
    uint16_t interval;
    uint8_t r52[18],local_flags,local_kind,local[6],r6c[8],peer_flags,peer_kind,peer[6],r7c[8];
    Identity *identity;
    uint8_t r88[4];
    void (*advance)(void),(*resume)(void);
} Initiator;
_Static_assert(offsetof(Initiator,phy)==0x39 && offsetof(Initiator,timer)==0x40 &&
               offsetof(Initiator,peer)==0x76 && offsetof(Initiator,identity)==0x84 &&
               offsetof(Initiator,advance)==0x8c,"initiating state");
typedef struct {
    uint8_t passes,resolution,random_set,clock_accuracy,test_step,test_length,test_pattern,test_phy;
    uint16_t poll_flags,r0a[2],pending_time;
    union { uint32_t pending_anchor; struct { uint16_t tx_retries,rx_retries; }; };
    uint16_t test_limits[7];
    uint16_t max_tx,default_time,tx_time,coded_time,max_data,packet_time,max_rx,rx_time,r32;
    uint32_t private_timeout;
    uint8_t r38,all_phy,tx_phy,rx_phy,tx_mask,rx_mask,adv_count,adv_limit;
    uint16_t payload_limit;
    uint16_t coding;
    uint8_t r44[2],signal_bias,r47,max_switch,max_cte;
    union { struct { uint8_t cte_modes,switch_options,r4c[4]; }; uint8_t r4a[6]; };
    const IsoTable *iso_table;
    Advertiser *current,*advertisers;
    Advertiser *last_advertiser;
    Advertiser *running;
    Advertiser *(*create_advertiser)(unsigned extended);
    unsigned (*start_advertiser)(unsigned handle);
    void (*advance)(void),(*resume)(void);
    void (*periodic)(unsigned);
    uint8_t r78[2];
    uint16_t data_limit;
    ScanJob *scan;
    ScanJob *(*create_scan)(void);
    uint8_t r84,scan_capacity,r86[10];
    Initiator *initiator;
    uint8_t r94[4];
    Connection *connections,*last_connection,*scheduled,*preparing;
    Packet *rx_descriptors;
    uint32_t idle_deadline;
    union { uint16_t window,connection_count; };
    uint8_t rb2[2];
    unsigned (*allocate_link)(void);
    void (*start_link)(Connection *);
    uint8_t peers,peer_limit,rbe[6],identities,identity_limit,rc6[2];
    Identity *resolving;
    uint8_t rcc[4];
    uint32_t supported,extended_supported;
    uint32_t features,extended_features,options,reserved;
    uint8_t public_address[6],random[6],fixed[6],non_resolvable[6],resolvable[6],map[5],r10b[29];
} BleHost;
_Static_assert(offsetof(BleHost,current)==0x54 && offsetof(BleHost,scan)==0x7c &&
               offsetof(BleHost,public_address)==0xe8 && offsetof(ScanJob,start)==0x68 &&
               offsetof(Identity,next)==0x3c,"controller state");
extern BleHost ble_host;

_Static_assert(offsetof(Connection,remainder_us)==0x20 && offsetof(Connection,window_offset)==0x38 &&
               offsetof(Connection,next_event)==0x90 && sizeof(Connection)==464,"connection timing");
_Static_assert(offsetof(BleHost,connections)==0x98 && offsetof(BleHost,preparing)==0xa4 &&
               offsetof(BleHost,rx_descriptors)==0xa8,"connection table");

_Static_assert(sizeof(BleHost)==0x128 && offsetof(BleHost,allocate_link)==0xb4 &&
               offsetof(BleHost,adv_count)==0x3e && offsetof(BleHost,periodic)==0x74 &&
               sizeof(Advertiser)==184 && offsetof(Initiator,resume)==0x90,"advertising controller");
