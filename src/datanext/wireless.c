#include "resource.h"

/* 2d49e supplies the 14 meaningful bytes of this value from Device Information. */
SLOT(450a0) const struct { uint16_t prefix; char text[14]; }
    data_regulatory_label = { 0x00fe, "experimental" };

/* 2f252, 2f27c and 2f290 copy groups of five into separate buffers.
 * A separate copy in flash is referenced by 3001e,30084,30fe2. */
typedef struct { uint8_t group[3][5]; uint8_t pad; } RfGroups;
#define FACTORY_RF_GROUPS { .group = {{2,4,6,8,10}, {16,18,20,22,26}, {28,30,34,36,39}} }
SLOT(45a68) const RfGroups data_rf_groups_rom = FACTORY_RF_GROUPS;
SLOT(46fe8) const RfGroups data_rf_groups_ram = FACTORY_RF_GROUPS;
SLOT(45a78) const TargetAddress data_rf_state_names[5] = {
    0x58e18, /* connected */
    0x58e24, /* disconnected */
    0x58e34, /* pairing */
    0x58e3c, /* hopping */
    0x58e44  /* hop_timeout */
};

/* The reader at 37f5a selects a pair using (opcode >> 1) - 1.
 * Labels below give the even opcode associated with each pair. */
typedef struct { TargetAddress decode, handler; } RequestPair;
#define REQUEST(op, parse, process) [((op) >> 1) - 1] = { (parse), (process) }
SLOT(45ea8) const RequestPair data_att_request[12] = {
    REQUEST(0x02, 0x49aaa, 0x378c2),
    REQUEST(0x04, 0x49ae6, 0x38644),
    REQUEST(0x06, 0x49b62, 0x38610),
    REQUEST(0x08, 0x49c1c, 0x385dc),
    REQUEST(0x0a, 0x49cb8, 0x3915a),
    REQUEST(0x0c, 0x49d06, 0x3915a),
    REQUEST(0x0e, 0x49d60, 0x390ac),
    REQUEST(0x10, 0x49c1c, 0x3857c),
    REQUEST(0x12, 0x49df4, 0x388c8),
    REQUEST(0x14, 0, 0),
    REQUEST(0x16, 0x49e3e, 0x38954),
    REQUEST(0x18, 0x49eb0, 0x37946)
};

/* 3cf12..3cf60 indexes row * 5 + column with local/peer IO capabilities.
 * The bytes following each 5x5 array are alignment zeros. */
typedef struct { uint8_t method[5][5]; uint8_t pad[3]; } PairingMatrix;
SLOT(45f40) const PairingMatrix data_pairing_matrix_a = { .method = {
    {1,1,2,1,2}, {1,1,2,1,2}, {4,4,6,1,4}, {1,1,1,1,1}, {4,4,2,1,4}
}};
SLOT(45f5c) const PairingMatrix data_pairing_matrix_b = { .method = {
    {1,1,2,1,2}, {1,1,2,1,1}, {4,4,6,1,4}, {1,1,1,1,1}, {4,1,2,1,1}
}};
/* Reduction constant. 3eab2 and 3ead2 use a 16-byte XOR after a left shift. */
SLOT(45fdc) const uint8_t data_block_reduction[16] = { [15]=0x87 };

/* 513bc..513fa checks index <=40 and makes an indirect call.
 * The contiguous 42nd code address is kept separately. */
SLOT(45fec) const TargetAddress data_link_handlers[41] = {
    [0]=0x4063c, 0x4187a, 0x40712, 0x418dc, 0x40736, 0x407d6, 0x40804, 0x40848,
    [8]=0x417e6, 0x41756, 0x40974, 0x409a0, 0x40a12, 0x40ab8, 0x416c6, 0x415d8,
    [16]=0x414e6, 0x3fbc8, 0x40b6a, 0x40bbe, 0x41bf0, 0x41b88, 0x40bf0, 0x40d98,
    [24]=0x40eec, 0x40f76, 0x40fa2, 0x41c46, 0x41c4a, 0x41038, 0x4107a, 0x41c4e,
    [32]=0x41c52, 0x41c56, 0x41c5a, 0x41a48, 0x410c4, 0x411a2, 0x41c5e, 0x41c62,
    [40]=0x4124e
};
SLOT(46090) const TargetAddress data_adjacent_handler_414ac = 0x414ac;

/* Bluetooth Base UUID, least-significant octet first. */
SLOT(46344) const struct {
    uint8_t node[6]; uint16_t clock_seq, time_high, time_mid; uint32_t time_low;
} data_bluetooth_base_uuid = {
    { 0xfb,0x34,0x9b,0x5f,0x80,0x00 }, 0x8000, 0x1000, 0, 0
};
/* 4ff7c..4ff9c passes the halfword at offset 2 to a handler indexed by byte 1. */
SLOT(463a0) const TargetAddress data_event_handlers[38] = {
    [0]=0x50146, 0x4f954, 0x4f90a, 0x4fe2a, 0x4fdfa, 0x4fdcc, 0x4fd8c, 0x4fd5e,
    [8]=0x4ff32, 0x4ff36, 0x4fbd8, 0x4ff3a, 0x4fb98, 0x4ff3e, 0x4fb74, 0x4ff42,
    [16]=0x4fb46, 0x4fb36, 0x4fafe, 0x4ff46, 0x4fadc, 0x4ff4a, 0x4ff4e, 0x4ff52,
    [24]=0x4ff56, 0x4f90e, 0x4f922, 0x4ff5a, 0x4ff5e, 0x4ff62, 0x4ff66, 0x4ff2a,
    [32]=0x4fa72, 0x4f9e8, 0x4ff2e, 0x4fec8, 0x4fe62, 0x4f926
};

/* 2d76a..2d77e passes two pointer arrays to 4900a. */
SLOT(46c98) const TargetAddress data_ble_hooks_a[3] = { 0x2d5e4,0x2d5a4,0 };
SLOT(46ca4) const TargetAddress data_ble_hooks_b[3] = { 0x2d840,0x2d512,0x2d56c };
SLOT(46cb0) const TargetAddress data_ble_hid_hooks[4] = { 0x2e1aa,0x2e196,0,0x2e21e };
/* 2e0d8 and 2e0e0 update the two interval fields. Length passed at 2e11c
 * is 15, excluding the final alignment byte of this RAM initializer. */
typedef struct {
    uint8_t size, type;
    uint16_t min, max;
    uint8_t service_size, service_type;
    uint16_t hid, battery;
    uint8_t power_size, power_type;
    int8_t dbm;
    uint8_t pad;
} AdvertisingData;
SLOT(46cc0) const AdvertisingData data_interval_advertisement = {
    5, 0x12, 12, 12, 5, 0x02, 0x1812, 0x180f, 2, 0x0a, 0, 0
};
SIZE_IS(interval_advertisement, 16);
