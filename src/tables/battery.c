#include "factory_tables.h"

/* Voltage-to-charge estimate for the factory board. The lookup at 0x0e0da
 * returns 0 at or below 3000 mV using an immediate. For higher measurements
 * 0x0e0e2 starts at entry 1 and walks through entry 100, looking for the
 * first threshold >= measured mV. Entry 0 is retained as the reference.
 * These are display calibration values, not charging limits. */
RESOURCE(battery)
const uint16_t data_charge_mv[] = {
    /*  0% */ 3000, 3107, 3183, 3238, 3286, 3325, 3359, 3383, 3400, 3409,
    /* 10% */ 3425, 3430, 3434, 3436, 3442, 3445, 3452, 3455, 3460, 3465,
    /* 20% */ 3470, 3476, 3486, 3490, 3497, 3499, 3501, 3508, 3521, 3530,
    /* 30% */ 3534, 3540, 3549, 3559, 3563, 3566, 3573, 3583, 3585, 3592,
    /* 40% */ 3595, 3598, 3600, 3604, 3607, 3611, 3617, 3620, 3625, 3629,
    /* 50% */ 3631, 3635, 3640, 3642, 3651, 3656, 3661, 3663, 3669, 3683,
    /* 60% */ 3691, 3696, 3710, 3726, 3735, 3752, 3762, 3787, 3797, 3807,
    /* 70% */ 3821, 3829, 3837, 3845, 3853, 3861, 3869, 3877, 3885, 3893,
    /* 80% */ 3901, 3909, 3917, 3925, 3933, 3941, 3949, 3957, 3965, 3973,
    /* 90% */ 3981, 3989, 3997, 4005, 4013, 4021, 4029, 4037, 4045, 4053,
    /*100% */ 4061,
};
CHECK_SIZE(data_charge_mv, 202);
