/* The compiler cannot enter C until the stack and global pointer are valid.
 * Keep relaxation disabled across the GP load. Board CSR values and vector
 * mode come directly from the original reset handler. */
    .option norelax
    .section .boot.entry,"ax"
    .globl image_entry
    .type image_entry,@function
image_entry:
    j reset_start
    .size image_entry,.-image_entry

    .section .boot.reset,"ax"
    .globl reset_start
    .type reset_start,@function
reset_start:
    la gp, __global_pointer$
    la sp, __stack_top
    jal initialize_ram
    j enter_application
    .size reset_start,.-reset_start

    .section .boot.enter,"ax"
    .globl enter_application
    .type enter_application,@function
enter_application:
    li t0, 31
    csrw 0xbc0, t0
    li t0, 3
    csrw 0x804, t0
    li t0, 0x1888
    csrw mstatus, t0
    la t0, __ram_vectors
    ori t0, t0, 3
    csrw mtvec, t0
    la t0, app_main
    csrw mepc, t0
    mret
    .size enter_application,.-enter_application
