# Original instruction bytes which remain explicit CPU operations inside
# ported functions. Verify against independent stock and ELF disassembly in
# tests/special.py. The shared disable_port contains one copy of three sites.
SPECIAL_BYTES = {
    'settle_pins':4, 'protected_set_mode':4, 'prepare_usb':8, 'usb_prepare_pins':2,
    'delay_boot':2, 'rtc_delay':2,
    'll_start_scheduled':4, 'controller_process':24,
    'soft_reset':4, 'reset_and_halt':8, 'gpio_a_interrupt':8, 'gpio_b_interrupt':8,
    'led_dma_interrupt':4, 'usb_fast_interrupt':4,
    'radio_rx_context':4, 'radio_tx_context':4,
    'serial_begin':2,
    'radio_run_block':10, 'radio_turnaround':4, 'radio_irq_a':4, 'radio_irq_b':4,
    'radio_transmit_window':16, 'radio_idle':8,
    'begin_led_transfer':4, 'release_led_bus':4, 'configure_wake_sources':16,
    'configure_services':4, 'disable_usb_port':4, 'select_transport':2,
    'io_quiesce':8, 'io_request_restart':8, 'io_restart_port':8,
    'radio_exchange_start':8, 'radio_probe_until_reply':8,
    'radio_reset_pulse':4, 'radio_trim_latch':16, 'rtc_arm':4,
    'rtc_deep_sleep':26, 'rtc_enable_irq':8, 'rtc_init_clock':4,
    'queue_append':4, 'read_downcounter':4, 'rtc_interrupt':4, 'rtc_light_sleep':8,
}
