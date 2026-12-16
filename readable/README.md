## 模块索引

普通 C 入口由模块组织。除下表的 115 个 C 文件外，另有 [厂商基础键](vendor_low.c)、[中段功能键](vendor_mid.c)、[高段功能键](vendor_high.c) 和 [启动初始化](startup.c)。区间字节数按原厂可执行代码计算。典型测试的详细记录见同版完整工程。

| 模块 | 入口 | 原厂字节 | 用途或典型测试 |
|---|---:|---:|---|
| [actions.c](actions.c) | 18 | 3,566 | 穷举全部 65,536 种键码。另有动作分派、过滤、单次修饰键对照 |
| [adv_packets.c](adv_packets.c) | 9 | 6,942 | 扩展广播、链式广播、请求与中断处理 |
| [adv_task.c](adv_task.c) | 6 | 1,960 | 广播任务、实例分配与连接建立 |
| [att_core.c](att_core.c) | 21 | 2,536 | 属性协议收发、事务定时器与指示 |
| [att_packets.c](att_packets.c) | 49 | 2,370 | 属性协议编解码、缓冲区与任务入口 |
| [battery_service.c](battery_service.c) | 13 | 984 | 电池服务读写、订阅和通知 |
| [ble_advertiser.c](ble_advertiser.c) | 16 | 2,374 | 广播集启停、调度、连接时限和长度初值 |
| [ble_host.c](ble_host.c) | 34 | 6,682 | 控制器命令、广播与连接记录、队列和主机数据 |
| [ble_peripheral.c](ble_peripheral.c) | 9 | 2,778 | 外设状态、广播内容、配对项和回调注册 |
| [ble_start.c](ble_start.c) | 13 | 1,478 | 通道状态、连接初始化，含 96 次 Fn 切换蓝牙与 2.4G |
| [board_io.c](board_io.c) | 4 | 722 | ADC、受保护寄存器和 GPIO 写入顺序 |
| [board_services.c](board_services.c) | 36 | 826 | 应用入口、电量采样和连接通知 |
| [board_settings.c](board_settings.c) | 31 | 1,062 | 设置存取及设备参数 |
| [bond.c](bond.c) | 40 | 9,558 | 配对与订阅存储、角色状态、参数、连接更新和回调 |
| [bond_slots.c](bond_slots.c) | 5 | 524 | 配对记录的标志、计数、反转和删除 |
| [callbacks.c](callbacks.c) | 9 | 22 | 8 个原厂默认返回函数和 1 个未辨明用途的常量函数，要求逐字节一致 |
| [colors.c](colors.c) | 2 | 680 | GRB 与 HSV 转换各 10,315 次，包含色相边界与灰度值 |
| [config.c](config.c) | 16 | 8,146 | 全部 256 种命令码、NRGB 页面、CRC 和 48 次完整 EP4 往返 |
| [encoder.c](encoder.c) | 6 | 516 | 2,816 次采样，涵盖正反向、抖动、跳变和队列满 |
| [events.c](events.c) | 15 | 1,416 | 1,200 次控制器通知，对照请求长度、收件任务、有效负载和缓冲区边界 |
| [format.c](format.c) | 7 | 5,604 | 整数、宽度、精度、浮点、截断与长度计算 |
| [gap_advertising.c](gap_advertising.c) | 28 | 4,020 | 广播参数、广播数据与控制器设置 |
| [gap_links.c](gap_links.c) | 34 | 5,156 | 链路与通用访问参数 |
| [gap_observer.c](gap_observer.c) | 17 | 4,150 | 扫描报告、周期同步、过滤、事件注册和发起连接 |
| [gap_service.c](gap_service.c) | 7 | 1,686 | GAP 服务、设备名与标准属性 |
| [gap_settings.c](gap_settings.c) | 10 | 1,052 | GAP 默认参数、广播和连接状态 |
| [gatt.c](gatt.c) | 3 | 910 | 3,432 次蓝牙属性读取和 8 次回调分派 |
| [gatt_database.c](gatt_database.c) | 26 | 4,482 | 属性数据库、订阅与分段写入 |
| [gatt_read.c](gatt_read.c) | 5 | 1,296 | 读取权限、按类型或服务分组返回 |
| [gatt_server.c](gatt_server.c) | 20 | 1,966 | 服务注册、消息队列、MTU 与请求分派 |
| [hci_commands.c](hci_commands.c) | 35 | 1,254 | 控制器命令和完成事件 |
| [hci_events.c](hci_events.c) | 27 | 126 | 24 个事件转发入口和 3 个原厂直接返回的钩子，合计 126 字节完全一致 |
| [hci_host.c](hci_host.c) | 35 | 164 | GAP 与 SMP 的控制器调用接口 |
| [hci_receive.c](hci_receive.c) | 10 | 1,552 | 主机事件、分包重组与接收额度 |
| [hid_profile.c](hid_profile.c) | 7 | 1,466 | 蓝牙 HID 属性读写和通知回调 |
| [hid_task.c](hid_task.c) | 13 | 2,130 | 报告队列、连接角色、调度、GATT 通知及失败清理 |
| [identity.c](identity.c) | 3 | 516 | 控制器回调注册、静态地址、不可解析和可解析私有地址 |
| [indicators.c](indicators.c) | 13 | 4,818 | 8,720 组指示灯、电量轮询与选项报告对照 |
| [init_hooks.c](init_hooks.c) | 6 | 222 | 矩阵、层锁存、事件和连接参数回调 |
| [input.c](input.c) | 3 | 1,558 | 640 次轮询，3,677 次事件交付，412 次旋钮步进 |
| [io_keys.c](io_keys.c) | 13 | 4,336 | 通道按键、选项、灯光和板级状态 |
| [key_controls.c](key_controls.c) | 32 | 872 | 按键层与锁定状态 |
| [key_devices.c](key_devices.c) | 20 | 614 | 矩阵扫描、编码器和输入初始化 |
| [key_hooks.c](key_hooks.c) | 42 | 122 | 事件与设备回调 |
| [keyboard_task.c](keyboard_task.c) | 6 | 1,104 | 两轮全部 1,024 个事件掩码、待机、传输路径和板级初始化 |
| [keymap.c](keymap.c) | 9 | 1,642 | 8,120 次查表及层切换，覆盖默认八层和两个旋钮方向 |
| [keys.c](keys.c) | 9 | 1,934 | 14,477 次操作，含回执、按下和松开、六键与多键位图、修饰键 |
| [l2cap.c](l2cap.c) | 23 | 1,894 | 逻辑通道注册、超时、释放及任务调度 |
| [l2cap_data.c](l2cap_data.c) | 15 | 2,192 | 分段与重组、发送额度、连接队列 |
| [l2cap_signal.c](l2cap_signal.c) | 27 | 2,846 | 通道建立与释放、参数请求、信令编解码 |
| [led_bus.c](led_bus.c) | 4 | 1,114 | RGB 到 SPI 和 DMA、完成与超时 |
| [libc.c](libc.c) | 12 | 972 | 内存分配、释放、伪随机序列和内存复制 |
| [lighting.c](lighting.c) | 31 | 16,722 | 11,286 组灯光及调度对照，含连续 1,088 次模式切换与时钟回绕测试 |
| [link_control.c](link_control.c) | 15 | 2,416 | 链路控制数据包、重复记录、扫描和块引擎操作 |
| [link_layer.c](link_layer.c) | 6 | 1,556 | 15,920 组链路层收发、分片、时限与两种选频算法对照 |
| [link_services.c](link_services.c) | 13 | 420 | GAP、射频回调和功率映射 |
| [ll_aux.c](ll_aux.c) | 37 | 1,632 | 控制器回调与向主机报告的事件 |
| [ll_clock.c](ll_clock.c) | 21 | 3,236 | 连接时序、信道与唤醒安排 |
| [ll_events.c](ll_events.c) | 6 | 1,240 | 链路事件表、断开及资源释放 |
| [ll_exchange.c](ll_exchange.c) | 12 | 4,216 | 控制器收发、链路状态和信道分类 |
| [ll_parameters.c](ll_parameters.c) | 34 | 5,326 | 连接参数校验、长度协商、传输模式和控制事件 |
| [ll_periodic.c](ll_periodic.c) | 3 | 2,108 | 周期广播的发送与调度 |
| [ll_schedule.c](ll_schedule.c) | 4 | 4,566 | 连接事件和时隙调度 |
| [ll_sessions.c](ll_sessions.c) | 16 | 1,968 | 控制器连接状态和地址记录 |
| [ll_transmit.c](ll_transmit.c) | 28 | 2,334 | 链路控制报文生成、队列和连接表查找 |
| [matrix.c](matrix.c) | 3 | 2,090 | 3,350 次 GPIO、逐行扫描、消抖和计时对照，包含寄存器读写顺序 |
| [messages.c](messages.c) | 8 | 440 | 任务消息分配、传递和释放 |
| [number.c](number.c) | 23 | 13,372 | 50,409 组位级对照。单、双精度软浮点，整数转换、64 位除法和前导零计数 |
| [options.c](options.c) | 5 | 1,280 | 用户选项、HSV、灯光键和位索引 |
| [peer.c](peer.c) | 26 | 2,216 | 对端记录、监听器、连接计数与会话释放 |
| [pin_drivers.c](pin_drivers.c) | 24 | 1,198 | GPIO、端口和时序保护 |
| [platform.c](platform.c) | 6 | 626 | 2,160 组启动记录、模拟介质重试、GPIO 次序与服务回调对照 |
| [pointer.c](pointer.c) | 7 | 2,794 | 鼠标键、命令模式和三条传输路径，各传输路径 97 份报告 |
| [pool.c](pool.c) | 2 | 414 | 4,500 次申请、拒绝或释放，以及内存不足回调 |
| [power.c](power.c) | 5 | 1,046 | 供电、采样、偏移和电量曲线 |
| [priority.c](priority.c) | 10 | 1,430 | 宏选择与步进、配对优先级、按下与释放、交换配置行以及三个读取窗口 |
| [profile_defaults.c](profile_defaults.c) | 10 | 2,712 | 配置存取、八层出厂设置恢复和指定范围重置，介质由模拟器提供 |
| [profile_hooks.c](profile_hooks.c) | 30 | 332 | 蓝牙配置和 HID 回调 |
| [profile_io.c](profile_io.c) | 28 | 1,262 | 板载配置的读写与加载 |
| [pwm.c](pwm.c) | 7 | 2,058 | 灯帧展开、PWM 发送、供电与电流设置 |
| [radio_nv.c](radio_nv.c) | 3 | 338 | 内存池容量、页分配与恢复 |
| [radio_path.c](radio_path.c) | 18 | 4,136 | 信道、时隙、状态维护与收发窗口 |
| [radio_ram.c](radio_ram.c) | 14 | 2,754 | 无线中断、数据通道和块运算外设接口 |
| [radio_stack.c](radio_stack.c) | 2 | 648 | 蓝牙库与内存池初始化，包括 240 次连续调用链 |
| [ram_base.c](ram_base.c) | 25 | 722 | 内存原语、计时、连接记录 |
| [ram_services.c](ram_services.c) | 13 | 680 | 复位、GPIO、LED 和 USB 快速中断、设备查找、主循环回调 |
| [report_dispatch.c](report_dispatch.c) | 16 | 496 | 有线和无线报告分派 |
| [rf_control.c](rf_control.c) | 5 | 6,396 | 2.4G 配对状态与重发、事件和回调 |
| [rf_io.c](rf_io.c) | 2 | 492 | 2.4G 硬件参数与收发接口 |
| [rf_link.c](rf_link.c) | 17 | 4,968 | 2.4G 数据帧、接收状态和时限 |
| [rf_queue.c](rf_queue.c) | 8 | 198 | 发送队列入队和就绪条件 |
| [rtc.c](rtc.c) | 11 | 1,058 | 时钟事件、快速中断、休眠和唤醒指令边界 |
| [runtime.c](runtime.c) | 1 | 168 | 3,680 组内存填充、返回指针和边界哨兵 |
| [side_effects.c](side_effects.c) | 3 | 2,222 | 2,816 组侧灯效果对照，含连续 512 次调度 |
| [smp_blocks.c](smp_blocks.c) | 9 | 1,378 | 配对状态共享的分块计算和结果处理 |
| [smp_messages.c](smp_messages.c) | 25 | 1,778 | 配对协议报文与状态分派 |
| [smp_pairing.c](smp_pairing.c) | 10 | 1,500 | 主机配对、地址处理和数据校验 |
| [smp_session.c](smp_session.c) | 7 | 5,364 | 连接双方的配对阶段、确认和密钥交接 |
| [smp_task.c](smp_task.c) | 22 | 1,926 | 主机配对事件、状态表注册和超时 |
| [stack.c](stack.c) | 16 | 7,402 | 控制器状态和射频校准计算、采样与超时 |
| [stack_items.c](stack_items.c) | 3 | 1,466 | 无线库配置项缓存、存取和提交 |
| [startup_modes.c](startup_modes.c) | 7 | 2,236 | 冷启动、重启、存储初始化、版本不匹配和库失败 |
| [state.c](state.c) | 4 | 604 | 切换槽、扩展键与默认设置，1,832 组对照 |
| [storage.c](storage.c) | 8 | 1,064 | 串行总线、分页写入、擦除、校验和超时 |
| [tapping.c](tapping.c) | 3 | 1,592 | 15,000 次单函数和 4,000 次连续输入，覆盖双功能键与排队 |
| [task_clock.c](task_clock.c) | 13 | 1,164 | 时钟、漂移、校准和随机区间 |
| [task_loop.c](task_loop.c) | 4 | 858 | 调度循环、事件位与任务选择 |
| [task_timers.c](task_timers.c) | 12 | 1,584 | 定时器队列、超时分派与状态更新 |
| [timers.c](timers.c) | 3 | 1,634 | 计时动作、轻点、双击、长按和状态回绕 |
| [transport_hooks.c](transport_hooks.c) | 38 | 770 | 传输模式切换与无线服务 |
| [usb_control.c](usb_control.c) | 1 | 2,410 | 1,626 次 SETUP、端点、复位、挂起和恢复对照 |
| [usb_output.c](usb_output.c) | 20 | 1,724 | USB 初始化、端点和报告提交 |
| [usb_trace.c](usb_trace.c) | 3 | 438 | 端口状态、调试输出及错误分支 |
| [vendor.c](vendor.c) | 2 | 8,196 | 全部 65,536 种输入码，另有 14,586 组跨状态对照，观察到 45 个服务目标 |
| [wide_shifts.c](wide_shifts.c) | 2 | 88 | RV32 上 64 位逻辑移位，避免运行库自调用 |
| 合计 | 1,643 | 270,374 | 其中 298 字节特殊指令另计 |

