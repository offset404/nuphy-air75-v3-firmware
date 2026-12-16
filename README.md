# Air75 V3 ANSI 1.0.23.6 · C11 独立源码工程

本仓库重建 NuPhy Air75 V3 ANSI 键盘本体的应用逻辑。函数名、类型、模块和注释来自逆向分析。默认构建允许普通函数在各自代码区内增长和重新排列。原固定布局仍可用。范围不含引导程序、U1 接收器或 R3 改动。

**仅供离线开发，未在硬件上验证，请勿刷写。** [L6 离线验收](L6.md) 记录了实测覆盖、未覆盖分支、模拟回调和异常输入差异。

## 编译

在仓库根目录执行。第一条用于检查未修改的副本。编译无需原厂镜像、模拟器或网络连接。

```sh
shasum -a 256 -c SHA256SUMS
make
shasum -a 256 build/develop/lab-image.bin
```

已在 Mac 上用 Python 3.9.6、GNU Make、riscv32-esp-elf GCC 15.2.0（esp-15.2.0_20251204）和配套 binutils 验证。默认查询本机 ESP 工具目录或 PATH。可设置 `CROSS_COMPILE` 指向工具的完整前缀，保留末尾的连字符。其他工具链版本可能改变布局和长度。

| 命令 | 输出 | 用途 |
|---|---|---|
| `make` 或 `make develop` | `build/develop/` | 修改普通函数。用 `symbols.tsv` 查运行地址，`pointers.tsv` 查回调，`aliases.tsv` 查别名 |
| `make fixed` 或 `make standalone` | `build/standalone/` | 复现旧版固定布局。用 `placements.tsv` 查槽位及余量 |
| `make check` | 上述两个目录及 `build/growth/` | 做跨文件 ABI 诊断，在临时副本干净重建，修改两个零余量函数后再链接 |

两个常用构建均产生 `lab-image.bin`、`firmware.elf`、`firmware.map`、`firmware.ld` 与 `status.json`。本版实验镜像各长 291,388 字节，哈希见[验收记录](L6.md)。构建报错时不要使用残留产物。

## 复跑原厂差分

另需本机 C11 编译器 `cc`、[Unicorn 2.1.4](l6/requirements.txt) 和自行提供的原厂 ANSI 1.0.23.6 应用 ZIP 或 BIN。可用 `PYTHON=/path/to/python` 选择已安装依赖的解释器。测试先核对应用长度和 SHA-256，仅把参考副本写入已忽略的 `build/`。仓库不含原厂包、预编译固件或模拟器。

```sh
make test REF="/path/to/Air75-V3-ANSI-1.0.23.6-Original.zip"
make l6 REF="/path/to/Air75-V3-ANSI-1.0.23.6-Original.zip"
```

- 日常修改用 `make test`。仅以开发版对照原厂，不受旧槽位限制。查看 `build/coverage-develop/alternate/summary.json`。
- 复核此版本用 `make l6`。它包含 `make check`，并行运行固定版、开发版、增长版三组原厂对照，检查错配拒绝、分支计数、反汇编和回调表。验收依赖本版固定布局哈希和增长实验的原始源码。修改源码后它可能按设计失败。
- 查看 `build/audit/summary.tsv`、`open-branches.tsv`、`open-by-function.tsv`、`abi.tsv` 和 `build/runs/`。报告中 `readable` 指固定版，`develop` 指开发版，`growth` 指增长版。各阶段计数累计，不能相加。

## 阅读与修改

- 从 [app_main](readable/board_services.c) 和 [任务调度](readable/task_loop.c) 进入。[模块说明](readable/README.md) 索引 119 个逻辑和启动 C 文件。`src/` 下的 15 个 C 文件定义数据、表和描述符。[启动汇编](readable/start.S) 设置运行环境，[启动 C](readable/startup.c) 初始化内存。
- [原入口表](index.tsv)、[入口身份](readable/entries.json) 和 [内存布局](readable/memory.tsv) 记录原始布局。开发版请按本次 ELF 或 `symbols.tsv` 查找入口。新增常驻辅助函数时复核 [resident 分类](l6/develop.py)，新增可写全局量时规划 RAM 和初始化范围。
- 追踪 ⌘+F3 可依次查看 [输入](readable/input.c)、[扫描](readable/key_devices.c)、[查层](readable/keymap.c)、[修饰键](readable/keys.c)、[厂商键](readable/vendor_low.c)、[报告分派](readable/report_dispatch.c) 和 [USB 输出](readable/usb_output.c)。Mac 层 F3 的动作是 0x7E06。原厂将 ⌘ 和调度中心分别发往 EP1 和 EP3。
- 复现旧版小改动时，在副本中把 LOW_MISSION 分支的 0x029f 改成 0x029e，运行 `make fixed`。原工具链下固定版变化位于镜像偏移 0x11FD4 与 0x11FD8。开发版重链接后偏移可变。
