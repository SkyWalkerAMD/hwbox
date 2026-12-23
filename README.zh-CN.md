# hwbox

**只读 Linux 硬件故障黑匣子、宕机前飞行记录仪与异常重启根因分析工具。**

[English](README.md) | 简体中文

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Version: 0.9.1](https://img.shields.io/badge/Version-0.9.1-brightgreen.svg)](CHANGELOG.md)

`hwbox` 是面向 Linux 服务器与工作站的单文件静态 Rust 二进制工具。它以极低开销常驻运行，将宕机前的功耗、温度、频率、电压与降频告警遥测持续写入固定大小的本地环形缓冲区（并支持加密认证的远程 UDP 实时镜像）；在机器异常重启后的下次启动早期自动汇聚固件、内核与 BMC 多源证据，按确定性的 **P0–P4** 优先级体系裁决重启根因，提供 **`hwbox api diagnostics --api 1`** 用于不因局部降级而失败的装前历史故障取证（`--history`），并提供极简一键入口：交互式向导（**`hwbox`** / **`hwbox menu`**）、**`hwbox check`**（装后一键只读健康总览）以及 **`hwbox grab`**（短别名 **`pack`**、**`log`** — 单层平铺 `.tar.gz` / `.zip` 诊断包）。

## 30 秒上手

```bash
# 交互式向导菜单（仅 TTY 生效；非 TTY 自动打印精简帮助并退出 0）
sudo hwbox

# 一键完整打包（18 路全量取证，默认开启历史取证与 16M 体积上限，默认脱敏）
sudo hwbox grab

# 秒级快速打包并输出 Windows 友好 .zip（跳过 6 路慢速/外部采集器；亦可用 `hwbox pack` / `hwbox log`）
sudo hwbox grab --fast --format zip

# 输出英文可视/AI 报告（REPORT.html、DIAGNOSIS.md、telemetry_tail.csv）并额外脱敏网络 IP/MAC
sudo hwbox grab --lang en --redact-net

# 一键只读节点巡检（默认零子进程）
sudo hwbox check
```

> 运行 `hwbox --help` 查看精简日常命令，运行 `hwbox --help-all`（或 `hwbox help --all`）展开全部守护进程、取证与机器 API 命令。

---

## 目录

1. [概述与核心设计保证](#1-概述与核心设计保证)
2. [架构原理与 P0–P4 根因裁决体系](#2-架构原理与-p0p4-根因裁决体系)
3. [安装部署](#3-安装部署)
4. [3 分钟快速上手](#4-3-分钟快速上手)
5. [完整命令手册](#5-完整命令手册)
6. [遥测数据源与自定义 `exec-json` 接入指南](#6-遥测数据源与自定义-exec-json-接入指南)
7. [远程 UDP 镜像与集中接收端（`hwbox-receiver.service`）](#7-远程-udp-镜像与集中接收端hwbox-receiverservice)
8. [故障排查与常见问题](#8-故障排查与常见问题)
9. [开发测试与许可证](#9-开发测试与许可证)

---

## 1. 概述与核心设计保证

当一台 Linux 服务器在高负载下突然复位时，关键线索往往零散分布在 ACPI BERT/CPER 表、`pstore`、BMC IPMI SEL、EDAC/PCIe AER 计数器、NVMe SMART 日志、芯片组复位状态寄存器、`watchdog`、`wtmp` 以及上一次启动的 `journald` 尾部日志中；而电源过流保护（PSU OCP）或热跳闸（THERMTRIP）前最后几秒的实时遥测数据更常因来不及落盘而永久丢失。`hwbox` 将上述全部线索统一到同一条取证时间线上：

- **宕机前飞行记录仪（`hwbox watch`）**：将固定 `256` 字节、带 IEEE 802.3 CRC-32（`0xEDB88320`）校验的遥测帧（`IngestFrameV1`）写入预分配环形文件（`/var/lib/hwbox/blackbox.ring`，默认 `8 MiB` = 32,768 帧，1 Hz 采样可覆盖约 9.1 小时），彻底杜绝日志无限膨胀；可选开启 HMAC-SHA256 认证的远程 UDP 镜像（`364` 字节 `HwboxUdpPacketV1`），在瞬间断电或 VRM 保护跳闸时仍能完整保留临终帧。
- **启动早期取证采集器（`hwbox collect`）**：每次开机自动运行一次（`hwbox-collect.service`），将固件、内核与 BMC 证据同上一次启动的黑匣子尾部遥测做时间关联，在 `/var/lib/hwbox/incidents/` 下落盘不可变 JSON 事件报告（`report.json`）及有界原始证据快照（单事件总预算 `<= 512 KiB`）。
- **压测与装前历史故障取证与统一诊断接口（`hwbox api diagnostics` & `hwbox api grab`，`v0.7.0–v0.8.0`）**：局部采集器降级仍保证退出码 `0` 的单行 JSON 接口，输出精确的宿主机内存/磁盘资源（`/proc/meminfo` + `libc::statvfs`）、**18 个标准采集器**的 6 态能力/健康映射（新增只读 AMD `amdgpu` RAS/sysfs 与服务器 BMC 集显过滤，并加固 Unix 进程组隔离与 D 态防挂死 `collector_status=timeout_isolated`），以及 v0.8.0 新增的精确 RFC3339 UTC 时间窗（`--since-utc`/`--until-utc`）、定向快速采集组（`--collectors`）、增量基线差分引擎（`--since-baseline`）、批次上下文注入（`--context-json`/`--correlation-id`）、原生归档体积预算与确定性头尾截断（`--max-archive-bytes`）和原生中立根 API 打包（`api grab --api 1 --neutral-root`）（详见 [docs/INTEGRATION-CONTRACT-0.8.0.md](docs/INTEGRATION-CONTRACT-0.8.0.md)）。
- **装后一键体检与统一打包（`hwbox check` & `hwbox grab`，`v0.6.0+`）**：一条严格只读、零子进程的命令即可一屏查看宿主机就绪度、黑匣子实时帧与最新事件（`hwbox check [--history] [--strict --json]`）；一条命令即可生成单层平铺脱敏诊断包（`hwbox grab`，零嵌套 `.tar.gz`），一次性打包在线快照、最近历史事件、完整黑匣子环形文件与纯 Rust `wtmp` 启动历史。
- **深度诊断与定向打包（`hwbox triage` & `hwbox bundle`）**：宕机重启后直接输出裁决结论、启动连续性、硬件复位与 BMC 摘要、临终前 10 秒黑匣子指标和上次启动遗言日志，并支持按需导出单事件、多事件（`--last`）或仅在线（`--live`）的 `.tar.gz` 诊断包。

### 永久安全与工程红线保证

| 设计保证 | 具体规格 |
| :--- | :--- |
| **严格只读硬件访问** | 全代码库零 `/dev/mem`、零 `/dev/port` 访问；完全兼容 Kernel Lockdown（`[integrity]` 与 `[confidentiality]`）及 Secure Boot。 |
| **安全的 IPMI 与 NVMe 探测** | `/dev/ipmi0` 禁用主动事件队列（`IPMICTL_SET_GETS_EVENTS_CMD(0)`），仅白名单允许 6 条只读命令（单条超时 `2 s`，单次会话总上限 `15 s`）。NVMe 以 `O_RDONLY \| O_CLOEXEC` 打开 `/dev/nvme*` 并强制置位 `RAE=1`（CDW10 bit 15），绝不清除 SMART/Error Log 异步事件。 |
| **内存安全边界** | `hwbox-proto`、`hwbox-decode`、`hwbox-cli` 及 `examples/` 强制启用 `#![forbid(unsafe_code)]`；仅 `hwbox-os` 保留经审计的底层 OS/ioctl `unsafe` 封装（零 `transmute`，零内联 `asm!`）。 |
| **零重型运行时依赖** | 单文件静态链接 `x86_64-unknown-linux-musl` ELF64 二进制（`lto = "fat"`、`panic = "abort"`）；无异步运行时（无 `tokio`/`async-std`）、无 `libsqlite3`/`rusqlite` C SQLite 依赖（内置纯安全 Rust 只读 SQLite 3 + WAL 解析器）、零 `glibc` 动态库依赖。 |
| **受控资源占用与沙箱** | 主单元文件（`hwbox-{watch,collect,receiver}.service`）严格仅保留全版本 `systemd 219–256` 通用指令（`ProtectSystem=full`、`ProtectHome=true`、`PrivateTmp=true`、`NoNewPrivileges=true`、`CPUQuota=5%`、`RuntimeDirectory=hwbox`；接收端额外施加 `PrivateDevices=true`、`CapabilityBoundingSet=`、`RestrictAddressFamilies=AF_INET AF_INET6`）。安装脚本按本机 systemd 版本自动从 `/usr/share/hwbox/systemd/` 部署 `10-hwbox-hardening.conf` drop-in：`systemd >= 235` 启用完整强化（`MemoryMax=64M/128M`、`ProtectSystem=strict`、`StateDirectory`、`ReadWritePaths`、`LockPersonality=true`、`AmbientCapabilities=`），EL7 `systemd < 235` 自动部署 `MemoryLimit=64M/128M`（CentOS 7.9 零解析告警）。 |
| **跨发行版 8 系统矩阵兼容** | CI 端到端容器验证覆盖 **8 个主流发行版**（`tests/distro_smoke.sh`）：CentOS 7.9、Rocky Linux 8、Rocky Linux 9、Rocky Linux 10（RPM 采用 `w2.xzdio` 压缩与 `AutoReqProv: no`）、Debian 12、Ubuntu 22.04、Ubuntu 24.04、Ubuntu 26.04（DEB 采用 `-Zxz`）。 |

---

## 2. 架构原理与 P0–P4 根因裁决体系

### 数据流全景

```text
  持续运行期 (hwbox-watch.service)                    下次启动取证期 (hwbox-collect.service)
  ----------------------------------------            -------------------------------------------
  5 级遥测数据源自动发现级联                           ACPI BERT / UEFI 2.10 CPER   pstore / ERST / kdump
   1. Unix DGRAM 套接字 (/run/hwbox/ingest.sock)      BMC IPMI SEL (7 家 OEM PEN)  EDAC & PCIe AER
   2. 外部 drop-in exec-json (/etc/hwbox/providers.d) NVMe SMART / Error Log       Watchdog & 芯片组复位
   3. turbostat (常驻子进程)                          journald (-b -1 & -b 0 -k)   wtmp & hwmon 快照
   4. sensors -j (非覆盖补全)                                           |
   5. 原生 Linux sysfs/procfs                                           v
            |                                           +-------------------------------+
            +---> 256B blackbox.ring (CRC-32) --------> |   hwbox-decode 关联引擎        |
            +---> 364B 远程 UDP (HMAC-SHA256)           |  时间线对齐 + P0-P4 根因分类器 |
                        |                               +-------------------------------+
                        v                                               |
            hwbox-receiver.service                                      v
            /var/lib/hwbox/receiver/<host>/             /var/lib/hwbox/incidents/<id>/
                  blackbox.ring                           report.json + raw/ (<= 512 KiB)
                                                                        |
                                                hwbox check / grab / triage / analyze / bundle / api
```

### P0–P4 根因裁决优先级体系

`hwbox` 将所有带时间戳及锁存的硬件/系统证据统一送入确定性优先级阶梯进行裁决，同时显式报告证据冲突与恢复路径：

| 优先级 | 根因类别（Category） | 典型触发证据 |
| :--- | :--- | :--- |
| **P0** | `graceful_shutdown` | `wtmp` 正常关机记录、与上次启动末尾时间对齐的 PID-1 `journald` 关机序列，或黑匣子环形文件中的 `MARKER_SHUTDOWN_SIGNAL`。 |
| **P0** | `remote_bmc_reset` | IPMI 机箱重启原因（`Command` / `OEM`）或 BMC SEL 远程电源/复位事件——且**不存在**先发的致命 P1/P2 硬件故障。 |
| **P1** | `power_loss` | IPMI 交流断电/掉电原因、BMC 电源丢失 SEL、AMD FCH `PWR_GOOD_FAIL`，或无正常关机标记且有供电事件佐证的突发中断。 |
| **P1** | `psu_failure` | BMC 电源模块故障/输入掉电/冗余丢失 SEL 或 OEM 电源故障记录（可与黑匣子电源遥测或告警位互相佐证）。 |
| **P1** | `thermal_trip` | BMC/CPU `THERMTRIP`、ACPI CPER/MCE 过热事件、AMD FCH `THERMAL_TRIP`，或宕机前 `PROCHOT`/TjMax 过热跳闸遥测。 |
| **P1** | `vrm_protection` | BMC VRM 过流/过温/Power-Good 保护事件，或临终前黑匣子 VRM 告警位。 |
| **P2** | `hw_mce_fatal` | 不可纠正机器检查异常（MCA/MCE）、`CATERR`/`IERR` SEL、UEFI CPER IA32/X64 处理器错误，或 AMD FCH `TRIPLE_FAULT`。 |
| **P2** | `memory_ecc_ue` | EDAC 不可纠正内存 ECC 错误（`ue_count`）、UEFI CPER Platform Memory 1/2（自动关联 SMBIOS Type 17 DIMM 丝印位号）或 BMC ECC SEL。 |
| **P2** | `pcie_fatal` | PCIe AER 致命错误（`dev_fatal` / `root_fatal`）、UEFI CPER PCIe 错误（BDF 与完整 96 字节 AER 寄存器解析）或 BMC PCIe 致命 SEL。 |
| **P2** | `sync_flood` | AMD FCH `SYNC_FLOOD`（`S5_RESET_STATUS` bit 27）或 Sync Flood / Fatal Link Error SEL 与内核记录。 |
| **P2** | `runtime_hardware_fault` | `hwbox watch` 运行时实时捕获的严重硬件故障脉冲（如 EDAC CE 风暴、PCIe AER Fatal/Non-Fatal、NVMe 严重告警）且主机未立即重启。 |
| **P3** | `kernel_panic` | `pstore`（`dmesg-*`/`console-*`/`*.enc.z`）崩溃日志、`kdump`（`/var/crash`）转储，或上次启动内核 `panic` 记录。 |
| **P3** | `kernel_software_fault` | 上次启动内核发生 `soft_lockup`、`hard_lockup`、`rcu_stall`、`hung_task` 或 `kernel_oops_bug`（自动提取 `RIP:` 符号与肇事内核模块），且不存在先发的 P1/P2 硬件故障。 |
| **P3** | `watchdog_timeout` | `/sys/class/watchdog/*/bootstatus` 的 `WDIOF_CARDRESET`、BMC Watchdog 2 硬复位 SEL 或 AMD FCH `WATCHDOG_RST`。 |
| **P4** | `silent_hard_reset` | 黑匣子遥测突然中断且无任何关机标记，同时未记录到明确的 P0–P3 固件或内核故障（附带 `SilentResetSummary` 与 BIOS/RAS 检查建议）。 |
| **P4** | `unknown` | 证据不足以分类（例如首次安装后尚未经历跨启动周期且无故障记录）。 |

### 故障归因指南（软件故障 vs 超频不稳 vs 常规硬件故障）

在 `P0`–`P4` `Verdict` 回答"发生了什么复位"的基础上，`hwbox v0.4.0+` 新增了确定性的 **4 路故障归因引擎**（`report.attribution`），进一步回答"根因归属哪一类"——精准区分内核/驱动软件故障、超频/降压不稳、默频物理硬件缺陷与外部运维操作：

| 归因类别（Attribution Class） | 含义与典型特征 |
| :--- | :--- |
| `software_kernel` | 存在致命内核 `soft_lockup`、`hard_lockup`、`rcu_stall`、`hung_task`、`kernel_oops_bug` 或 `kernel_panic`（常伴随跨启动复现的 `culprit_module`），且**不存在**确认的 P1/P2 硬件故障。 |
| `hardware_oc_suspected` | 处于超频 / 降压 / Curve Optimizer / 解锁功耗姿态（`overclocked`、`undervolted_or_co`、`power_unlocked`），伴随核心/缓存/互联域 MCA（`CATERR`/`IERR`/`SYNC_FLOOD`/`TRIPLE_FAULT`）或 `silent_hard_reset`、临终呈现 `steady_high_load` 或 `transient_load_drop` 负载波形、外设健康排除清单干净（`ECC`/`NVMe`/`PCIe`/`PSU` 正常），或历史呈现多核心随机/混合高负载崩溃模式。 |
| `hardware_stock_defect` | 存在明确的外设/内存通道/电源/散热物理缺陷（`memory_channel` / `pcie_io_peripheral` / `power_thermal` 域 MCA、`EDAC UE`、NVMe 介质/致命告警、PCIe AER 致命错、PSU 降级，或 `thermal_trip` + `thermal_saturation`）、默频（`stock`）或 `low_load` 低负载下爆发硬件故障，或跨启动反复钉死在同一物理目标 `pinned_hardware_target`（同一根 DIMM、PCIe BDF、NVMe 设备或单一核心复现 `>= 2` 次）。 |
| `external_ops` | 纯净 `P0 graceful_shutdown`、`SysRq` 复位、无前置故障的纯净 `P0 remote_bmc_reset`，或无伴随硬件/软件故障的纯 `P1 power_loss` 断电。 |
| `indeterminate` | 证据不足或两类归因分差过小；恒定标记为 `low` 置信度，绝不强行猜测误导排障。 |

- **确定性整数评分与置信度阈值**：引擎对上述 4 类归因累加正负整数证据分（`delta`，最终分截断至 `>= 0`），取最高分 `top` 与次高分差值 `margin = top - second`：
  - **主归因门槛**：仅当 **`top >= 40 && margin >= 15`** 时输出对应主归因，否则输出 `indeterminate`（`confidence = "low"`）。
  - **置信度分级**：`top >= 70 && margin >= 30` 为 **`high`**；`top >= 50 && margin >= 20` 为 **`medium`**；其余为 **`low`**。
- **自适应斜率窗口与负载波形指纹**：`BlackboxTailSummary` 按实际有效采样间隔的中位数自动计算斜率窗口（`slope_window_s = clamp(ceil(2 * median_interval_ms / 1000), 3, 10)` 秒），避免较慢的 `exec-json` 探针因采样周期 `1.5–4 s` 而导致功率/负载变化率（delta）落空为 `null`；同时将临终波形确定性地归类为 5 种 `load_waveform`（按优先级：`thermal_saturation` > `transient_load_drop` > `steady_high_load` > `low_load` > `normal`）。
- **如何阅读 `hwbox triage` 归因输出**：
  - **`[1/6] VERDICT & CONFLICTS`** 会输出 `Attribution: <类别> (confidence=<级别>, scores: sw=.. oc=.. stock=.. ops=..)`、`Attr Reason:` 以及按权重绝对值排序的前 5 条带符号 `Attr Evidence`（如 `+35 oc_posture_active`、`+25 oc_load_waveform`、`-45 oc_contradicted_by_peripheral`）。
  - **`[2/6] BOOT CONTINUITY`** 在存在历史事件时追加跨启动 `History Pattern:`（有界扫描最多 `10` 条历史事件并按崩溃启动周期去重）。
  - **`[3/6] HARDWARE RESET & BMC`** 追加 `OC Posture:`（姿态与触发信号；正常 Turbo/PBO 睿频绝不单独误判为 `overclocked`）、`Hardware Health:`（`ECC | NVMe | PCIe | PSU | ThermalMargin` 排除清单），以及非空时的 `MCA Faults:`、`Software Faults:` 与 `Userspace Crashes:`（`v0.5.0+`）摘要。
  - **`[4/6] PRE-DEATH BLACKBOX`** 自动按实际自适应窗口展示 `{slope_window_s}s dPkg Power` / `dCPU Busy` 以及 `Load Waveform:`。

### 核心取证精度保证（v0.5.0）

- **用户态崩溃风暴检测与核心内核 GPF / 非法指令 SDC 扩展（`v0.5.0`）**：
  - **用户态崩溃风暴（`report.userspace_crashes`）**：跨重叠日志源扫描内核输出的 `SIGSEGV`（`segfault at ...`）、`SIGILL`（`trap invalid opcode` / `unhandled signal 4`）与 `SIGBUS`（`unhandled signal 7` / `trap bus error`）记录（跨源去重相同行，同时保留同源内的重复崩溃计数）。严格将空指针解引用（`addr < 0x10000`）排除出 `pointer_anomaly_count`，仅在满足三条严苛防误报阈值之一时置位 `suspected_hw_storm = true`：（1）`>= 2` 个不同二进制崩溃（`multi_binary_crash_storm`），（2）`sigill_count >= 2`（`repeated_invalid_opcode`），或（3）`total_crashes >= 3 && pointer_anomaly_count >= 1`（`repeated_crash_with_pointer_anomaly`）。单一应用反复空指针崩溃绝不会误报硬件风暴；确认风暴后在无外设/过热缺陷前提下叠加 `+20 oc_userspace_crash_storm` 与 `+15 stock_userspace_crash_storm` 归因权重，且绝不覆盖 P1/P2/P3 裁决。
  - **核心内核 GPF 与孤立非法指令 SDC**：在 `software_fault.rs` 纯核心内核场景（`culprit_module == None`）下新增 `non_canonical_gpf_core_kernel`（在内核态 `general protection fault:` 上扫描 `CR2` 与 `RAX`..`R15` 通用寄存器，严格排除用户态 `traps: ... general protection fault`）与 `invalid_opcode_core_kernel`（孤立内核态 `invalid opcode: 0000`，强制执行 **`±10` 行 `BUG()` / `WARN_ON()` / `cut here` `UD2` 排除守卫**，防止内核主动软件断言误触发硬件 SDC）。
- **纯核心内核指针静默损坏（SDC）启发式与两级模块归责（`v0.4.1`）**：将 Oops 向前扫描窗口扩展至 40 行并同时解析现代 `RIP:` 与旧版 EL7 `IP:` 行；`culprit_module` 严格按两级提取（先取故障 IP 行尾 `[module]`，否则取 `Call Trace:` 首个有效 `[module]`，彻底移除易误甩锅的 `Modules linked in:` 回退，纯核心内核崩溃显式输出 `module=core_kernel`）。对纯核心内核 Oops（`culprit_module == None`、规范高半区内核栈 `RSP >= 0xffff_8000_0000_0000`）在严格排除空指针解引用（`CR2 < 0x10000`）的前提下，识别高 32 位清零（`upper_32bit_zeroed_stack_ptr`）与单比特翻转（`single_bit_flip_kernel_ptr`）两类硬件 SDC 指针特征，置位 `suspected_hw_corruption = true`（输出 `[SUSPECTED_HW_SDC: ...]`）并将归因权重从 `+70` 纯软件替换为均衡分摊权重（`+25 sw / +25 oc / +20 stock`），防止硬件 Vmin/SDC 不稳被误判为 `software_kernel (high)`。
- **陈旧 `/var/crash` Kdump 防复用机制（`v0.4.1`）**：结合跨启动归属台账（`<state_dir>/kdump_ownership.json`，上限 `<= 16 KiB`、最多 32 条 LRU、权限 `0644`）与基于 `boot_continuity`（`prev_boot_start_s` / `prev_boot_end_s`）的因果时间窗过滤。对已归属更早启动、或早于上次启动起点 `> 60 s`、或早于上次启动结束 `> 10 分钟`的历史 `/var/crash` 目录实施全链路排除，杜绝残留转储污染后续无关重启并误判 `P3`，同时将忽略条目审计记录在 `report.stale_kdump_ignored` 与 `triage`/`analyze` 的 `Stale Kdump:` 行中（同启动 `collect --force` 仍正常允许当前启动归属的转储）。
- **低延迟内核启动参数识别、部分默频基线降权与标记帧跳过（`v0.4.1`）**：以纯安全 Rust 读取 `/proc/cmdline`（上限 `<= 8 KiB`），自动检测 `idle=poll`、`mce=ignore_ce`、`nmi_watchdog=0`、`nosoftlockup` 与 `noht`（写入 `report.kernel_cmdline_flags` 并在零子进程 `hwbox doctor` 与 `triage` 中提示）。开启 `idle=poll` 且缺失真实 `pkg_power_w` 遥测时自动抑制 `~100%` 利用率导致的 `steady_high_load` 误判；在 EL7 等缺少 RAPL 功耗遥测的旧内核上记录 `OcPosture.power_baseline_observed = false` 并自动调降部分默频归因权重（`-10 / +10`，对比完整默频 `-30 / +25`）；统一 `doctor` 与 `collect` 的 APEI/HEST Firmware-First `pcie_aer` 判定；并在 `api status` 与 `analyze --ring` 解析 `active_provider_kind`/`provider_state` 时自动跳过末尾生命周期标记帧。
- **致命硬件与内核软件故障优先于人工 BMC 复位恢复（`verdict.recovered_via`）**：当主机因确认的 P1/P2 硬件故障（如 `CATERR`、致命 `MCE`、`CPER`、`EDAC UE`、过热跳闸或电源故障）或 P3 致命内核软件死锁/崩溃（`kernel_software_fault` / `kernel_panic`）僵死，随后运维人员通过 BMC 下发硬复位/断电重启将其拉起时，`hwbox` 会将主根因裁决为底层真实故障，写入 `verdict.recovered_via = "remote_bmc_reset"`，并将 BMC 复位记录归入 `secondary_evidence_ids`。同样地，当存在带时间戳的 P2 硬件故障时，无时间戳的锁存标志 `IPMI_CHASSIS_AC_FAILED` 会被自动降级，避免掩盖真实硬件故障。
- **`SIGTERM` 干净中断保护（零伪造降级帧）**：当 `hwbox-watch.service` 在 `exec-json` 探针执行中途收到 `SIGTERM`/`SIGINT` 时，立即中断子进程并退出采样循环，绝不滑落到 `native`/`fallback` 写入伪造的降级遥测帧，直接干净落盘 `MARKER_SERVICE_STOP`（或真实关机时的 `MARKER_SHUTDOWN_SIGNAL`）。
- **杜绝用户会话退出导致的 P0 误判**：仅 PID-1（`systemd[1]:`）发出且时间落在上一次启动末尾窗口内的系统关机序列才会判定为 `graceful_shutdown`。非 PID-1 的 `user@<uid>.service`（`systemd[<pid!=1>]:`）会话停止日志以及陈旧关机日志（落后上次活动时间 `> 60 s` 或早于后续持续遥测 `> 15 s`）均会被自动过滤。
- **AMD FCH `S5_RESET_STATUS` 精准解码（当前启动 `/dev/kmsg` 并回退 `journalctl -b 0 -k`，零 `/dev/mem`）**：严格对齐 Linux 内核 `arch/x86/kernel/cpu/amd.c` 位定义：

  | 位号 | 掩码 | 内核符号 | `hwbox` 根因映射 |
  | :--- | :--- | :--- | :--- |
  | Bit 0 / Bit 9 | `0x0000_0001` / `0x0000_0200` | `THERMAL_TRIP` | **P1** `thermal_trip` |
  | Bit 23 | `0x0080_0000` | `TRIPLE_FAULT` | **P2** `hw_mce_fatal` |
  | Bit 24 | `0x0100_0000` | `PWR_GOOD_FAIL` | **P1** `power_loss` |
  | Bit 27 | `0x0800_0000` | `SYNC_FLOOD` | **P2** `sync_flood` |
  | Bit 29 | `0x2000_0000` | `WATCHDOG_RST` | **P3** `watchdog_timeout` |
  | 其他非故障位（如 `0x00300800` `SW_CF9`/`ACPI_PWR_STATE`） | — | 常规复位信息 | 仅生成 `Info`（`CHIPSET_AMD_S5_RESET_INFO`），绝不误报故障 |

- **Intel PCH 三分架构安全探测**：传统 LPC `00:1f.0`（C600/C610/6–9 系列）与独立 PMC `00:1f.2`（C620/100/200 系列）仅读取有界 256 字节 PCI 配置空间（C610 自动安全屏蔽 `GEN_PMCON_LOCK`）。现代 eSPI/MMIO-only PCH（如 W790 `0x7A80..=0x7A9F`、C741 `0x1B80..=0x1B9F`、Birch Stream/W890 `0x5780..=0x579F` 及 300–800 系列）**绝不**打开 `00:1f.0/config`，直接安全返回 `Skipped`，同时完整保留只读 `iTCO_wdt` 看门狗路径；SPI 控制器（`00:1f.5`，class `0x0c8000`）亦会被显式排除。
- **BMC 双时钟 SEL 两态确定性有序对齐**：当 BMC 内部时钟与主机 UTC 偏差较大（`|delta_s| >= 1800`）且 SEL 历史记录横跨未同步本地时钟与 NTP 同步纪元（出现超前主机时间 `> 300 s` 的未来时间戳或与 `|delta|` 一致的 `> 1800 s` 回跳）时，`hwbox` 自动标记 `bmc_clock.dual_clock_detected = true`，并对 SEL 记录顺序执行确定性 `O(N)` 两态动态规划（`raw_utc_fallback` vs `delta_aligned`）。无论在启动后立即采集还是延迟数小时/数天重新采集，均输出完全一致且单调递增的 UTC 时间戳，零未来时间污染。
- **同启动 `collect --force` 严格锚定上一次启动黑匣子**：在同一开机周期内执行 `hwbox collect --force` 重采时，保留独立的 `prev_boot_id`（标记 `same_boot_force = true`），将 `blackbox_tail_summary` 与 `raw/blackbox_prev_tail.ring` 严格锚定到上一次启动（优先级 1：匹配 `prev_boot_id` 哈希；优先级 2：多启动环形文件中的次新启动；优先级 3：仅在单启动环形文件时回退当前启动快照），并强制保证 `boot_continuity` 单调性（`prev_boot_end_s <= curr_boot_start_s`）。

更多内部机制详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 与 [docs/BIOS-GUIDE.md](docs/BIOS-GUIDE.md)。

---

## 3. 安装部署

每个发布版本均提供 `x86_64` Linux 预编译包及 `SHA256SUMS` 校验清单：
- RPM 包：`hwbox-0.9.1-1.x86_64.rpm`（CentOS 7.9、Rocky Linux 8/9/10、RHEL 7–10、AlmaLinux）
- DEB 包：`hwbox_0.9.1-1_amd64.deb`（Debian 12+、Ubuntu 22.04 / 24.04 / 26.04）
- 静态二进制压缩包：`hwbox-0.9.1-x86_64-unknown-linux-musl.tar.gz`（任意 Linux `x86_64` 内核，零 `glibc` 依赖）

安装前建议先校验 SHA-256：

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

### 方式 A：RPM 安装（CentOS 7.9 / Rocky Linux 8–10 / RHEL）

```bash
# Rocky Linux 8/9/10 或 RHEL 8+
sudo dnf install ./hwbox-0.9.1-1.x86_64.rpm

# CentOS 7.9
sudo yum localinstall ./hwbox-0.9.1-1.x86_64.rpm
```

### 方式 B：DEB 安装（Debian 12 / Ubuntu 22.04–26.04）

```bash
sudo apt install ./hwbox_0.9.1-1_amd64.deb
# 或直接使用 dpkg（零外部运行时依赖）：
sudo dpkg -i ./hwbox_0.9.1-1_amd64.deb
```

### 方式 C：静态 musl 压缩包（`install.sh` / `uninstall.sh`）

```bash
tar -xzf hwbox-0.9.1-x86_64-unknown-linux-musl.tar.gz
cd hwbox-0.9.1-x86_64-unknown-linux-musl

# 安装 /usr/bin/hwbox、/etc/hwbox 示例配置、状态目录、systemd 单元、
# 按版本自适应的加固 drop-in 及 85-hwbox.preset 预设。
# 加上 --enable 可立即启用 hwbox-collect.service 并启动 hwbox-watch.service
sudo ./deploy/packaging/install.sh --enable
```

`install.sh` 支持的参数：
- `--bin PATH`：指定 `hwbox` 二进制路径（默认自动探测解压目录或 `target/`）
- `--prefix DIR`：安装前缀（默认 `/usr`）
- `--enable`：应用 `85-hwbox.preset`（或启用 `hwbox-collect.service` 与 `hwbox-watch.service`）并立即启动 `hwbox-watch.service`（`hwbox-receiver.service` 默认保持禁用）
- `--no-systemd`：跳过安装 systemd 单元文件与调用 `systemctl`

卸载压缩包安装：

```bash
sudo ./deploy/packaging/uninstall.sh          # 保留 /etc/hwbox、/var/lib/hwbox 及用户自定义 drop-in
sudo ./deploy/packaging/uninstall.sh --purge  # 同时彻底清理 /etc/hwbox 与 /var/lib/hwbox
```

### 方式 D：从源码编译（Rust 1.82+）

```bash
# 本机构建
cargo build --release --locked -p hwbox-cli
sudo ./deploy/packaging/install.sh --bin target/release/hwbox --enable

# 静态 musl 发布构建（推荐用于跨发行版部署）
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl -p hwbox-cli
```

### Systemd 按版本加固 Drop-in 与全新安装自动启用预设（`v0.5.0+`）

RPM 与 DEB 安装包提供 **EL7 `systemd 219` 零告警**主单元文件，并配套 `/usr/share/hwbox/systemd/*.conf` 加固模板与 `/usr/lib/systemd/system-preset/85-hwbox.preset`：

- **按版本自动部署 Drop-in**：安装脚本检测本机 `systemctl --version` 后，自动向 `/etc/systemd/system/hwbox-{watch,collect,receiver}.service.d/10-hwbox-hardening.conf` 部署对应模板（`systemd >= 235` 使用含 `MemoryMax` / `ProtectSystem=strict` / `StateDirectory` / `ReadWritePaths` 的 `*.hardening.conf`；EL7 `systemd < 235` 使用含 `MemoryLimit` 的 `*.el7.conf`）。卸载时**仅**清理 `10-hwbox-hardening.conf` 与空 `.service.d` 目录，绝不删除用户自定义的 `override.conf` 等覆盖文件。
- **仅全新安装自动启用（`85-hwbox.preset`）**：在运行 systemd 的宿主机上执行**全新** RPM/DEB 安装时，自动执行 `systemctl preset hwbox-watch.service hwbox-collect.service`（失败时回退 `systemctl enable`）启用两个核心服务，并保持 `hwbox-receiver.service` 禁用。**覆盖升级绝不改变你原有的启用或运行状态。**
- **默认开启 `journald` 持久化（`v0.9.1+`）**：RPM、DEB 与 `install.sh`（未指定 `--no-systemd` 时）均安装模板 `/usr/share/hwbox/systemd/60-hwbox-persistent.conf`（`Storage=persistent`、`Compress=yes`、`SystemMaxUse=500M`），并**仅在目标文件不存在时**复制到 `/etc/systemd/journald.conf.d/60-hwbox-persistent.conf`，覆盖升级时完整保留管理员自定义配置。安装脚本会创建 `/var/log/journal`（若存在 `systemd-tmpfiles` 则执行 `--create --prefix /var/log/journal`），且仅在检测到 PID-1 systemd（`/run/systemd/system`）时执行 `journalctl --flush` 与向 `systemd-journald` 发送 `USR1` / `try-reload-or-restart`（兼容 EL7 `systemd 219` 及无 PID-1 容器）。在默认 `Storage=auto` 下，`SIGUSR1` 会立即将 `/run/log/journal` 刷入 `/var/log/journal`；若需使 `SystemMaxUse=500M` 生效或覆盖显式 `Storage=volatile`，需执行 `systemctl restart systemd-journald` 或重启。卸载时**仅**清理 `/etc/systemd/journald.conf.d/60-hwbox-persistent.conf` 与空目录，**绝不**删除或修改 `/var/log/journal`。
- 全新安装后可直接启动 `hwbox-watch.service`（或先审阅 `/etc/hwbox/hwbox.toml.example` 再启动）：

```bash
# 可选：按需复制并自定义主配置文件
sudo cp /etc/hwbox/hwbox.toml.example /etc/hwbox/hwbox.toml

# 立即启动 1 Hz 持续遥测黑匣子守护进程
sudo systemctl start hwbox-watch.service

# 若处于离线镜像或宿主机覆盖了默认 preset，可显式启用两项服务：
sudo systemctl enable hwbox-collect.service
sudo systemctl enable --now hwbox-watch.service

# 一条命令验收服务状态、黑匣子实时帧与宿主机取证就绪度
sudo hwbox check
```

> **提示**：`hwbox-receiver.service` 仅需在集中接收远程 UDP 黑匣子镜像的汇聚节点上启用（见[第 7 节](#7-远程-udp-镜像与集中接收端hwbox-receiverservice)），普通计算节点保持默认禁用即可。

---

## 4. 3 分钟快速上手

日常运维只需记住**两条命令**：用 **`hwbox check`** 一键体检装后状态，用 **`hwbox grab`** 一键导出全量支持诊断包。

### 第一步：装后一键健康体检（`hwbox check`）

安装并启动 `hwbox-watch.service` 后，直接执行 `hwbox check`，一屏查看宿主机运行状态、黑匣子实时写入帧、当前生效遥测源、最新事件摘要与 `doctor` 告警（严格只读、默认零子进程、零读取 `psk_file`）：

```bash
# 终端一屏健康总览
sudo hwbox check

# 自动化 / Ansible / CI 严格门禁（退出码 0 = 健康，退出码 2 = 严格门禁未通过）
sudo hwbox check --strict --json
```

- 传入 `-v` / `--verbose` 可展开全部 `[OK]` 与 `[INFO]` 检查项；传入 `--frames 0` 可隐藏尾部帧明细表；传入 `--test-providers` 可主动实测外部 `exec-json` 探针。
- 若存在缺失项（例如未开启 `journald` 持久化或未加载 `ipmi_si`），`check` 会直接给出可执行修复命令。服务器 BIOS/UEFI RAS 推荐设置请参考 [docs/BIOS-GUIDE.md](docs/BIOS-GUIDE.md)。

### 第二步：一键统一支持诊断包（`hwbox grab`）

无论机器刚刚经历异常重启、当前运行不稳但尚未重启，还是刚装好机需要留存基线快照，统一只需执行**一条命令**：

```bash
sudo hwbox grab
```

- **单层平铺 `.tar.gz` 归档（绝对零嵌套 `.tar.gz`）**：默认在 `/tmp/hwbox-grab-<YYYYMMDDTHHMMSSZ>.tar.gz` 生成确定性压缩包，一站式汇总 `GRAB_SUMMARY.txt`、`manifest.json`（`GrabManifestV1`）、当前主机在线快照（`live/`）、最近 `3` 次历史事件（`incidents/`）、完整 `blackbox.ring` 及启动清单（`raw/blackbox_full.ring`、`raw/blackbox_boots.txt`）、纯 Rust `/var/log/wtmp` 开关机历史（`raw/boot_history.txt`）以及脱敏配置（`doctor.json`、`api_status.json`、`config_redacted.toml`、`providers_redacted/*.toml`）。
- **智能自动采集与 0 事件平滑兼容**：若节点已有历史状态或崩溃残留且当前启动尚未采集，`grab` 会自动幂等采集一次；若是全新空白节点则平滑输出 `incident_count = 0`（传入 `--no-collect` 则保证严格零写入）。
- **安全默认项**：默认脱敏主机名与序列号（`--redact`），指定 `--raw-id` 时自动将压缩包权限锁定为 `0600`，终端输出紧凑诊断卡片与 SHA-256 校验值，且**绝不**打开或读取 `remote_udp.psk_file`。可通过 `/etc/hwbox/hwbox.toml` 的 `[bundle]` 段自定义默认值（见[第 5.2 节](#52-hwbox-grab--一键统一单层支持诊断包v060)）。

### 第三步：深度交互排障（进阶子命令）

如需在终端交互式深挖单个事件或回放历史环形文件，所有原有专业命令完全保留：

```bash
# 终端 6 大模块一键宕机后根因诊断
sudo hwbox triage

# 离线多启动黑匣子环形文件回放
sudo hwbox analyze --ring /var/lib/hwbox/blackbox.ring --list-boots

# 自动化单行 JSON 接口（hwbox-api-v1）
sudo hwbox api status --api 1
sudo hwbox api diagnostics --api 1 --history --since-boots 5 --since-days 30
```

---

## 5. 完整命令手册

所有子命令均支持 `-h` / `--help`。从 `v0.9.0` 起，顶层 `hwbox --help` 仅展示精简日常入口（`grab` 及别名 `pack`/`log`、`check`、`menu`），`hwbox --help-all`（或 `hwbox help --all`）展开全部进阶、守护进程与 `api` 命令，`hwbox --version`（`-V`）打印版本号。

### 5.1 `hwbox check` — 一键只读健康总览（`v0.6.0+`）

```bash
sudo hwbox check [-n|--frames <0..20>] [--history|--include-pre-install] [--since-boots <1..50>] [--since-days <1..365>] [--collector-timeout <DUR>] [--total-timeout <DUR>] [--test-providers] [-v|--verbose] [--strict] [--json] [--config PATH] [--state-dir DIR]
```

| 选项 | 说明 |
| :--- | :--- |
| `-n`、`--frames <0..20>` | 显示当前最新启动周期内黑匣子尾部帧的数量（默认 `5`；`0` 隐藏明细表；`> 20` 报错拒绝）。 |
| `--history`、`--include-pre-install` | *（v0.7.0+）* 按需开启装前历史故障取证（跨启动 `journald`、轮转 `.gz` 日志、纯 Rust `rasdaemon` SQLite+WAL、`mcelog`、`pstore`、`kdump` 首尾、BERT、BMC SEL、SMART、NVIDIA GPU、开关机历史），填充 `boot_history` 与 `fault_timeline`。未传 `--history` 时仍零子进程附带 `host_resources` 与 18 项 `collectors` 能力映射（`v0.8.0` 新增 `amd_gpu`）。 |
| `--since-boots <1..50>`、`--since-days <1..365>` | *（v0.7.0+）* `--history` 历史回溯范围（默认最近 `5` 次启动、`30` 天）。 |
| `--collector-timeout <DUR>`、`--total-timeout <DUR>` | *（v0.7.0+）* 单采集器（`500ms..=60s`，默认 `5` 秒）与总时长（`1s..=300s`，默认 `20` 秒）超时预算（纯整数按秒解析，亦支持 `Ns`/`Nms` 后缀）。 |
| `--test-providers` | 按需主动实测已启用的 `providers.d/*.toml` 外部探针（默认 `false`：未传 `--history` 时**严格零子进程**）。 |
| `-v`、`--verbose` | 展开显示所有 `[OK]` 与 `[INFO]` 项（默认仅显示计数汇总以及 `[WARN]`/`[FAIL]` 项与修复提示）。 |
| `--strict` | 自动化健康门禁：仍完整输出文本或 JSON 报告，当 `strict_ok == true` 时返回退出码 **`0`**，任一严格条件不满足时返回退出码 **`2`**。 |
| `--json` | 向 `stdout` 输出单行紧凑 `CheckReportV1` JSON（[schemas/check-report-v1.schema.json](schemas/check-report-v1.schema.json)），完成时 **`stderr` 严格为 0 字节**。 |
| `--config <PATH>` | 指定配置文件路径（覆盖 `/etc/hwbox/hwbox.toml`）。 |
| `--state-dir <DIR>` | 指定状态目录（覆盖 `/var/lib/hwbox`）。 |

**一屏 4 大模块、自动化退出码与安全保证**：
- **4 大输出模块**：
  1. `=== HWBOX CHECK (v<ver>) ===`：宿主机、内核版本、运行时间、Watch Ring（存在性、有效帧数、最新帧间隔、跳过标记帧后的 `active_provider` 与 `provider_state`）以及 `systemd_units` 启用状态。
  2. `=== LIVE TELEMETRY & TAIL ===`：最近 10 秒 `BlackboxTailSummary`（自动检测本机 `/proc/cmdline` 的 `idle=poll` 并在 `Load Waveform:` 行标注 `(host /proc/cmdline idle=poll applied)`），并在 `--frames > 0` 时附带最新 `N` 帧遥测表。
  3. `=== LATEST INCIDENT ===`：单行最新事件摘要（`id | priority category | attr | oc | sdc | summary`）或 `none recorded`。
  4. `=== READINESS & PROVIDERS ===`：`Summary: OK=.. INFO=.. WARN=.. FAIL=..`、`[WARN]`/`[FAIL]` 告警及修复提示（`--verbose` 展开全部）、紧凑遥测数据源链，以及启用 `--test-providers` 时的外部探针实测结果。
- **`--strict` 退出码约定**：
  - **`0`**：健康通过（`strict_ok == true`、`strict_reasons == []`），或未指定 `--strict` 且正常执行完毕。
  - **`2`**：`--strict` 门禁未通过（`strict_ok == false`）。触发条件包括：存在 `doctor_fail_count > 0`、`systemd_units` 为 `warn`/`fail`（`systemd_units_not_enabled`）、`blackbox.ring` 缺失/为空/无有效挂钟时间戳，或最新帧过期（`last_frame_age_s > 30`）。
  - **`1`**：CLI 参数非法（如 `--frames 21`）或不可恢复的运行错误。
- **零写入 / 零子进程 / 零 PSK 读取保证**：绝不向 `state_dir` 写入任何文件；未传 `--history` 与 `--test-providers` 时**零子进程**；对 `remote_udp.psk_file` 严格仅做元数据检查（零 `open()`/`read()`）。

---

### 5.2 `hwbox grab`（别名：`pack`、`log`）— 一键统一单层支持诊断包（`v0.6.0+` / `v0.9.0+`）

```bash
sudo hwbox grab [-o PATH] [--format tar.gz|tgz|zip] [--lang zh|en] [--fast|--full] [--no-history|--history] [--last <0..10>] [--no-full-ring] [--no-collect] [--redact|--raw|--raw-id] [--redact-net] [-y|--yes] [-q|--quiet] [--json] [--config PATH] [--state-dir DIR]
```

| 选项 | 说明 |
| :--- | :--- |
| `-o`、`--output <PATH>` | 显式指定输出 `.tar.gz` 或 `.zip` 路径（未传 `--format` 时自动按扩展名推断格式；拒绝已存在的符号链接目标及父级符号链接目录）。缺省时默认写入 `<default_output_dir>/hwbox-grab-<YYYYMMDDTHHMMSSZ>.<ext>`（脱敏模式，文件名不含主机名），开启 `--raw`/`--raw-id` 时写入 `<default_output_dir>/hwbox-grab-<host>-<YYYYMMDDTHHMMSSZ>.<ext>`（Unix 权限 `0600`；默认目录 `/tmp/`）。 |
| `--format <tar.gz\|tgz\|zip>` | *（v0.9.0+）* 确定性纯 Rust 归档格式（`tgz` 规范化为 `tar.gz`；默认取 `[bundle].default_format = "tar.gz"` 或从 `-o` 扩展名推断；两者冲突时以显式 `--format` 为准）。 |
| `--lang <zh\|en>` | *（v0.9.1+）* 指定 `DIAGNOSIS.md` 与离线 `REPORT.html` 的输出语言（默认取 `[bundle].default_lang = "zh"`，可选 `en`；兼容 `zh-cn`/`en-us`）。 |
| `--fast` / `--full` | *（v0.9.0+）* `--fast` 选择快速采集组（跳过 6 路慢速/外部采集器：`storage_smart`、`journald_history`、`syslog_rotated`、`rasdaemon_db`、`bmc_sel`、`nvidia_gpu`）实现秒级出包；`--full` 显式执行 18 路全量取证、历史与完整黑匣子环（与 `--fast` 和 `--collectors` 互斥）。 |
| `--no-history` / `--history` | *（v0.9.0+）* `grab` 默认开启装前历史故障取证（4A）；传入 `--no-history` 可显式关闭（与 `--history` 互斥）。 |
| `--last <0..10>` | 打包最近最多 `N` 条有效历史事件（`0` 跳过历史事件；上限 `10`；默认取 `[bundle].default_last = 3`）。 |
| `--no-full-ring` | 不附带 `raw/blackbox_full.ring` 与 `raw/blackbox_boots.txt`（覆盖 `[bundle].default_full_ring = true`）。 |
| `--no-collect` | 严格只读模式：绝不触发自动采集，绝不修改 `incidents/`、`last_boot_id`、`prev_boot_id` 或 `kdump_ownership.json`。 |
| `--redact` | **默认模式**（取 `[bundle].default_redact = true`）。统一脱敏主机名（`REDACTED-HOST`）、序列号、`boot_history.txt` 中的 `ut_host` 以及含序列号的二进制表（附 `REDACTION_NOTICE.txt`）。与 `--raw` / `--raw-id` 互斥。 |
| `--raw`、`--raw-id` | 保留原始主机名与硬件序列号供内部机房排查，并在 Unix 上强制将输出归档（`.tar.gz` 或 `.zip`）权限设为 `0600`。与 `--redact` 互斥。 |
| `--redact-net` | *（v0.9.1+）* 在文本、JSON、`.md`、`.csv`、`.html`、`.toml` 与原始日志中额外脱敏 MAC、IPv4 与 IPv6 地址（严格保护 `sha256`、`pcie_bdf`、`boot_id`、时间戳与内核版本等字段）。可通过 `[bundle].default_redact_net = false` 配置默认值。 |
| `-y`、`--yes` | *（v0.9.0+）* 跳过交互式 `y/n` 脱敏确认提示（在非 TTY、`HWBOX_NON_INTERACTIVE=1`、`--json`、`--quiet`、显式 `--redact`/`--raw`/`--raw-id` 与 `api grab` 下亦自动跳过）。 |
| `-q`、`--quiet` | 省略终端紧凑诊断卡片，仅保留简洁的输出路径、大小与 `sha256` 摘要（创建失败时仍在 stderr 报错并返回非零退出码）。 |
| `--json` | 向 `stdout` 输出单行紧凑 `GrabResultV1` JSON（含 `ok`、`output_path`、`archive_root`、`archive_format`、`size_bytes`、`sha256`、`incident_count`、`latest_verdict`、`active_provider`、`warnings` 等），成功时 stderr 为 0 字节。 |
| `--config <PATH>` | 指定配置文件路径（覆盖 `/etc/hwbox/hwbox.toml`）。 |
| `--state-dir <DIR>` | 指定状态目录（覆盖 `/var/lib/hwbox`）。 |
| `--max-archive-bytes`、`--neutral-root`、`--collectors`、`--context-json`、`--correlation-id`、`--since-utc`、`--until-utc`、`--since-boots`、`--since-days`、`--collector-timeout`、`--total-timeout` | 可选的取证过滤、体积预算、中立根与超时控制选项（详见 [docs/INTEGRATION-CONTRACT-0.8.0.md](docs/INTEGRATION-CONTRACT-0.8.0.md)；默认体积上限取 `[bundle].default_max_archive_bytes = "16M"`）。 |

#### `[bundle]` 默认配置项（`/etc/hwbox/hwbox.toml`）

```toml
[bundle]
default_last = 3                  # 默认打包最近 N 条历史事件（0..=10）
default_full_ring = true          # 默认附带 raw/blackbox_full.ring（<= 16 MiB）与 blackbox_boots.txt
default_redact = true             # 默认安全脱敏主机名与序列号
default_redact_net = false        # 设为 true 时默认额外脱敏 MAC/IPv4/IPv6（v0.9.1+）
default_lang = "zh"               # DIAGNOSIS.md 与 REPORT.html 默认语言（"zh" 或 "en"，v0.9.1+）
default_output_dir = "/tmp"       # 自动命名归档输出目录（禁止为空或含 '..'）
default_format = "tar.gz"         # 默认归档格式（"tar.gz"、"tgz" 或 "zip"，规范化为 "tar.gz" / "zip"）
default_max_archive_bytes = "16M" # 默认压缩体积上限（正整数字节数或 "16M"、"512K"、"1G" 等）
```

#### 单层平铺归档目录结构（零嵌套 `.tar.gz`）

每个 `hwbox grab` 归档均使用确定性元数据（`mtime=0`、`uid=0`、`gid=0`），解压后直接展开为清晰的单层目录树：

```text
hwbox-grab-<YYYYMMDDTHHMMSSZ>/
├── GRAB_SUMMARY.txt                # 5 大板块总览：宿主机与采集、最近事件、在线快照与 SDC、在线黑匣子尾部、Doctor 告警
├── DIAGNOSIS.md                    # 面向同事与 AI 的 Markdown 诊断报告（健康灯、过滤后证据与 UTC 时间线，v0.9.1+）
├── REPORT.html                     # 100% 离线单文件 HTML 可视化报告（内联 SVG 曲线与时间线筛选，v0.9.1+）
├── telemetry_tail.csv              # 最多 600 帧黑匣子遥测的 RFC 4180 CSV 导出（v0.9.1+）
├── manifest.json                   # GrabManifestV1（schemas/grab-manifest-v1.schema.json，mode="unified_grab"）
├── doctor.json                     # 零子进程、零 PSK 读取的宿主机就绪度快照
├── api_status.json                 # 只读黑匣子环与事件库状态
├── config_redacted.toml            # 脱敏后的 hwbox.toml（仅记录 PSK 路径与权限位；零读取 psk_file）
├── providers_redacted/*.toml       # 脱敏后的 drop-in 数据源配置
├── REDACTION_NOTICE.txt            # 仅当 --redact 剔除二进制序列号表或损坏/超限 pstore 文件时存在
├── live/
│   ├── LIVE_SUMMARY.txt            # 在线主机诊断摘要
│   ├── live_report.json            # LiveSnapshotV1
│   └── raw/                        # 可选 live_kernel_tail.log、mcelog_tail.log、blackbox_live_tail.ring
├── incidents/
│   └── <incident_id>/              # 最近 N 条有效历史事件（0..=10）
│       ├── SUMMARY.txt
│       ├── report.json             # IncidentReport（schemas/report-v1.schema.json）
│       └── raw/*
└── raw/
    ├── blackbox_full.ring          # 完整环形文件（<= 16 MiB、非符号链接），除非指定 --no-full-ring 或缺失
    ├── blackbox_boots.txt          # blackbox_full.ring 的多启动周期清单
    └── boot_history.txt            # 纯 Rust 解析 /var/log/wtmp 的最近开关机历史（最多 15 条，零子进程）
```

> **绝对零读取 PSK 密钥防泄漏保证**：与 `hwbox bundle` 完全一致，无论传入何种选项（包括 `--raw-id`），`hwbox grab` **绝不**打开或读取 `remote_udp.psk_file`。当节点尚无历史事件、缺少 `blackbox.ring` 或无 `/var/log/wtmp` 时，均平滑成功并将提示记录在 `manifest.json` 的 `warnings` 数组中。

---

### 5.3 `hwbox triage` — 一键宕机后根因诊断报告

```bash
sudo hwbox triage [OPTIONS]
```

| 选项 | 说明 |
| :--- | :--- |
| `--refresh`、`--force` | 先强制执行一次 `hwbox collect --force` 再渲染报告（同启动重采时严格保留上一次启动的黑匣子锚定）。 |
| `--incident <ID>` | 查看指定历史事件 ID 而非最新事件（纯只读，跳过自动采集）。 |
| `--frames [N]` | 附加打印临终前黑匣子逐帧遥测明细表（默认 `15` 帧，上限 `120` 帧）。 |
| `--json` | 以格式化 JSON 输出完整诊断报告。 |
| `--bundle [PATH]` | 在同一次执行中顺带生成默认脱敏的支持诊断包（可选指定输出 `.tar.gz` 路径）。 |
| `--config <PATH>` | 指定配置文件路径（覆盖 `/etc/hwbox/hwbox.toml`）。 |
| `--state-dir <DIR>` | 指定状态目录（覆盖 `/var/lib/hwbox`）。 |
| `--history`、`--include-pre-install`、`--since-boots`、`--since-days`、`--collector-timeout`、`--total-timeout` | *（v0.7.0+）* 可选的装前历史故障取证与超时预算选项，透传至 `triage`/自动采集流程（详见 [docs/INTEGRATION-CONTRACT-0.7.0.md](docs/INTEGRATION-CONTRACT-0.7.0.md)）。 |

**运行行为与 6 大输出模块**：
- 当本机当前启动尚未采集过事件（且未指定 `--incident` 或 `--refresh`）时，`triage` 自动执行一次幂等 `collect`；同一开机周期内的后续调用均为**零写入纯只读**。
- 固定按顺序输出 6 个结构化模块：
  1. **Verdict & Conflicts**：裁决优先级（`P0`–`P4`）、根因类别、置信度、`recovered_via`、证据冲突说明、已忽略的历史 `/var/crash` 审计行 `Stale Kdump:`（`v0.4.1+`），以及 `v0.4.0+` **Attribution**（主归因、置信度、4 路评分、`Attr Reason` 与前 5 条带符号 `Attr Evidence`）。
  2. **Boot Continuity**：上一次启动 ID、当前启动 ID、上次启动最后活跃时间、本次启动起始时间、估算宕机间隔，以及存在历史事件时的跨启动 **History Pattern**。
  3. **Hardware Reset & BMC**：芯片组复位寄存器（AMD FCH `S5_RESET_STATUS` / Intel PCH / watchdog）、BMC SEL 摘要（含双时钟标注）、`/dev/ipmi0` 缺失时的带外提示、`Kernel Cmdline:` 诊断影响参数（`v0.4.1+`），以及 **OC Posture**、**Hardware Health**、**MCA Faults**、**Software Faults**（纯核心内核崩溃显式标出 `module=core_kernel`，触发 SDC 启发式时附加 `[SUSPECTED_HW_SDC: <reason>]`）与 **Userspace Crashes**（`v0.5.0+`，展示信号计数、不同二进制列表及触发硬件风暴时的 `[SUSPECTED_HW_SDC: <storm_reason>]`）。
  4. **Pre-Death Blackbox (Last 10s)**：临终前 10 秒功耗、CPU/DIMM/VRM 温度、频率、电压、利用率、自适应 `{slope_window_s}s` 功率/CPU 变化率、**Load Waveform**、降频告警标志（显式区分 `(none)` 与 `(not reported by provider)`）、缺失指标清单，以及启用 `--frames [N]` 时的逐帧表格。
  5. **Prev Boot Last Words**：经过重复刷屏行折叠处理后的上次启动内核/系统日志遗言。
  6. **Doctor Warnings**：零子进程方式检测出的宿主机取证能力告警。

---

### 5.4 `hwbox bundle` — 全场景一键离线支持诊断包

```bash
sudo hwbox bundle [latest|<incident_id>] [OPTIONS]
```

#### 全场景一键打包速查表（`v0.5.0+`）

| 排障场景 | 推荐命令 | 归档根目录与核心内容 |
| :--- | :--- | :--- |
| **单次宕机取证（默认）** | `sudo hwbox bundle --redact` | `<incident_id>/`：`SUMMARY.txt`、`report.json`、`raw/*`、`doctor.json`、`api_status.json`、脱敏配置 |
| **导出指定历史事件** | `sudo hwbox bundle --incident <ID> --redact` | `<incident_id>/`：对指定已落盘历史事件执行纯只读导出 |
| **连续多次重启系列故障** | `sudo hwbox bundle --last 5 --redact` | `hwbox-bundle-last{N}-{YYYYMMDDTHHMMSSZ}/`：`INDEX.txt`、`index.json`（`BundleIndexV1`）、跨事件统一脱敏、`incidents/<id>/{SUMMARY.txt, report.json, raw/*}` |
| **在运行主机不稳（尚未重启）** | `sudo hwbox bundle --live --redact` | `hwbox-live-{YYYYMMDDTHHMMSSZ}-{boot8}/`：**严格只读零写入**（绝不修改 `incidents/` / `kdump_ownership.json` / `last_boot_id`），含 `LIVE_SUMMARY.txt`、`live_report.json`（`LiveSnapshotV1`）、`raw/live_kernel_tail.log`（`<= 256 KiB`）、`raw/mcelog_tail.log`、`raw/blackbox_live_tail.ring` |
| **附加完整跨启动黑匣子环形文件** | `sudo hwbox bundle --last 3 --full-ring --redact` | 在以上任意模式中额外附带 `raw/blackbox_full.ring`（`<= 16 MiB` 常规非符号链接）与 `raw/blackbox_boots.txt` |

#### 完整选项说明

| 选项 | 说明 |
| :--- | :--- |
| `[latest\|<incident_id>]` | 目标事件（默认 `latest`）。除非指定 `--no-collect` 或显式事件 ID，否则当前启动未采集时会自动采集一次。与 `--last`、`--live` 互斥。 |
| `--incident <ID>` | 显式指定目标事件 ID（与位置参数 `<incident_id>` 等价；与 `--last`、`--live` 互斥）。 |
| `--last <1..=10>` | 将最近最多 `N` 条已落盘事件（`1`–`10`）打包为跨启动联合诊断包，自动生成 `INDEX.txt` 与 `index.json`（`BundleIndexV1`）；未指定 `--no-collect` 且当前启动未采集时自动采集一次。与 `--live` 及显式事件 ID 互斥。 |
| `--live` | 采集**严格只读**的运行中主机现场诊断快照，绝不触碰或写入 `incidents/`、`kdump_ownership.json` 或 `last_boot_id`。适合主机出现用户态段错误风暴、MCE/EDAC 告警或过热降频但尚未重启时的现场留证。与 `--last` 及显式事件 ID 互斥。 |
| `--full-ring` | 附加完整的 `<state_dir>/blackbox.ring`（严格校验常规非符号链接且 `<= 16 MiB`）为 `raw/blackbox_full.ring`，并生成多启动清单 `raw/blackbox_boots.txt`。可与单事件、`--last <N>` 或 `--live` 任意组合。 |
| `-o`、`--output <PATH>` | 指定输出 `.tar.gz` 路径。缺省时在当前目录生成自动命名归档；当前目录不可写时自动回退至 `/tmp/`。 |
| `--redact` | **默认模式（安全优先）**。统一脱敏所有文本与 JSON 中的主机名（替换为 `REDACTED-HOST`）、序列号（含 `INDEX.txt`、`LIVE_SUMMARY.txt`、`raw/*.log` 与 `blackbox_boots.txt`）并剔除含序列号的二进制表（附 `REDACTION_NOTICE.txt`）。 |
| `--raw-id` | 保留原始主机名与硬件序列号，便于内部机房排障（与 `--redact` 互斥）。 |
| `--no-collect` | 禁止触发自动采集，仅对已落盘的历史事件打包。 |
| `--config <PATH>` | 指定配置文件路径（覆盖 `/etc/hwbox/hwbox.toml`）。 |
| `--state-dir <DIR>` | 指定状态目录（覆盖 `/var/lib/hwbox`）。 |

**归档结构（确定性元数据 `mtime=0`、`uid=0`、`gid=0`）**：
- **单事件模式（`<incident_id>/`）**：`SUMMARY.txt`、`report.json`（符合 [schemas/report-v1.schema.json](schemas/report-v1.schema.json)）、`raw/*`（6 份有界原始快照）、`doctor.json`、`api_status.json`、`config_redacted.toml`、`providers_redacted/*.toml`（加 `--full-ring` 时额外包含 `raw/blackbox_full.ring` 与 `raw/blackbox_boots.txt`）。
- **多事件模式（`hwbox-bundle-last{N}-{YYYYMMDDTHHMMSSZ}/`）**：`INDEX.txt`（跨事件时间线总表 `Seq | Incident ID | Boot ID | Verdict | Attribution | OC Posture | SDC | Summary` + 历史模式 + `doctor` 告警）、`index.json`（`BundleIndexV1`）、共享 `doctor.json` / `api_status.json` / `config_redacted.toml` / `providers_redacted/*.toml`、各事件子目录 `incidents/<id>/{SUMMARY.txt, report.json, raw/*}`，以及可选 `raw/blackbox_full.ring` 与 `raw/blackbox_boots.txt`。
- **在线快照模式（`hwbox-live-{YYYYMMDDTHHMMSSZ}-{boot8}/`）**：`LIVE_SUMMARY.txt`（6 大模块：宿主机与运行时间、在线内核与用户态 SDC、硬件健康与超频姿态、在线黑匣子尾部、`doctor` 告警、内核启动参数）、`live_report.json`（`LiveSnapshotV1`）、`doctor.json`、`api_status.json`、`config_redacted.toml`、`providers_redacted/*.toml`、`raw/live_kernel_tail.log`（`<= 256 KiB`）、`raw/mcelog_tail.log`（`<= 64 KiB`，若存在）、`raw/blackbox_live_tail.ring`（当前启动最近约 5 分钟 / 最多 600 帧），以及可选 `raw/blackbox_full.ring` 与 `raw/blackbox_boots.txt`。

> **绝对零读取 PSK 密钥防泄漏保证**：无论传入何种模式或选项（**包括 `--last`、`--live`、`--full-ring` 与 `--raw-id`**），`hwbox bundle` **绝不**打开或读取 `remote_udp.psk_file`。`config_redacted.toml` 与 `doctor.json` 仅通过 `symlink_metadata()` 检查密钥文件是否存在及权限位（如 `0600`），从机制上彻底杜绝预共享密钥进入支持包。

打包完成后，`hwbox bundle` 会打印文件路径、字节大小、SHA-256 摘要以及即抄即用的查验命令（`tar -tzf <path> && tar -xOzf <path> <root>/<SUMMARY|INDEX|LIVE_SUMMARY>.txt`）。

---

### 5.5 `hwbox analyze` — 事件报告与离线环形文件深度分析

`hwbox analyze` 提供两种严格只读模式：**事件报告分析** 与 **直接 `.ring` 环形文件离线解析**。

#### 模式 1：事件报告分析

```bash
sudo hwbox analyze [latest|<incident_id>] [--state-dir DIR] [--config PATH] [--json]
```

输出完整根因裁决、置信度、冲突列表、多源相关性分析、时间线、主/次证据列表、`Userspace Crashes:`（`v0.5.0+`，存在时输出）、`blackbox_tail_summary` 及 `SilentResetSummary`（如适用）。加 `--json` 输出结构化 JSON。

#### 模式 2：离线黑匣子环形文件解析（`--ring`）

可直接解析本机 `/var/lib/hwbox/blackbox.ring`、归档中的 `raw/blackbox_prev_tail.ring` 或集中接收端的 `/var/lib/hwbox/receiver/<host>/blackbox.ring`。全程严格只读（保证文件字节级不可变）：

```bash
# 列出环形文件中记录的所有启动周期（boot_hash、帧数及 UTC 起止时间）
sudo hwbox analyze --ring /var/lib/hwbox/blackbox.ring --list-boots

# 分析上一次启动最后 10 秒统计，并打印最后 20 帧明细
sudo hwbox analyze --ring /var/lib/hwbox/blackbox.ring --prev-boot --tail-sec 10 --dump-frames 20

# 按 64 位十六进制 boot_hash 指定分析某一次启动
sudo hwbox analyze --ring /var/lib/hwbox/blackbox.ring --boot-hash 0x1a2b3c4d5e6f7081 --tail-sec 30 --json
```

| 选项 | 说明 |
| :--- | :--- |
| `--ring <PATH>` | 直接分析二进制 256 字节 `.ring` 文件（不可与位置参数 `<incident_id>` 同时使用）。 |
| `--list-boots` | 按时间倒序（最新在前）枚举环形文件内所有独立启动周期（boot hash、帧数、标记帧及起止 UTC）。 |
| `--prev-boot` | 选中多启动环形文件中的次新启动（非常适合宕机重启后直接回放上次启动临终数据）。 |
| `--boot-hash <HEX>` | 按十六进制启动哈希选中特定启动（支持带或不带 `0x` 前缀）。 |
| `--tail-sec <1..300>` | 尾部统计窗口时长（单位秒，默认 `10`）。 |
| `--dump-frames [N]` | 以表格形式打印选中启动最后 `N` 帧的逐帧遥测（默认 `15`，最大 `120`）。 |
| `--idle-poll` | 对离线 `.ring` 文件显式启用 `idle=poll` 负载波形防误判守卫（需配合 `--ring`）。 |
| `--no-host-cmdline` | 分析本机默认 `<state_dir>/blackbox.ring` 时禁用本机 `/proc/cmdline` `idle=poll` 自动探测（需配合 `--ring`）。 |
| `--json` | 输出结构化 JSON 报告。 |

**输出解读要点**：
- 若当前遥测源未上报某项指标（`presence_mask` 对应位为 `0`），界面一律显示 `-`，绝不伪造 `0`。
- `Throttle Flags` 严格区分 `0x00000000 (none)`（遥测源已上报降频状态且无告警）与 `0x00000000 (not reported by provider)`（`PRESENCE_THROTTLE` 未置位）。
- `Missing Metrics` 会明确列出选中窗口内缺失的各项指标，方便运维一眼识别监控覆盖缺口。
- **本机 `/proc/cmdline` `idle=poll` 自动守卫（`v0.5.0+`）**：当 `--ring` 指向本机默认 `<state_dir>/blackbox.ring` 且未传入 `--idle-poll` 或 `--no-host-cmdline` 时，`hwbox` 会读取本机 `/proc/cmdline` 并在存在 `idle=poll` 时自动应用波形守卫，在 `Load Waveform:` 行附加 `(host /proc/cmdline idle=poll applied)` 标注（JSON 中同步输出 `idle_poll_applied` 与 `host_cmdline_idle_poll_applied`）。分析他机离线 `.ring` 文件时绝不受本机启动参数干扰，除非显式传入 `--idle-poll`。

---

### 5.6 `hwbox collect` — 启动早期取证采集器

```bash
sudo hwbox collect [--config PATH] [--force] [--no-raw-snapshots] [--state-dir DIR]
```

| 选项 | 说明 |
| :--- | :--- |
| `--force` | 即使当前 `/proc/sys/kernel/random/boot_id` 与上次已采集 ID 一致也强制重新采集。同启动 `--force` 会自动保留上一次启动的 `prev_boot_id`，并继续将 `blackbox_prev_tail.ring` 与 `blackbox_tail_summary` 锚定到上一次启动。 |
| `--no-raw-snapshots` | 跳过保存 `incidents/<id>/raw/` 下的 6 份有界原始快照（仍正常写入 `report.json`）。 |
| `--config <PATH>` | 指定配置文件路径（覆盖 `/etc/hwbox/hwbox.toml`）。 |
| `--state-dir <DIR>` | 指定状态目录（覆盖 `/var/lib/hwbox`）。 |
| `--history`、`--include-pre-install`、`--since-boots`、`--since-days`、`--collector-timeout`、`--total-timeout` | *（v0.7.0+）* 可选的装前历史故障取证与超时预算选项，同步写入 `report.json`（详见 [docs/INTEGRATION-CONTRACT-0.7.0.md](docs/INTEGRATION-CONTRACT-0.7.0.md)）。 |

**采集范围**：
- 宿主机信息（主机名、内核版本、架构、Kernel Lockdown 模式、Secure Boot 状态）、SMBIOS DMI、ACPI BERT 与 `data/BERT`（UEFI 2.10 深度 CPER 解码）、`pstore`（`erst-*`、`dmesg-*`、`console-*`、`*.enc.z`）、`kdump`（`/var/crash`）、`wtmp`、`journald -b -1` 与 `-b 0 -k`、`watchdog/bootstatus`、EDAC、PCIe AER、NVMe SMART 与 Error Log + 块设备 `ioerr_cnt`、BMC IPMI Device ID / Chassis Status / Restart Cause / SEL（内置 7 大服务器厂商 OEM PEN 字典与双时钟两态对齐）、芯片组复位状态（AMD FCH / Intel PCH）、上一次启动黑匣子尾部帧，以及 drop-in `baseline_command` 基线快照。
- 最多附带保存 6 份有界原始快照（单事件总预算 `<= 512 KiB`）：
  1. `blackbox_prev_tail.ring`（`<= 600` 帧 / `300 s`）
  2. `prev_boot_journal_tail.log`（`120` 行 / `64 KiB`）
  3. `prev_boot_kernel_err.log`（`100` 行 / `64 KiB`）
  4. `curr_boot_kernel_head.log`（`250` 行 / `64 KiB`）
  5. `wtmp_recent.json`（`10` 条记录 / `32 KiB`）
  6. `hwmon_snapshot.txt`（`32 KiB`）
- 强制执行 FIFO 事件留存配额（默认 `retention_max_incidents = 50`），防止重启风暴打满磁盘。

---

### 5.7 `hwbox doctor` — 宿主机就绪度与数据源验证

```bash
sudo hwbox doctor [--config PATH] [--json] [--state-dir DIR] [--test-providers]
```

| 选项 | 说明 |
| :--- | :--- |
| `--json` | 输出机器可读的 `DoctorReport` JSON。 |
| `--test-providers` | 实际执行 `providers.d/*.toml` 中配置的命令（及 `baseline_command`），逐项校验 root 属主安全信任链、JSON 字段提取数量、超时余量告警与采样节奏提示。 |
| `--config <PATH>` | 指定配置文件路径（覆盖 `/etc/hwbox/hwbox.toml`）。 |
| `--state-dir <DIR>` | 指定状态目录（覆盖 `/var/lib/hwbox`）。 |

- **默认零子进程**：不带 `--test-providers` 时不启动任何外部子进程，安全检查 `/dev/ipmi0`、ACPI `BERT`/`data/BERT`、`pstore`、`kdump`、持久化 `journald`、EDAC、PCIe AER（检测到 APEI/HEST Firmware-First 接管时自动将缺失内核 sysfs AER 降级为 `info`，与 `collect` 共享同一套探测函数）、`watchdog`、`lockdown`、`kernel_cmdline`（`v0.4.1+`：识别 `idle=poll`、`mce=ignore_ce`、`nmi_watchdog=0`、`nosoftlockup`、`noht` 等影响诊断的启动参数并以 `info` 提示）、`systemd_units`（`v0.5.0+`：纯文件系统只读检查，未安装单元时报 `info`，`hwbox-watch.service` 与 `hwbox-collect.service` 均已在 `multi-user.target.wants` 启用时报 `ok`，缺任一项时报 `warn` 并给出精确的 `systemctl enable` 修复命令）、`blackbox_ring`、`remote_udp`（独立执行 `hwbox doctor` 时校验 `0600` 权限及 `>= 16` 字节 PSK 长度，而 `hwbox bundle` 内嵌检查严格仅走元数据，对 `psk_file` 零 `open()`/`read()` 系统调用）以及数据源注册链（其中 `native-linux` 详情附带实时 sysfs 传感器清单 `hwmon_temp=...`、`powercap=...`、`cpufreq=...` 及 `backfill_from_native_linux=enabled|disabled`）。
- **耗时余量与采样节奏检测（`--test-providers`）**：当外部探针耗时达到 `timeout_ms` 的 `>= 55%` 或剩余余量 `< 1500 ms` 时给出 `latency_warning` 与建议 `recommended_timeout_ms`；当单次执行耗时 `>= 1400 ms` 时给出 `cadence_note` 提示。

---

### 5.8 `hwbox events` — 跨事件硬件告警检索

```bash
sudo hwbox events [--subsystem NAME] [--severity LEVEL] [--limit N] [--state-dir DIR] [--config PATH]
```

扫描历史事件目录并按条件过滤标准化硬件事件：
- `--subsystem NAME`：`cpu_mca`、`memory_edac`、`pcie_aer`、`storage_nvme`、`storage_block`、`bmc_ipmi`、`acpi_cper`、`kernel_crash`、`watchdog`、`chipset_reset`、`thermal_power`、`os_shutdown`。
- `--severity LEVEL`：`info`、`warning`、`error`、`fatal`。
- `--limit N`：限制最大输出条数。

示例：

```bash
sudo hwbox events --subsystem memory_edac --severity error --limit 20
```

---

### 5.9 `hwbox api` — 稳定单行 JSON 自动化接口

```bash
sudo hwbox api <version|status|diagnostics|grab|latest|list|report> --api <V> [OPTIONS]
```

专为监控 Agent、编排脚本与集群巡检平台设计（完整契约见 [docs/API.md](docs/API.md)、[docs/INTEGRATION-CONTRACT-0.8.0.md](docs/INTEGRATION-CONTRACT-0.8.0.md)、[schemas/hwbox-api-v1.schema.json](schemas/hwbox-api-v1.schema.json) 与 [schemas/diagnostics-v1.schema.json](schemas/diagnostics-v1.schema.json)）：
- **全路径零 stderr**：包括非法参数、错误标志、未知事件 ID 或不支持的 API 版本在内，绝不向标准错误输出任何字节。
- **单行 JSON 信封**：标准输出恒为单行 JSON，包含 `"ok"`、`"api"`、`"action"`、`"request_id"`、`"data"` / `"error"`。

| Action | 必需/可选参数 | 返回内容 |
| :--- | :--- | :--- |
| `version` | `--api <V>`（接受任意正整数） | 支持的 API 版本列表（`{"api_versions":[1]}`）。 |
| `status` | `--api 1` | `state_dir`、`incident_count`、`latest_incident_id`、`ring_exists`、`ring_valid_frames`、`last_seq`、`last_frame_age_s`、`active_provider_kind`、`provider_state`（`v0.4.1+`：解析数据源时自动跳过末尾标记帧），以及可选 `latest_attribution`（`v0.4.0+`，无值时省略）。 |
| `diagnostics` *（v0.7.0+ / v0.8.0+）* | `--api 1 [--history\|--include-pre-install] [--since-boots <1..50>] [--since-days <1..365>] [--since-utc <TS>] [--until-utc <TS>] [--collectors <LIST>] [--since-baseline <FILE>] [--collector-timeout <DUR>] [--total-timeout <DUR>]` | 只读 `DiagnosticsSummaryV1`（`diagnostics-v1`）：精确 `host_resources`（`/proc/meminfo` + `statvfs`）、18 项采集器 6 态健康映射、`boot_history`、可选 `baseline_delta` 与去重 6 类 / 4 域 `fault_timeline`。即便个别采集器降级（`partial_degraded: true`），仍恒定返回退出码 **`0`**（`ok: true`）。 |
| `grab` *（v0.8.0+ / v0.9.0+ / v0.9.1+）* | `--api 1 [--format tar.gz\|tgz\|zip] [--lang zh\|en] [--redact-net] [--max-archive-bytes <SIZE>] [--neutral-root <NAME>] [--collectors <LIST>] [--context-json <PATH\|JSON>] [--correlation-id <ID>] [-o <PATH>] [--last <0..10>] [--no-full-ring] [--no-collect] [--redact\|--raw-id]` | 机器可读支持包采集接口（`mode: "rw"`，零 stderr），返回 `ApiGrabSummaryData`（`output_path`、`archive_root`、可选 `archive_format`、`size_bytes`、`sha256`、`truncation_report` 与采集器健康摘要）。 |
| `latest` | `--api 1` | 最新一条事件的摘要与根因裁决。 |
| `list` | `--api 1 [--limit N]` | 按时间倒序（最新在前）的事件 ID 列表。 |
| `report` | `--api 1 --incident <ID\|latest>` | 完整的已落盘 `IncidentReport` JSON。 |

通用可选参数：`--request-id <ID>`、`--state-dir <DIR>`、`--config <PATH>`（`--history`/`--since-boots`/`--since-days`/`--collector-timeout`/`--total-timeout` 同样适用于 `check`、`collect`、`triage` 与 `grab`）。

```bash
# 推荐的快速零子进程基线探测（退出码 0）
sudo hwbox api diagnostics --api 1 --collector-timeout 5 --total-timeout 15

# 全量装前历史故障取证（局部降级仍保证退出码 0）
sudo hwbox api diagnostics --api 1 --history --since-boots 5 --since-days 30 --collector-timeout 5 --total-timeout 20

sudo hwbox api status --api 1 --request-id req-001
sudo hwbox api latest --api 1
sudo hwbox api list --api 1 --limit 10
sudo hwbox api report --api 1 --incident latest
```

---

### 5.10 `hwbox watch` — 持续遥测黑匣子守护进程

```bash
sudo hwbox watch [--config PATH] [--once] [--state-dir DIR]
```

通常由 `hwbox-watch.service` 托管运行，传入 `--once` 可执行单周期采样调试：
- 启动时写入 `MARKER_WATCH_START` 帧，按 `watch_interval_ms`（默认 `1000 ms`）通过 5 级数据源级联采样，写入 IEEE 802.3 CRC-32（`0xEDB88320`）保护的 256 字节帧至 `<state_dir>/blackbox.ring`，并按需向 `[remote_udp].targets` 发送 364 字节 HMAC-SHA256 镜像包。
- 持续监视 `/dev/kmsg`、EDAC 增量、PCIe AER 增量、过热降频、BMC SEL 水位（每 60 秒）及 NVMe 健康（每 5 分钟，或在发生 NVMe/同 BDF 故障时立即触发）。一旦捕获严重硬件故障，立即写入 `FRAME_TYPE_FAULT_PULSE`（`MARKER_RUNTIME_FAULT`）帧并冻结生成不可变的 `RuntimeFault` 事件报告。
- 收到退出信号（`SIGTERM`/`SIGINT`）时自动区分服务重启（`MARKER_SERVICE_STOP`）与主机关机/重启（`MARKER_SHUTDOWN_SIGNAL`）并干净落盘。

---

### 5.11 `hwbox receiver` — 多主机认证远程 UDP 接收端

```bash
sudo hwbox receiver [OPTIONS]
```

| 选项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--bind <ADDR:PORT>` | `127.0.0.1:51400` | 监听的本地 IP 与 UDP 端口。 |
| `--data-dir <DIR>`、`--out <DIR>` | `/var/lib/hwbox/receiver` | 分主机环形文件存储根目录（`<data-dir>/<hostname>/blackbox.ring`）。 |
| `--psk-file <PATH>` | *(无)* | 用于 HMAC-SHA256 验签的预共享密钥路径（`chmod 600`，`>= 16` 字节）。 |
| `--require-auth` | `false` | 强制拒绝未认证包及旧版无签名 `HWBX` 包（绑定非回环地址时强烈建议开启）。 |
| `--ring-size-mib <1..64>` | `4` | 每个远端主机分配的固定环形缓冲区大小（`1`–`64 MiB`）。 |
| `--max-hosts <N>` | `256` | 允许追踪的最大远端主机数（在分配内存与磁盘前强制校验）。 |
| `--rate-limit-pps <N>` | `20` | 单主机令牌桶限速（每秒包数）。 |
| `--max-packets <N>` | *(不限)* | 收到 `N` 个有效包后干净退出（便于验证测试）。 |
| `--timeout-ms <MS>` | *(不限)* | 运行 `MS` 毫秒后干净退出（便于冒烟测试）。 |
| `--config <PATH>` | *(无)* | 可选配置文件路径（未显式指定 `--config <PATH>` 时默认采用 `4 MiB` 环形缓冲大小）。 |

---

## 6. 遥测数据源与自定义 `exec-json` 接入指南

`hwbox watch` 通过 **5 级优先级级联**自动发现当前节点最丰富的遥测来源，并在高优先级源超时或失效时平滑降级（默认 `ingest_stale_timeout_ms = 3000`）：

| 优先级 | 数据源类型 | 传输方式 / 来源 | 说明 |
| :---: | :--- | :--- | :--- |
| **1** | `PROVIDER_INGEST` | Unix `SOCK_DGRAM`（`/run/hwbox/ingest.sock`） | 外部常驻监控程序直接推送零拷贝 256 字节二进制 `IngestFrameV1`（通道 B）。超过 `ingest_stale_timeout_ms` 无新帧时自动降级。 |
| **2** | `PROVIDER_EXEC_JSON` | `/etc/hwbox/providers.d/*.toml` 与 `/usr/lib/hwbox/providers.d/*.toml` | 受信任的 root 属主 CLI 探针输出 JSON（通道 A），按 `priority` 升序排列（数值越小优先级越高）。 |
| **3** | `PROVIDER_TURBOSTAT` | 常驻 `turbostat --Summary --quiet` | 当 `PATH` 中存在 `turbostat` 且 `enable_turbostat = true` 时自动启用。 |
| **4** | `PROVIDER_SENSORS` | `sensors -j` | `enable_sensors = true` 时作为非覆盖补充层，补全缺失的 CPU/DIMM/VRM 温度。 |
| **5** | `PROVIDER_NATIVE` | 纯 Rust 读取 `/sys/class/hwmon`（`k10temp`/`coretemp`）、`thermal_zone*` CPU 回退、`powercap`、`cpufreq`、`/proc/stat`、`/proc/meminfo` | 零外部依赖的保底数据源与字段级非覆盖补全来源（`v0.5.0+`）。 |

### 字段级 Native Linux 遥测自动补全（`v0.5.0+`）

当高优先级主遥测源（`PROVIDER_INGEST`、`PROVIDER_EXEC_JSON` 或 `PROVIDER_TURBOSTAT`）成功返回但缺少部分通道指标（对应 `presence_mask` 位为 `0`）时，`hwbox watch` 会自动调用纯 Rust `native_linux`（`hwmon` `k10temp`/`coretemp`、`sys/class/thermal/thermal_zone*` CPU 温度回退、`intel-rapl`、`cpufreq`、`/proc/stat`、`/proc/meminfo`）仅补全缺失字段：

```toml
# /etc/hwbox/hwbox.toml（默认值：true；省略 [telemetry] 段即保持开启）
[telemetry]
backfill_from_native_linux = true
```

- **严格非覆盖保证**：绝不覆写主遥测源已上报的任何字段；若主源已填充 `core_mhz_avg` 或 `core_mhz_max` 之一，`native_linux` 将跳过 `cpufreq` 采样，防止覆盖主源频率。
- **保留主源身份与 `SIGTERM` 零污染**：帧上的 `provider_kind` 与 `provider_state` 始终保持主源原值（绝不伪造 `fallback`），并在收到退出信号时立即跳过补全。
- **按需关闭与可观测性**：配置 `backfill_from_native_linux = false` 可在 1–3 级主源成功时彻底关闭原生补全；运行 `sudo hwbox doctor` 可直接查看 `native-linux` 的实时 sysfs 传感器清单与当前补全开关状态。

### 即抄即用的 Drop-in 配置示例（`/etc/hwbox/providers.d/10-monitor.toml`）

如果你已有可输出 JSON 快照的硬件监控 CLI 工具（例如 `/usr/local/bin/hw-probe`），无需修改任何代码，只需创建 `/etc/hwbox/providers.d/10-monitor.toml` 即可无缝接入（另见模板 [deploy/providers.d.example/90-custom-json.toml.example](deploy/providers.d.example/90-custom-json.toml.example)）：

```toml
# /etc/hwbox/providers.d/10-monitor.toml
name = "hw-probe"
priority = 10
enabled = true
command = ["/usr/local/bin/hw-probe", "--json"]
baseline_command = ["/usr/local/bin/hw-probe", "--info-json"]

# 默认 timeout_ms 为 4000 ms（baseline_command 内置 5000 ms 最低保护下限）。
# 若多路或经由 BMC 的探针在满载下超过 2000 ms，请按 doctor 建议适当调大。
timeout_ms = 4000
require_root_owned = true
ok_pointer = "/ok"

[map]
# 功耗（W -> mW）
pkg_power_w = ["sum:/data/sockets/*/pkg_power_w", "/metrics/cpu/package_power_w"]
dram_power_w = ["sum:/data/sockets/*/dram_power_w", "/metrics/memory/dram_power_w"]
psu_input_w = ["sum:/data/psus/*/input_power_w", "/metrics/psu/input_power_w"]
ppt_limit_w = ["sum:/data/sockets/*/ppt_limit_w", "/metrics/cpu/ppt_limit_w"]

# 温度（°C -> mC）
cpu_temp_max_c = ["max:/data/sockets/*/temp_c", "/metrics/cpu/max_temp_c"]
tjmax_c = ["min:/data/sockets/*/tjmax_c", "/metrics/cpu/tjmax_c"]
dimm_temp_max_c = ["max:/data/dimms/*/temp_c", "/metrics/memory/max_temp_c"]
vrm_temp_max_c = ["max:/data/vrms/*/temp_c", "/metrics/vrm/max_temp_c"]

# 频率（MHz / MT/s）
core_mhz_avg = ["avg:/data/sockets/*/core_mhz_avg", "/metrics/cpu/core_mhz_avg"]
core_mhz_max = ["max:/data/sockets/*/core_mhz_max", "/metrics/cpu/core_mhz_max"]
uncore_mhz = ["max:/data/sockets/*/uncore_mhz", "/metrics/cpu/uncore_mhz"]
mem_mts = ["max:/data/memory/speed_mts", "/metrics/memory/speed_mts"]

# 电压（V -> mV；若 vcore_v 为空，可选配置 vcore_mv 直接接收毫伏值）
vcore_v = ["max:/data/sockets/*/vcore/*/v", "max:/data/sockets/*/vid_v"]
# vcore_mv = ["max:/data/sockets/*/vcore_mv", "/metrics/cpu/vcore_mv"]

# 利用率（0..100 % -> 0..10000 bp）
cpu_busy_pct = ["avg:/data/sockets/*/busy_pct", "/metrics/cpu/busy_pct"]
mem_used_pct = "/metrics/memory/used_pct"

# 降频与硬件告警位（任意一项成功解析即置位 PRESENCE_THROTTLE）
prochot_bool = ["any_true:/data/sockets/*/prochot", "/metrics/cpu/prochot_active"]
throttle_text = "/metrics/cpu/throttle_status"
throttle_bool = ["any_eq:throttling:/data/sockets/*/thermal_state", "any_true:/data/sockets/*/throttling"]
power_limit_bool = ["any_true:/data/sockets/*/power_limited", "/metrics/cpu/power_limit_active"]
psu_arrangement_kind = ["/data/psu/arrangement_kind", "/metrics/psu/redundancy_state"]
vrm_alert_bool = ["any_true:/data/vrms/*/alert", "/metrics/vrm/alert_active"]
fan_fault_bool = ["any_true:/data/fans/*/fault", "/metrics/fans/fault_active"]

# 可选超频/降压姿态元数据（v0.4.0+；持久化至 provider_oc_baseline.json 旁路文件，
# 绝不修改已冻结的 256 字节 IngestFrameV1 线格式；上方 ppt_limit_w 亦自动复用）
# oc_active = ["/metrics/oc/active", "/data/oc/active"]                         # bool
# vcore_offset_mv = ["/metrics/oc/vcore_offset_mv", "/data/oc/vcore_offset_mv"] # mV（-1000..=1000，负值表示降压）
# co_profile = ["/metrics/oc/co_profile", "/data/oc/co_profile"]                # 字符串（<= 64 字节 UTF-8）
# bclk_mhz = ["/metrics/oc/bclk_mhz", "/data/oc/bclk_mhz"]                      # MHz（80.0..=150.0）
# fclk_mhz = ["/metrics/oc/fclk_mhz", "/data/oc/fclk_mhz"]                      # MHz（400..=4000）
```

### 可执行文件安全信任规则（`require_root_owned = true`）

由于 `hwbox-watch.service` 以 `root` 身份运行，`require_root_owned = true`（默认开启）会在每次执行前严格校验 `command[0]`（以及可选的 `baseline_command[0]`）：
1. 必须是**绝对路径**（例如 `/usr/local/bin/hw-probe`）。
2. **禁止**符号链接（`lstat` 必须为常规文件）。
3. 属主必须为 **`root:root`**（`uid == 0`）。
4. 权限必须**禁止同组写入与全局写入**（`(mode & 0o022) == 0`，如 `chmod 0755`）。

```bash
sudo chown root:root /usr/local/bin/hw-probe
sudo chmod 0755 /usr/local/bin/hw-probe
```

### `[map]` 表达式语法与物理量映射表

每个 `[map]` 键均支持单个表达式字符串或按优先级顺序回退的字符串列表（`["expr1", "expr2"]`）。支持的表达式前缀如下：
- `/a/b/c` — 标准 RFC 6901 JSON Pointer 直接取值。
- `sum:/path/*/field`、`max:/path/*/field`、`min:/path/*/field`、`avg:/path/*/field` — 对匹配到的有限数值做聚合计算（支持多层嵌套 `*` 通配符，上限 4,096 个访问节点）。
- `any_true:/path/*/flag` — 匹配到的布尔值中任意一个为 `true` 则返回真。
- `any_eq:<lit>:/path/*/state` — 对匹配到的字符串执行大小写不敏感的等值比对。

路径不存在或值为 `null` 时干净返回 `None` 并保持对应 `presence_mask` 位为 `0`，绝不伪造 `0`。

| 分类 | `[map]` 键名 | 环形帧存储单位 / 行为 |
| :--- | :--- | :--- |
| **功耗** | `pkg_power_w`、`dram_power_w`、`psu_input_w`、`ppt_limit_w` | 瓦（W）-> 毫瓦（`mW`） |
| **温度** | `cpu_temp_max_c`、`tjmax_c`、`dimm_temp_max_c`、`vrm_temp_max_c` | 摄氏度（°C）-> 毫摄氏度（`mC`） |
| **频率** | `core_mhz_avg`、`core_mhz_max`、`uncore_mhz`、`mem_mts` | `MHz` / `MT/s` |
| **电压** | `vcore_v`、`vcore_mv` | 伏（V）-> `mV`（或直接 `mV` 回退） |
| **利用率** | `cpu_busy_pct`、`mem_used_pct` | `0..100 %` -> `0..10000 bp` |
| **降频与告警** | `prochot_bool`、`throttle_text`、`throttle_bool`、`power_limit_bool`、`psu_arrangement_kind`、`vrm_alert_bool`、`fan_fault_bool` | 写入 `throttle_flags` 位掩码并置位 `PRESENCE_THROTTLE` |
| **超频元数据 *(可选，v0.4.0+)*** | `oc_active`、`vcore_offset_mv`（`-1000..=1000` mV）、`co_profile`（`<= 64 B`）、`bclk_mhz`（`80.0..=150.0` MHz）、`fclk_mhz`（`400..=4000` MHz）、`ppt_limit_w`（`10.0..=3000.0` W） | 跨启动落盘至 `<state_dir>/provider_oc_baseline.json`（`<= 16 KiB`、最多保留 4 次启动、权限 `0644`）；**256 字节 `IngestFrameV1` ABI 保持 100% 冻结不变** |

- **跨启动超频姿态旁路文件（`provider_oc_baseline.json`）**：每当 `hwbox watch` 从启动期 `baseline_command` 或实时 `exec-json` 采样中提取到上述 6 项可选超频元数据之一时，会以当前 `boot_id_hash` 为键原子写入 `<state_dir>/provider_oc_baseline.json`（上限 `<= 16 KiB`，最多保留 4 次启动，读写均拒绝符号链接）。下次开机 `hwbox collect` 会按上一次启动的 `boot_id_hash` 读取该记录，送入 `oc_posture` 与故障归因引擎。缺失或越界字段会干净返回 `None` 而绝不影响正常遥测采集；运行 `hwbox doctor --test-providers` 亦可直接查看提取出的 `oc_meta` 字段。

### 在线实测验证与超时调优

新增或修改 drop-in 后，务必先执行 `hwbox doctor --test-providers` 实测再重启 `hwbox-watch.service`：

```bash
sudo hwbox doctor --test-providers
sudo systemctl restart hwbox-watch.service
```

检查输出中的 `elapsed_ms`、`fields_populated` 以及是否存在 `latency_warning` / `cadence_note`。默认的 `timeout_ms = 4000` 已为多路或经由 BMC 的探针预留了充裕余量；若 `doctor --test-providers` 提示建议值，按建议调高 `timeout_ms` 即可。

### 通道 B：高频 Unix 数据报零子进程直推（`/run/hwbox/ingest.sock`）

如需亚秒级或零子进程开销地由常驻 C / Rust 监控程序直接推送二进制 256 字节帧，请接入 `hwbox-ingest-v1` 协议：
- 协议规范：[docs/PROVIDER-PROTOCOL.md](docs/PROVIDER-PROTOCOL.md)
- C ABI 头文件：[schemas/ingest-v1.h](schemas/ingest-v1.h)
- 参考客户端示例：[examples/ingest_client_c.c](examples/ingest_client_c.c) 与 [examples/ingest_client_rust.rs](examples/ingest_client_rust.rs)

---

## 7. 远程 UDP 镜像与集中接收端（`hwbox-receiver.service`）

当服务器发生瞬间掉电（例如 PSU 过流保护 OCP 跳闸或 VRM 保护动作）时，本地磁盘最后 1–2 秒的写入缓冲往往来不及落盘。启用远程 UDP 镜像后，每个 256 字节帧会被封装为 364 字节、带 HMAC-SHA256 认证的报文（`hwbox-udp-v1`，见 [schemas/udp-v1.h](schemas/udp-v1.h)）实时发往集中接收节点。

> 下文示例 IP 均使用 **RFC 5737** 文档保留地址（`192.0.2.10`），实际部署时请替换为你的带内管理网接收机 IP。

### 第一步：生成并安全分发 `0600` 预共享密钥（PSK）

在集中接收节点生成至少 16 字节的随机密钥（推荐 32 字节随机值 / 64 位十六进制字符），并安全分发到各被监控节点：

```bash
# 在集中接收机（192.0.2.10）上执行
sudo install -d -m 0755 /etc/hwbox
sudo sh -c 'umask 077 && openssl rand -hex 32 > /etc/hwbox/remote_udp.psk'
sudo chown root:root /etc/hwbox/remote_udp.psk
sudo chmod 0600 /etc/hwbox/remote_udp.psk
```

将 `/etc/hwbox/remote_udp.psk` 复制到每台被监控节点，并保持相同的属主（`root:root`）与权限（`chmod 0600`）。

### 第二步：配置并启用集中接收服务（`hwbox-receiver.service`）

`hwbox-receiver.service` 安装后默认**禁用**且仅监听 `127.0.0.1:51400`。通过 systemd drop-in 覆盖以绑定管理网地址并强制开启 `--psk-file` 与 `--require-auth`：

```bash
sudo systemctl edit hwbox-receiver.service
```

写入如下配置片段：

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/hwbox receiver --bind 192.0.2.10:51400 --data-dir /var/lib/hwbox/receiver --psk-file /etc/hwbox/remote_udp.psk --require-auth
```

仅对管理网段放行 UDP `51400` 端口并启动接收服务：

```bash
# 防火墙放行示例（EL8/9/10 firewalld）
sudo firewall-cmd --permanent --add-port=51400/udp
sudo firewall-cmd --reload

# 重载并启动接收服务
sudo systemctl daemon-reload
sudo systemctl enable --now hwbox-receiver.service
systemctl status hwbox-receiver.service
```

### 第三步：在被监控节点开启 `[remote_udp]`

编辑各被监控节点（例如 `node-01`）的 `/etc/hwbox/hwbox.toml`：

```toml
[remote_udp]
enabled = true
targets = ["192.0.2.10:51400"]
psk_file = "/etc/hwbox/remote_udp.psk"
hostname_override = "node-01"
send_every_n_frames = 1
```

重启 `hwbox-watch.service` 并通过 `hwbox doctor` 确认零告警：

```bash
sudo systemctl restart hwbox-watch.service
sudo hwbox doctor
```

### 第四步：离线回放远端节点的临终黑匣子

每个发送节点在接收机上都拥有独立的预分配环形文件 `/var/lib/hwbox/receiver/<hostname>/blackbox.ring`。即便 `node-01` 发生永久性硬件损坏再也无法开机，依然可以在接收机上直接回放它宕机前最后几秒的数据：

```bash
sudo hwbox analyze --ring /var/lib/hwbox/receiver/node-01/blackbox.ring --list-boots
sudo hwbox analyze --ring /var/lib/hwbox/receiver/node-01/blackbox.ring --tail-sec 15 --dump-frames 20
```

---

## 8. 故障排查与常见问题

### `hwbox doctor --test-providers` 提示 `tight timeout headroom` 或 `cadence_note`

**现象**：执行 `hwbox doctor --test-providers` 时出现延迟告警，提示探针耗时已占 `timeout_ms` 的 `>= 55%`（或剩余余量 `< 1500 ms`），或因耗时 `>= 1400 ms` 给出采样节奏提示。

**原因与处理**：
- 在满载 CPU 或繁忙 BMC 压力下，探针执行耗时可能翻倍。请将 `/etc/hwbox/providers.d/<name>.toml` 中的 `timeout_ms` 调高至不低于 `doctor` 给出的 `recommended_timeout_ms`（默认 `4000 ms`，较慢的 IPMI 探针通常建议设 `6000`–`8000 ms`）。
- 若探针常态耗时持续 `> 1400 ms`，可精简探针采集参数，或改用通道 B（`/run/hwbox/ingest.sock`）由常驻守护进程异步推送。

### `pcie_aer` 与 `edac_sysfs` 显示 `APEI/HEST firmware-first`

**现象**：`hwbox doctor` 将 `pcie_aer` 报告为 `info` 并提及 APEI/HEST Firmware-First，或 `hwbox api diagnostics` 将 `edac_sysfs` / `pcie_aer_sysfs` 报告为 `disabled`（`HardwareHealthSummary.ecc = firmware_first`）。

**原因与处理**：这是企业级服务器上的**完全正常现象**。当 BIOS/UEFI 以 ACPI HEST Firmware-First 模式接管 PCIe AER 与内存 ECC 上报时，内核不会填充 sysfs `aer_dev_*` 或 `edac/mc*` 计数器，而是由固件将硬件错误写入 ACPI BERT/GHES CPER 表、`rasdaemon` 与 BMC SEL——这些数据源均已被 `hwbox` 原生解码（`disabled` 绝不会把健康节点标记为 `partial_degraded`）。除非你明确希望切换为 OS 原生接管（参见 [docs/BIOS-GUIDE.md](docs/BIOS-GUIDE.md)），否则无需任何修改。

### 报告或 `triage` 中出现 `bmc_sel_dual_clock_detected`

**现象**：`report.json` 中 `bmc_clock.dual_clock_detected = true`，或 `triage` 提示已触发 BMC SEL 双时钟对齐。

**原因与处理**：你的 BMC 内部 RTC 在部分 SEL 记录期间与主机 UTC 存在显著偏差（`|delta_s| >= 1800 s`，常见于 BMC 冷启时未同步时间、随后通过 NTP 校时，或反之）。`hwbox` 已自动使用确定性两态动态规划保持 SEL 记录严格单调有序且不产生未来时间戳。建议在 BMC 中配置 NTP 或主机时间同步以根除后续时钟漂移。

### 输出显示 `Throttle Flags: 0x00000000 (not reported by provider)`

**现象**：`hwbox analyze` 或 `hwbox triage` 显示 `Throttle Flags: 0x00000000 (not reported by provider)`，而不是 `(none)`。

**原因与处理**：说明当前生效的遥测源未上报任何降频/硬件告警字段（`PRESENCE_THROTTLE` 位为 `0`）。`hwbox` 坚持绝不伪造"未降频"假象。如需采集降频状态，请安装/启用 `turbostat`，或在 `exec-json` 配置中至少映射一项降频/告警键（`prochot_bool`、`throttle_bool`、`throttle_text`、`power_limit_bool`、`vrm_alert_bool`、`fan_fault_bool`），或在通道 B 客户端中置位 `PRESENCE_THROTTLE`。

### 提示 `/dev/ipmi0 not found` 与 `ipmi_si` 带外排查提示

**现象**：`hwbox doctor` 报 `/dev/ipmi0 not found` 警告，或 `hwbox triage` 打印 IPMI/带外排查提示。

**原因与处理**：
- 对于带板载 BMC 的物理服务器，请加载 `ipmi_si` 与 `ipmi_devintf` 内核模块：
  ```bash
  sudo modprobe ipmi_si ipmi_devintf
  ls -l /dev/ipmi0
  ```
- 如需开机自动加载，可将其写入 `/etc/modules-load.d/ipmi.conf`。
- 对于无 BMC 的工作站或虚拟机，该提示无害——`hwbox` 仍会完整采集 ACPI BERT、pstore、EDAC、PCIe AER、NVMe、芯片组复位、watchdog、journald、wtmp 与黑匣子环形数据。

### SELinux 与 CentOS 7.9（EL7）注意事项

- **SELinux**：`hwbox` 严格遵循 FHS 标准路径（`/usr/bin/hwbox`、`/etc/hwbox`、`/var/lib/hwbox`、`/run/hwbox`）且仅对 sysfs/procfs/设备节点执行只读操作，Rocky Linux 8/9/10 默认 `targeted` 策略下开箱即用。若你将自定义 drop-in 可执行文件放在 `/usr/local/bin` 或 `/usr/bin` 之外的目录，请确保其具备 `bin_t` 上下文（例如 `chcon -t bin_t /path/to/probe` 或使用 `semanage fcontext` + `restorecon`）。
- **CentOS 7.9（EL7）**：发布 RPM 使用兼容 EL7 的 `w2.xzdio` 载荷压缩格式（`AutoReqProv: no`，零 `rpmlib(PayloadIsZstd)` / `rpmlib(LargeFiles)` 依赖），内置全静态链接 musl 二进制，不依赖新版 `glibc`。`v0.5.0+` 全部三个主 systemd 单元严格仅使用 `systemd 219` 通用指令（`ProtectSystem=full`，零 `MemoryMax`/`StateDirectory` 解析告警），安装脚本自动将 `*.el7.conf`（`MemoryLimit=64M/128M`）部署为 `10-hwbox-hardening.conf`，并在全新安装时自动应用 `85-hwbox.preset`。注意低于 Linux `5.10` 的旧内核可能仅暴露 `/sys/firmware/acpi/tables/BERT` 而缺少 `/sys/firmware/acpi/tables/data/BERT`，`hwbox` 会安全标记为 `bert_data_unavailable_old_kernel` 而绝不触碰 `/dev/mem`。EL7 `3.10` `IP:`/`RIP:` Oops 符号解析已原生支持，在缺少 RAPL 功耗遥测时自动记录 `OcPosture.power_baseline_observed = false`（`partial_baseline_no_power_telemetry`）以平滑降权部分默频归因。

---

## 9. 开发测试与许可证

### 本地验证与测试套件

```bash
# 格式检查、Clippy（零警告策略）与全工作区单元测试 + 端到端集成测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked

# 净室合规、unsafe 边界、依赖黑名单、打包/CI、双语 README 与纯 LF 门禁
python3 tests/audit_cleanroom.py

# JSON Schema 与 C 头文件 ABI 结构一致性门禁
python3 tests/validate_schemas.py
```

### 技术文档与 Schema 参考

- [docs/INTEGRATION-CONTRACT-0.8.0.md](docs/INTEGRATION-CONTRACT-0.8.0.md) — `hwbox v0.8.0+` 下游节点集成契约（`api diagnostics`、`api grab`、18 采集器、体积预算、中立根与基线差分）
- [docs/INTEGRATION-CONTRACT-0.7.0.md](docs/INTEGRATION-CONTRACT-0.7.0.md) — `hwbox v0.7.0` 基线节点集成契约（17 采集器、`--history`、超时与降级语义及 EL7 说明）
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 内部 Crate 架构、环形缓冲格式、纯 Rust SQLite 3 + WAL 解析器、关联规则与 P0–P4 分类器设计
- [docs/BIOS-GUIDE.md](docs/BIOS-GUIDE.md) — 服务器 BIOS/UEFI RAS、WHEA/APEI BERT、pstore、watchdog、BMC SEL 与可选 `--history` 宿主机就绪配置指南
- [docs/API.md](docs/API.md) — 自动化 CLI API v1 协议规范与错误码定义
- [docs/PROVIDER-PROTOCOL.md](docs/PROVIDER-PROTOCOL.md) — 通道 A（`exec-json`）与通道 B（`hwbox-ingest-v1` Unix 数据报）协议参考
- [schemas/diagnostics-v1.schema.json](schemas/diagnostics-v1.schema.json)、[schemas/live-report-v1.schema.json](schemas/live-report-v1.schema.json)、[schemas/report-v1.schema.json](schemas/report-v1.schema.json)、[schemas/event-v1.schema.json](schemas/event-v1.schema.json)、[schemas/hwbox-api-v1.schema.json](schemas/hwbox-api-v1.schema.json)、[schemas/grab-manifest-v1.schema.json](schemas/grab-manifest-v1.schema.json)、[schemas/check-report-v1.schema.json](schemas/check-report-v1.schema.json) — Draft-07 JSON Schema 定义
- [schemas/ingest-v1.h](schemas/ingest-v1.h)、[schemas/udp-v1.h](schemas/udp-v1.h) — C ABI 线协议头文件
- [CHANGELOG.md](CHANGELOG.md) — 完整版本变更日志

### 许可证

本项目基于 [Apache License, Version 2.0](LICENSE) 开源发布。
