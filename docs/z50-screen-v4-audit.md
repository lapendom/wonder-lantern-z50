# Z50 C 2.60 History v4 刷机前专项审计

日期：2026-12-25  
状态：离线审计与修复完成，未写卡、未刷机，`flash_approved=false`。

## 一、审计发现的真实缺陷（均来自 `Z_50_0260.bin` 静态实证）

### 1. 硬编码 TCB / 栈地址范围完全错误（致命功能缺陷，100% 必现 `+D0000`）

核查 `0x100202F4` → `0x10035774` → `0xC190004C`/`0xC1900050`、`0x10039F84..0x1003A034`、`0x10034000..0x1003402C` 拷贝表、`0x1002BD38..0x1002BD8C` 异常栈与 `0x10552080` 内核 `SYSCONF` 文本：

| 区域 | 实证地址范围 | 来源 |
|---|---|---|
| `.data` | `0xC1800000..0xC1901A00` | 拷贝自 `0x11D0D614` (`0x101A00` B) |
| CPU 异常/IRQ/SVC/FIQ/ABT/UND 栈 | `0xC29B8000..0xC29E0000` | `0x1002BD38..0x1002BD8C` |
| `.data2` | `0xC29E0000..0xC29E0E4C` | 拷贝自 `0x11E0F040` (`0x000E4C` B) |
| **真实内核堆** | **`0xC29F0000..0xC9200000`** | `0x1002038C..0x10020390` → `0xC190004C`/`0xC1900050`；`TRealMemEnd=0xFFFFFFFF` 钳位至 `0xC9200000` |

- `TMaxTskId = 512`（`TSysStkSz = 2048`），`*(0xC18FFF98)`（TCB 表，`512 * 0xD8 = 0x1B000` B）于 `0x100344A8` 通过 `0x1003A588` 从 `0xC29793AC`（同一内核堆 `0xC29F0000..0xC9200000`）分配。
- 任务栈（`TCB+0xB8`）由 `0x1003A360` → `0x1003A168` 从同一内核堆分配。
- **History v3** 硬编码 `0xC1902000..0xC29DFF28` 与 `0xC1902800..0xC29E0000`；在真机上必然把合法 TCB 与栈全部判无效，恒显示 `+D0000`。

### 2. 跨核一致性与 MMU / SMP 证据

核查 `0x1002BCDC..0x1002BD1C`、`0x10030000` 一级页表、`0x10552080` 与 `0x100522E0`/`0x1005232C`：

- `TSysPrNum = 2`、`TKerPrNum = 2`（双核 Cortex-A9 SMP）。
- `ACTLR.SMP = 1`（`0x1002BCE0: orr r0, r0, #0x40`），`SCTLR.{M,C,I} = 1`、`TRE = 0`（无 `PRRR`/`NMRR` 改写）。
- `0xC1800000..0xC9200000` 页表项：`TEX=4, C=0, B=1, S=1, AP=1, XN=0`（Normal、Outer Non-cacheable、Inner WB-WA、Shareable）。SCU 维护 L1 一致性，`dmb ish` 足以保证双核顺序（原厂自旋锁使用 `ldrex`/`strex` + `dmb sy`）。
- **History v3 缺陷**：`publish` 仅在写 `[r1,#4]` 前有 `dmb ish`，写后缺失 `dmb ish`；`blocked:` 路径清 `[r1,#4]` 与置 `[r1]=0x8000` 间无 `dmb ish`。

### 3. 任务销毁与槽位复用竞态

核查 `task_delete_A (0x1003C1CC)`（由 `0x1005024C` 调度器路径调用）、`task_delete_B (0x1003C340)` 与 `task_exit (0x1003C8E8..0x1003C96C)`：

1. **先**调用 `stack_free (0x1003A3F8)`（仅持堆内锁 `0xC1900064`，修改 `[stack_base-8]`/`[stack_base-4]` 与空闲链表，**不**解除页映射）；
2. 再清资源表（`0x100507B8`）并把 TCB 挂回空闲链表 `0xC18FFFA8`；
3. **最后**才清 `TCB+0x2B = 0`；`TCB+0x08/0x0C/0x10/0x14/0x20/0xB8` 均不清零。
- **History v3 缺陷**：无锁读取 `[TCB+0xB8 - 4]` 在步骤 1 与步骤 3 之间存在真实 UAF/ABA 竞态窗口，且读取后未复查 `TCB+0x2B`/`0x0C`/`0x10`/`0x14`/`0x20`。
- **关键核验**：
  - 全描述符表 `119` 个任务均运行在 **ring 0**（`attr` 位 `[9:8] == 0`，SVC 特权模式）。
  - `task_delete_A`（`0x1005024C` 末尾释放 `0xC2975368`）、`task_delete_B`（`0x1003C2FC`）、`task_exit`（`0x1003C8F4`）与 `task_create`（`0x1003C664`）**全部**序列化在外层可重入内核锁 `0xC2975368`（`irq_save 0x1003B120` + `lock 0x10036780`）下。
  - `0x1003A3F8` 从不获取 `0xC2975368`；`lookup` 从不获取 `0xC1900064`，无锁序反转。

## 二、修复内容（[tools/build_z50_screen.py](file:///Users/lapen/Documents/wonder-lantern-z50/tools/build_z50_screen.py)）

1. 将 `lookup` 范围修正为真实内核堆 `[0xC29F0000, 0xC9200000]`，并动态校验 `*(0xC297939C+12)`（可用堆起点）、`max_tasks ∈ (0, 0x4000]`、`tcb_base + max_tasks*216 <= 0xC9200000` 及 `stack_end - stack_size >= usable_start`（无整数溢出/回绕）。
2. `publish` 正常路径改为 `dmb ish; str r0,[r1,#4]; dmb ish; bx lr;`；`blocked:` 路径在清 `[r1,#4]` 与置 `[r1]=0x8000` 间及末尾补齐 `dmb ish`。
3. `lookup` 全程 `push {r4-r6,lr}`（16 B，8 B 对齐），通过 `invoke(..., thumb=False)` 正确调用 ARM 内核例程 `0x1003B120` → `0x10036780(0xC2975368)` → 全部身份/范围/快照读取与纵深复查 → `0x10036808(0xC2975368)` → `0x1003B130`。所有 `absent` 与 `valid` 出口统一解锁并恢复 IRQ。
4. `build()` 启动断言增加 `0x1002038C..0x10020390 == (0xC29F0000, 0xC9200000)`、`0x1003C69C == 0xC2975368`、`0x1003A038 == 0xC297939C`。

## 三、构建产物与回归结果

- **History v4**（`output/z50-screen-v4/history/Z50-history-recheck.eg.offline`）：
  - 大小：`31,406,882` B（`+2,792` B `< 32 MiB`），`crc_residue = 0`，`restore: 4 declared edits, 34 bytes changed: OK`。
  - SHA-256：`8f588ff4b14309ec3b9ac3c1b7ea2d574e0e4caa27ed7b8d487ae7ff3be398ee`（双次构建镜像与 `report.json` 逐字节一致）。
- **`--live`**（`output/z50-screen-v4/live/Z50-live.eg.offline`）：
  - 大小：`31,404,322` B，SHA-256：`4e0ee9fa9301fdbcf90d06f86d24b5351f0da0fbd1a8ae984e27fcea609d2732`（与 v2 逐字节相同）。
- **专项测试** [tests/z50/p2_verify_screen.py](file:///Users/lapen/Documents/wonder-lantern-z50/tests/z50/p2_verify_screen.py)：
  - 全部通过，包括：真机堆范围接受与旧错范围拒绝、堆溢出/下溢拒绝、真实 ARM 内核锁获取/释放/IRQ 恢复平衡、同核可重入锁保留外层深度、读后 `TCB` 全字段并发篡改纵深拦截、`lookup`/`publish` 的 `dmb ish` 数量核验。
- **全量回归**：`Ran 1281 tests in 276.384s — OK (skipped=602)`，`0` 失败、`0` 错误；`test_z50*` **20/20** 全过；`git diff --check` 无异常。
- **Z30 兼容性**：`build_z50_screen.py` 仅针对 `z50-c2.60`；共享文件 `firmware_banner.py`（默认 `+WL2.5`）、`loader.py`（Z50 分支均由 `a.Z50` 门控）、`card.py`（默认 `include_cjk=True`）均保持 Z30 默认路径不变。本机无 `Z_30_0120.bin`，未做 Z30 整包构建比对。

## 四、是否可刷机判定

- **History v3（`decb21f9...10aa`）**：**禁止刷机（No-Go）**——硬编码堆范围必现 `+D0000` 且存在无锁销毁竞态与屏障缺失。
- **History v4（`8f588ff4...98ee`）**：**有条件可测试（Conditional Go，仅作实验性只读诊断）**——三个静态/仿真缺陷已全部修复并通过 1,281 项全量回归；但以下两点**未经真机实证**：(1) UI 任务调用内核自旋锁 `0x10036780(0xC2975368)` 与关中断 `0x1003B120` 的实际运行行为与栈余量；(2) `POSTSERV` 任务真机栈高水位。
- **更稳妥的下一步首选**：先刷 **`--live`（`2.60+L...`，`4e0ee9fa...2732`）**——仅 1 处 8 B 钩子、无任务钩子、无内核锁、无文件访问、无共享写入，可直接确认 `ui_service_phase` 与 IMU `enable`/`stop` 实时状态，风险远低于 History v4。
