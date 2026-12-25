# Nikon Z50 C 2.60 无字库最小渐进验证阶梯（离线设计）

> **状态**：离线设计稿（**未修改生产代码、未写实体卡、未刷机**）  
> **前置实证**：最小显示版 `Z50-display-only.eg.offline`（`31,404,090` B，仅改 `0x10475476` 1 B + CRC）已无卡开机显示 `C *2.60`，原厂 PTP 正常。  
> **相关文档**：[修订及恢复依据](z50-resident-revision.md) · [首刷前审计报告](z50-preflash-audit.md) · [Z50 移植总览](../Z50_PORTING_SUMMARY.md)

---

## 1. 为什么要去掉 3.2 MiB 中文字库

实测原厂 Z50 C 2.60 与常驻加载器字节构成（直接基于 `Z_50_0260.bin` 计算）：

| 变体 | 总大小 | 相对原厂增量 | 是否 `< 32 MiB` | 内核代码改动 | 额外依赖 |
| --- | --- | --- | --- | --- | --- |
| 原厂 `EG163020.BIN` | `31,404,090` B（`29.95 MiB`） | `0` B | 是（余 `2.05 MiB`） | 0 处 | 无 |
| **Step 0** 最小显示版（已实机通过 ✅） | `31,404,090` B（`29.95 MiB`） | `0` B | 是（余 `2.05 MiB`） | 1 处、`1` B（`0x10475476`）+ CRC | 无 |
| **Step 1** 仅尾执行验证（设计） | ~`31,404,220` B（`29.95 MiB`） | ~`+130` B | 是 | 1 处、`8` B（`0x10475450`）+ CRC | 无 |
| **Step 2** `z50-loader-lite`（无 CJK 字库） | **`31,409,562` B（`29.95 MiB`）** | **`+5,472` B（`5.34 KiB`）** | **是（余 `2.04 MiB`）** | **3 处、`26` B** | **无 `font[0..3]`、无 `debug_ptp`** |
| 旧版完整常驻版 `0x2bbfa804`（暂停） | `34,623,838` B（`33.02 MiB`） | `+3,219,748` B（`3.07 MiB`） | **否（超 `32 MiB`）** | 7 处、`659,265` B | 含 `3,219,644` B 字库（占增量 99.997%） |

**核心收益**：
1. 去掉 `cjk_fonts` 后，镜像仍稳稳控制在 **`< 32 MiB`**（避开升级器是否支持 `> 32 MiB` EG 的未知风险）。
2. **完全不碰 `font[0..3]` 与 `FONT_TABLE`**，消除启动阶段字体读取与峰值内存风险。
3. **当前已移植的全部 9 项 Z50 功能**（`m900`、`mtp-fast`、`wifi-5ghz`、`video-rot`、`focal-length`、`bitrate-uncap`、`movie-limit-uncap`、`photo-lut`、`starlight`）均经 grep 核实**没有任何 `cjk_font_table` / 菜单 UI 依赖**，可 100% 运行在 `z50-loader-lite` 上。

---

## 2. 渐进验证阶梯（每阶只引入 1 个新风险变量）

> [!CAUTION]
> **每一步均需满足前一步真机验收通过后再推进。** Z50 仍无已验证的故障机硬救砖（NOR 写回）通道与同版本官方整包回退实证，进入 Step 1 及以上前仍须确认电量充足、卡介质可靠并明确接受实验机风险。

### Step 0：最小显示版（已完成 ✅）
- **文件**：`Z50-display-only.eg.offline`（SHA-256 `a7fecf56...040ae`）
- **新增变量**：1 B 立即数（`0x10475476`: `' '` → `'*'`）+ CRC
- **已证实**：同版 `EG163020.BIN` 更新流程可行、无卡冷启动显示 `C *2.60`、原厂 PTP `0x1001` 正常。

### Step 1：尾地址可执行性探针（`z50-tail-probe`，约 `+130` B）
- **新增唯一变量**：镜像长度略增 + **`0x11E13038` 追加尾部在真机 Flash/XIP/I-Cache 上可被 CPU 取指执行**。
- **改动**：仅 `0x10475450` 8 B 跳转到尾部 `firmware_banner` 显示 `2.60+WL2.5`（或仅返回原厂并改标号）；**不碰 IMU 任务、不访问 SD 卡、不申请内存、不碰字库**。
- **验收**：无卡冷启动，版本页显示新标记，升级入口可用、基础拍录正常、PTP 正常。
- **失败隔离**：若此步拒刷或启动失败，可 100% 锁定问题在「镜像长度变化或 `0x11E13038+` 尾部映射/执行」，不会被 IMU/FS 干扰。

### Step 2：`z50-loader-lite` 无字库常驻加载器（`+5,472` B → `31,409,562` B）
- **改动范围（仅 3 处、26 B）**：
  1. `0x101B00B0`（`10` B）：Z50 IMU 私有栈帧（`sub sp, #32`，`SP+24` 存放任务局部状态）
  2. `0x101B0190`（`8` B）：IMU tick 触发跳入加载器 `stub`
  3. `0x10475450`（`8` B）：版本后缀 `firmware_banner`
- **不改动**：`font[0..3]`、`FONT_TABLE`、`debug_ptp`、旧菜单状态单元（`0xC18376EC`/`0xC18376FC`）。
- **分 3 个卡状态子阶梯（无需重刷固件）**：
  - **Step 2a（无授权冷启动）**：卡上无 `Z50/WL.RUN`（或无卡）→ 验证 `IMU` 私有栈帧、`UI_SERVICE_PHASE (0xC181E58C)` 门控、`mode_ok` 首读即退（不写日志、不反复读卡），日常拍录/待机/回放/关机稳定。
  - **Step 2b（仅授权 + 跳过）**：卡上仅放 `Z50/WL.RUN`（精确 4 字节 `RUN1`）+ `Z50/WL.SKIP` → 验证 `Z50/WL.LOG` 写出 **`S=0F`**，核实：
    - `write_log` / `load_file` 8 B 栈对齐与 FS 打开/读写/关闭路径
    - 记录 `K=`（判断 `0xC181E58C` 是否正常进入 `1/2`，还是走了 600 次超时）
    - *提示*：新版加载器下读到有效 `WL.RUN` 后若再遇介质错误，**不能单靠 `WL.SKIP` 保证绝对停用**；日常不用补丁时应直接删掉 `WL.RUN`。
  - **Step 2c（68 B 零改动探针 `WL.PATCH`）**：删 `WL.SKIP`，放针对 `z50-loader-lite` 的 **`resident_id` 重新链接**的 68 B 探针（0 条 `EDITS`）→ 验证 `Z50/WL.LOG` 写出 **`S=01`**，记录 `B=`（64 KiB 对齐 RAM 基址）、`E=00000000`、`V=0205`。**此步首次验证真机 `pool_alloc`、DMA 缓存失效、CRC32 与 `INIT` 调用，但仍零字节修改原厂代码/RAM。**

### Step 3：首次代码写入与单项功能验证（**仍基于 `z50-loader-lite`，无需重刷固件**）
> [!IMPORTANT]
> **注意风险跃迁**：Step 2c 的 `EDITS` 数为 `0`，**Step 3a 才是第一次真正执行 `apply_edits`、`sync`、`alias = 0xBC400000`（`0x10000000 + 0xBC400000 = 0xCC400000`）可写别名与 `IPI` 核间停核（`SMP_REGISTRY = 0xC29913E0`、`CPU_COUNT = 0xC18FFF94`）。**

- **Step 3a-0（可选，最保守首写探针）**：发一个仅做 **1 处 4 B 同值写回**（或纯 `INIT` 内只读探测 `0xCC400000` / `SMP_REGISTRY` / `CPU_COUNT` 并写进 `WL.LOG`）的微型补丁，先确认真机 `0xCC400000` 可写别名与 `IPI` 停核协议与 Z30 一致，再改实际功能字节。
- **Step 3a**：仅开 `m900`（1 处最小功能改动）验证 `apply_edits` + 实际业务生效。
- **Step 3b**：逐项独测 `mtp-fast`、`wifi-5ghz`、`video-rot`、`focal-length`、`bitrate-uncap`、`movie-limit-uncap`；全部通过后再测 `phase3-all`。
- **Step 3c**：分别独测 `photo-lut`（**必须**使用 `tools/make_yf4.py --z50` 生成的带 `Z50D` 校验表，并测试无文件回退与照片/视频/回放切换租约释放）与 `starlight`（从 `starlight-low` 开始）。
- **Step 3d**：回归 9 合 1（`all`）。

### Step 4：仅在未来需要中文自制菜单时，再评估完整字库版（`z50-loader-full`）
- 当前 9 项功能以及后续 `live-photo` / `precapture` / `open-gate` 的无菜单验证**都不需要** `cjk_fonts`。
- 只有真正准备移植中文菜单 UI 时，才单开一轮验证 `> 32 MiB`（`34.62 MB`）升级器兼容性与启动期字体峰值。

---

## 3. 若要落地 `z50-loader-lite`，需要改动的最小代码面

*(本轮仅做设计，暂未改动以下代码)*

1. **`src/z30_extensions/card.py`**：
   - `_resident_plan(..., include_cjk=True)` 与 `_capabilities(..., include_cjk=True)`：支持按参数跳过 `cjk_fonts.add()`，此时 `cjk_font_table=0`、`unified_cjk=False`、`glyphs={}`，`symbol_table` 仅导出 `banner`（及可选 `resident_assets`）。
   - `build_resident(..., include_cjk=None)`：Z30 默认保持 `True`（零行为变化）；Z50 可显式选 `False` 构建 `z50-loader-lite`（保留 `True` 供未来菜单阶段使用）。
   - `_check_capabilities()`：当补丁无菜单字符需求（Z50 当前 9 项功能）时，`label_chars()` 为空，天然通过检查。
2. **构建工具（如 `tools/build_card.py` 或专用 `tools/build_z50_lite.py`）**：
   - 提供 `--no-cjk` / `z50-loader-lite` 选项，并在 Step 1 阶段支持纯 `tail-probe` 离线构建。
   - **安全门控不变**：默认不签发 `Z50/WL.RUN`；构建产物写入独立新目录，不覆盖旧目录。
3. **测试补充（`tests/z50/` + `tests/test_z50_host.py`）**：
   - 断言 `z50-loader-lite` 镜像大小 `< 32 MiB`（`31,409,562` B）、仅 3 处改动共 26 B、`font[0..3]` 与 `FONT_TABLE` 零差异、`debug_ptp` 未安装。
   - 复用 `p2_verify_startup.py` 验证 `cjk_font_table=0` 下的 `WL.RUN` / `WL.SKIP` / `S=0F` / `S=01` 全路径。
   - 增加 Z30 默认路径（`include_cjk=True`）兼容性回归断言。

---

## 4. 决策前待确认

- 是否按本设计先**离线实现** `include_cjk=False`（`z50-loader-lite`）与 Step 1 尾执行探针构建器并跑通单元测试与 Unicorn 仿真？
- 还是同时先在 **Step 3a-0** 设计好 `0xCC400000` / `SMP_REGISTRY` / `CPU_COUNT` 的纯只读/同值探针？
