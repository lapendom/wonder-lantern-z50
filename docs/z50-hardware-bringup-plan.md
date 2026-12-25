# Nikon Z50 C 2.60 真机连接调试与验证计划

> **适用版本**：Nikon Z50 机身固件 **C 2.60**（基于本地原厂 `Z_50_0260.bin` 离线构建，**所有功能当前均为 `camera_verified=False`**）。
>
> **计划冻结**。下文是旧版历史方案，禁止据此使用旧包。最小验证版只修改版本页字符，修订常驻版默认关闭补丁且不安装调试 PTP。旧 SKIP、日志和调试步骤不适用。请先看[修订记录与恢复边界](z50-resident-revision.md)。

---

## 0. 准备与恢复限制

- **物理准备**
  - 电池电量 **≥ 80%**（推荐使用满电原厂电池；刷写常驻固件期间禁止断电/拔卡）。
  - 准备 **2 张 FAT32/exFAT SD 卡**：
    - **卡 A（原厂包备份）**：仅放置**原厂未修改的 `Z_50_0260.bin`**（不要放 `Z50/WL.PATCH` 或其他补丁）。
    - **卡 B（测试卡）**：用于放置 `EG163020.BIN` 与 `Z50/` 测试目录。
  - **数据线**：支持稳定 MTP/PTP 通信的 USB Micro-B 数据线直连电脑（不经过无供电 Hub）。
  - **电脑环境**：确认 `conda activate wl-z50`、`arm-none-eabi-gcc` 可用，且仓库 `output/z50-flash-test/` 与 `output/z50-phase3/` / `output/z50-reviewed/photo-lut/` / `output/z50-starlight-test/` 文件哈希完整。
- **软件快速回退（不重刷固件）**
  - 放入或保留 **`Z50/WL.SKIP`**（安全模式标记）后开机，常驻加载器会跳过 `Z50/WL.PATCH`，已写入的常驻改动仍然生效。
  - 若卡补丁异常，保留 `WL.SKIP`。切换补丁时同步检查 `WL.PAT` 等备用路径，防止加载旧包。
- **固件恢复条件**
  - 尚未实测同版本原厂升级包能否被接受。无法进入菜单时也没有已验证的 SD 卡或 MTP 恢复路径。若无法接受常驻固件启动失败后需要维修的风险，暂缓刷写。

---

## 阶段 1：常驻加载器与 0 改动探针（首刷必做）

**目标**：确认 `EG163020.BIN` 能正常启动、显示版本号、响应 USB/PTP 通信，并检查基础拍录功能。

1. 校验 `output/z50-flash-test/SHA256SUMS.txt`：
   - `EG163020.BIN`（`34,623,838` B，SHA-256 `5b531f1f...8bd4970`，`resident_id = 0x18568d12`）
2. 将 `EG163020.BIN`、`Z50/WL-LOADER.JSON`、`Z50/WL.SKIP` 拷入卡 B 根目录，执行一次固件更新。
3. **带 `WL.SKIP` 首次开机核验**：
   - [ ] 屏幕正常显示取景画面，无死机/花屏。
   - [ ] 「设定菜单 → 固件版本」显示 **`2.60+WL2.5`**（若仍为 `2.60` 或乱码，先查 `0x10475450` `fw_ver_value` 钩子）。
   - [ ] 正常拍 1 张 JPEG+RAW、录 3 秒视频、回放、待机唤醒、关机重启均正常。
4. **移除 `WL.SKIP`，放入 0 改动探针 `Z50/WL.PATCH`（68 B）**：
   - [ ] 正常开机，读出 **`Z50/WL.LOG`**（确认加载结果码为 `1` = OK、尾地址与 `resident_id = 0x18568d12` 匹配）。
   - [ ] 通过 USB/PTP 连通电脑，确认 `debug_ptp` 只读心跳与状态字 **`debug_state_cell (0xC18376FC)`**、`loader_cell (0xC18376EC)` 可正常读回。
   - [ ] 记录以下**只读基础现场值**（后面第 4 阶段要用）：
     - `UI_SERVICE_PHASE`（`0xC181E58C`）在开机/取景/菜单/回放各状态下的值。
     - `VIEW_KIND`（`0xC182C574`）在照片取景、放大取景、菜单、回放、视频模式下的值。
     - `PROFILE`（`0xC261EF00`）与 `POOL_BASE`（`0xC261EDBC`）在照片态 vs 视频态下的值。

---

## 阶段 2：Phase 3 低风险功能逐项实测

**原则**：对每个 `--feature` 单独验证，全部通过后再测 `phase3-all`。

1. 单项验证完成后，将 `output/z50-phase3/Z50/WL.PATCH`（2,200 B，`9` edits）放入卡 B，开机确认 `Z50/WL.LOG` 为 OK。
2. 逐项验收：
   - [ ] **`m900`**（`0x100C487C`, key `0x11A3`）：自定义菜单/待机定时行为正常，无设置紊乱。
   - [ ] **`mtp-fast`**（`0x1053C0DC`）：USB 连电脑读取多张照片列表速度提升，缩略图与原图可正常下载。
   - [ ] **`wifi-5ghz`**（`0x101DB308 -> 0x112B6D0C`）：开启机内 Wi-Fi，用手机/电脑确认出现 5 GHz 热点且可正常连接。
   - [ ] **`video-rot`**（`0x102C4EDA` / `0x102C42FA`）：竖拍录一段视频，检查电脑播放器旋转元数据正确。
   - [ ] **`focal-length`**（`0x10400B9C`, widget `0x3A`）：取景界面焦距显示无重叠、缩放正常。
   - [ ] **`bitrate-uncap`**（`0x10354408 -> 0x106459CC`）：录 4K 与 1080p 短片各一段，用 `ffprobe` 核对实际码率与音画同步。
   - [ ] **`movie-limit-uncap`**（`0x1026F000 -> 0x11382FB4`）：确认录像剩余时长上限已从 `29:59` 提高（慢动作从 `3:00` 提高），并实测连续录超过 `30:30` 是否正常收尾封装。

---

## 阶段 3：独立直出功能实测（`photo-lut`、`starlight`）

### 3.1 `photo-lut`（单槽直出 `A:\Z50\LUT\LUT01.YF4`）
1. 用 `tools/make_yf4.py --z50` 生成带 Z50D 校验的 DLTP v5 `.YF4`（建议先用色彩变化明显的测试 LUT 方便肉眼判断），命名为 **`Z50/LUT/LUT01.YF4`**。
2. 先使用独立卡补丁 `output/z50-reviewed/photo-lut/Z50/WL.PATCH`（`8,104 B`）：
   - [ ] 确认**没有** `LUT01.YF4` 时拍照仍能正常出片（验证 `R_FS_OPEN` 安全回退，不卡死）。
   - [ ] 放入 `LUT01.YF4` 后拍首张 JPEG（观察加载耗时与 `ST_CODE` / `ST_TABLE` / `ST_POOL_IDX` / `ST_COUNT`）。
   - [ ] 分别测试大/中/小 JPEG（NV16 / NV12）、连拍 5 张、**照片 ↔ 视频 ↔ 回放**反复切换（验证 `pool_teardown_gate @ 0x100E4F1E` 与 `pool_empty_gate @ 0x100E4F00` 是否正确释放 64 MiB 租约）。
   - [ ] 在 JPEG 仍占用租约时切换模式，核实忙时销毁返回 0 后原厂是否重试、ST_BUSY 是否恢复为 0、租约是否仅释放一次。若切换失败或卡住，停止组合测试。
   - [ ] 检查 JPEG 与 EXIF 完好无花屏/偏色错位。

### 3.2 `starlight`（星光视图：`1/15 s` / `1/8 s` / `1/4 s`）
1. 先从**弱档** `starlight-low`（`Tv=750`, `14.985 fps`）开始，再测 `starlight`（`1/8 s`, `7.493 fps`）与 `starlight-high`（`1/4 s`, `3.746 fps`）。
2. 固定机位、暗场对比关闭 vs 开启：
   - [ ] 读回 `starlight` 状态字：`ST_HITS` 是否持续递增、`ST_LAST_TV`、`ST_LAST_MODE`（确认实际照片 LV 的 `REQUEST+0` 是否落在 `{5, 6, 7, 8}`）。
   - [ ] 逐项测试：普通取景、放大取景（`VIEW_KIND=7`）、半按对焦、直接全按快门、连拍、切到视频录像、进菜单、回放、待机唤醒。
   - [ ] *特别关注*：当前 `sw0_guard=False`、`rec_guard=False`，如果半按/录像时出现明显卡顿或帧率被拉慢，立即记录 `VIEW_KIND` 与 `REQUEST+0` 值，等第 4 阶段抓到 `SW0`/`REC` 地址后补齐守卫。

### 3.3 9 合 1 组合包回归
- 阶段 2、3.1、3.2 单独通过后，再上 `output/z50-reviewed/all/Z50/WL.PATCH`（`10,956 B`，9 功能全开），重复拍照、LUT、切视频、回放、连电脑读卡。

---

## 阶段 4：连接电脑采集只读现场数据，收口最后 3 大功能

> **目的**：只做**只读 RAM/事件快照**，一次性消掉纯静态分析难以唯一确认的偏移，避免盲写死机。

### 4.1 一次性采集项（通过 `debug_ptp` / USB 只读内存）
1. **`keys()` / `SW0` 快门字**（同时解锁 `starlight` 的 `sw0_guard`、`precapture` 与 `live-photo`）：
   - 分别在「松开 / 半按 / 全按 / 按 OK / 按 DISP / 按录像键」时采集关键 RAM 差异（重点扫描 `0xC1F7xxxx..0xC1FAxxxx` 按键状态区），定位 `SW0` 及 `HALF`/`FULL` 掩码。
2. **`REC` 录像标志 & 照片/视频 `REQUEST+0`**：
   - 在照片待机、照片半按、视频待机、视频录制中分别读 `0xC18FAE0C`（`REQUEST+0`）、`0xC182C574`（`VIEW_KIND`）、`0xC261EF00`（`PROFILE`）及 `0xC18C05F8` / `0xC18DB65C` / `0xC18909B0` 周边字节，锁定：
     - `PHASE`（Z30 `0xC18A6811`，待机为 `9`）
     - `KEEP_P3`（Z30 `0xC18A683D`）
     - `PENDING`（Z30 `0xC18A7028`）
     - `P3_HANDLE`（Z30 `0xC18C7558`）
3. **`IMBB` 图像池 0..99 实时表**（`0xC1F1DBE4`、`0xC261EDBC`）：
   - 核实 Z50 的池 14（文件槽缓存）与池 16（连拍/预拍摄/实况共用池）的基址、单元大小与空闲块数。

### 4.2 三大高阶功能推进顺序
1. **`live-photo`（当前已实证 52/112 中的核心：`ENC` 8/8、`P3` 5/7、`CAPSVC` 3/3）**
   - 补齐 `research/z50/z50_addrs.h` 剩余 10 项（注意：Z50 CaptureService 队列项为 **`0x4C` / 76 B**，`Z50_CAPSVC_FLAG = 0xC237F710`；`DMA` 可先用 `cache_ci + Z50_MEMCPY_ARM + cache_clean` 验证）。
   - 用 `python tools/build_z50_payloads.py` 去掉 `--audit-compile` 正式编译（需 `Z50_UNMAPPED_COUNT == 0`）。
   - 复刻 Z30 的安全上机顺序：先做「仅测试（切换 P3 + 数帧 + 导出 YUV 核对宽高色彩）」，确认无泄漏后再开 H.264 编码与 `LVP_nnnn.JPG` 合成。
2. **`precapture`（预拍摄）**
   - 在 `SW0`、池 14/16 与 `0x101FA7A0..0x101FB200` 连拍 SDK 对齐后，先上「仅计数被动记录」模式（验证 Z50 连拍事件码与曝光/写卡时序），再开启队列接管保存。
3. **`open-gate`（3:2 `3072×2048`）**
   - 基于已找到的 `0x00BDD800`（`0x105187A2`）、`0x007E9000`（`0x10518998`）与 `3840×2160` 电影表（`0x106459CC`），按 Z30 实机经验**严格分步推进**：
     1. 先只测编码器参数 `3072×2048`（不动源描述，避免复现 Z30 `og-tiles1` 死机）。
     2. 再逐项叠加缩放边距、边缘图块重复、屏幕预览缩放（防右侧重影）、回放 UV 偏移（防偏色）、解码缓冲数、封面缩略图与人脸框偏移。

---

## 阶段 5：记录归档要求

每次上机测试后，建议保存以下文件到仓库外的测试目录（如 `output/z50-runs/YYYYMMDD-name/`，不提交原厂固件与大体积样片）：
- 使用的 `EG163020.json` 与 `WL.PATCH` 哈希（`SHA256SUMS.txt`）
- 相机读回的 `Z50/WL.LOG` 与 PTP 状态快照 JSON
- 关键样片（`LUT` 对比图、`4K` 码率/时长 `ffprobe` 输出、异常现象描述）
- 将实测确认后的新地址与 `camera_verified=True` 回填进 `src/z30_extensions/platform/profile.py` 与 `research/z50/z50_addrs.h`。
