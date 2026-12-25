# Nikon Z50 C 2.60 Pre-capture & Live Photo C Payload Port Status

- **Toolchain verified**: `arm-none-eabi-gcc (GCC) 16.2.0` (Homebrew `/opt/homebrew/bin/arm-none-eabi-gcc`)
- **Upstream Z30 sources untouched**:
  - `research/precapture/jpeg_queue.c`
  - `research/live_photo/live_photo.c`
- **Z50 parameterized ports**:
  - [z50_addrs.h](z50_addrs.h) — **54 verified**, **58 unmapped (`0x00000000u`)**
  - [jpeg_queue_z50.c](jpeg_queue_z50.c) — Pre-capture controller port
  - [live_photo_z50.c](live_photo_z50.c) — Live Photo controller port

## Safety Guard

Both `jpeg_queue_z50.c` and `live_photo_z50.c` **refuse to compile** unless `-DZ50_ALLOW_INCOMPLETE_STUB=1` is passed, because `58` addresses are still `0x00000000u`.
Use `tools/build_z50_payloads.py --audit-compile` to verify strict `-Wall -Wextra -Werror` PIC compilation at two link bases (`0x24000000` and `0xC3456000`).

## Verified Z50 C 2.60 Addresses (54)

| Macro | Z50 C 2.60 | Z30 C 1.20 | Evidence |
| --- | --- | --- | --- |
| `Z50_ATTR` | `0x101658d2` | `0x10188776` | property getter (460 callers, returns value or INT_MIN) |
| `Z50_CACHE_CI` | `0x101db080` | `0x10204b7c` | profile.natives[cache_clean_invalidate] |
| `Z50_CACHE_CLEAN` | `0x101db010` | `0x10204b0c` | profile.natives[cache_clean] |
| `Z50_CAPSVC_FLAG` | `0xc237f710` | `0xc239c2f0` | 0xc237f6f0 + 0x20 (for Z50_SET_FLG 0x10173180) |
| `Z50_CAPSVC_QUEUE` | `0xc237f724` | `0xc239c324` | popped @ 0x1013ae4e, pushed @ 0x1013b626 (item=0x4c B!) |
| `Z50_CB_GET` | `0x1005f34c` | `0x10061064` | ldr r1,=0xc2387e74; ldr r0,[r1,r0,lsl #2] |
| `Z50_CLR_FLG` | `0x10173186` | `0x10199e0a` | ldr r0,[r0]; mvns r1,r1; b.w 0x10035e94 |
| `Z50_DCF_ACQUIRE` | `0x103537b0` | `0x10461e40` | profile.exports[mtp.record_acquire] & ~1 |
| `Z50_DCF_PATH` | `0x10353b12` | `0x104621a2` | returns file+0x6c under DCF lock |
| `Z50_DCF_RELEASE` | `0x10353490` | `0x10461b20` | profile.exports[mtp.record_release] & ~1 |
| `Z50_ENC` | `0xc180a7c4` | `0xc1808868` | ENC state/ev/cbs/feed_ok/rel_val @ 0x10292d2a..0x10293842 |
| `Z50_ENC_ACK` | `0xc1d771e8` | `0xc1d6eaa8` | set_flg(ENC_ACK, 4) @ 0x10293876; waited by enc_* |
| `Z50_ENC_FEED` | `0x10292dfe` | `0x102bbef0` | feed f[5]* into 30-frame ring 0x102939a8 (thunk 0x10288fac) |
| `Z50_ENC_KICK` | `0x10292dcc` | `0x102bbeec` | no-arg kick, ev 0x10, returns [ENC+0x3c]==1 (thunk 0x10288fa8) |
| `Z50_ENC_RELEASE` | `0x10292e28` | `0x102bbef4` | stores [ENC+0x40], ev 0x20 (thunk 0x10288fb0) |
| `Z50_ENC_SET_CB` | `0x10292d2a` | `0x102bbed8` | strd r0,r1,[ENC,#8] (thunk 0x10288f94) |
| `Z50_ENC_START` | `0x10292d32` | `0x102bbedc` | copies cfg(0x14)+mem(0x20), ev 1 (thunk 0x10288f98) |
| `Z50_ENC_STOP` | `0x10292d70` | `0x102bbee0` | ev 2, triggers 3000ms timer @ 0x10293838 (thunk 0x10288f9c) |
| `Z50_FD_CLOSE` | `0x1029247e` | `0x102c89ee` | profile.natives[fd_close] |
| `Z50_FD_OPEN` | `0x10292454` | `0x102c89c4` | fd_open verified |
| `Z50_FD_READ` | `0x102924ca` | `0x102c8a3a` | fd_read verified |
| `Z50_FD_SEEK` | `0x10292528` | `0x102c8a98` | fd_seek verified |
| `Z50_FD_WRITE` | `0x102924fa` | `0x102c8a6a` | profile.natives[fd_write] |
| `Z50_FILE_DELETE` | `0x102e3804` | `0x10338460` | profile.natives[file_delete] |
| `Z50_FILE_SLOT` | `0xc18909d0` | `0xc1885fc8` | 0xc18909b0 + 0x20 from ENTER @ 0x100ba286 |
| `Z50_IMG_POOL_ALLOC` | `0x100e4dcc` | `0x100cc512` | profile.natives[image_pool_alloc] |
| `Z50_IMG_POOL_AVAIL` | `0x100e4e78` | `0x100cc63c` | profile.natives[image_pool_avail] |
| `Z50_IMG_POOL_FREE` | `0x100e4e16` | `0x100cc588` | profile.natives[image_pool_free] |
| `Z50_LIVE_REQUEST` | `0xc18fae0c` | `0xc18e4ebc` | literal @ 0x1010dd68 (Starlight verified) |
| `Z50_MEMCPY_ARM` | `0x1017306c` | `0x10199cf0` | profile.exports[libc.memcpy_arm] |
| `Z50_MEMSET_ZERO` | `0x10172f6c` | `0x10199c40` | profile.natives[memset] |
| `Z50_MS_CLOCK` | `0xc18ffff0` | `0xc18eb098` | profile.data[ms_clock] |
| `Z50_OVERLAY_BUSY0` | `0xc2020f60` | `0xc2016904` | profile.data[overlay_busy][0] |
| `Z50_OVERLAY_BUSY1` | `0xc2020f54` | `0xc20168f8` | profile.data[overlay_busy][1] |
| `Z50_P3_APPLY_PROF` | `0x10121d4a` | `0x1014166e` | switches memory profile (releases old / allocs new) |
| `Z50_P3_CHECK_PROF` | `0x10121cde` | `0x10141602` | checks req[0] vs PROFILE & pool_is_empty(0..0x50) |
| `Z50_P3_FILL_REQ` | `0x1013aefe` | `0x101521a6` | fills profile switch req(mode, sub, req) @ 0x1013eed6 |
| `Z50_P3_LEAVE` | `0x10149d68` | `0x101642bc` | void(void): 0x10127596 -> FILL_REQ -> CHECK -> APPLY -> clr 0xc18c0607 |
| `Z50_PHASE` | `0xc18c05f9` | `0xc18a6811` | 0xc18c05f8 + 1; 7 sites compare byte == 9 |
| `Z50_POOL_ALLOC` | `0x10172348` | `0x10211f4c` | profile.natives[pool_alloc] |
| `Z50_POOL_BASE` | `0xc261edbc` | `0xc2664734` | ldr [POOL_BASE, idx<<2] @ 0x101224d0, 0x10121cfc |
| `Z50_POOL_FREE` | `0x1017235a` | `0x10211f5e` | profile.natives[pool_free] |
| `Z50_PROFILE` | `0xc261ef00` | `0xc2664874` | ldrb PROFILE @ 0x10121810, 0x10121ce4, 0x10121d4e |
| `Z50_QUEUE_SEND` | `0x10075854` | `0x1006e3e8` | ring-buffer push(q, item, len); pop @ 0x1007589a |
| `Z50_SETTING_READ` | `0x1041e0f4` | `0x10465984` | profile.natives[setting_read] |
| `Z50_SETTING_WRITE` | `0x1041e100` | `0x10465990` | setting_write(0x57b, 0) verified @ 0x104ca356 |
| `Z50_SET_FLG` | `0x10173180` | `0x10199cdc` | ldr r0,[r0]; b.w 0x10036334 |
| `Z50_SLEEP_MS` | `0x10172d3e` | `0x1021994a` | dly_tsk b.w 0x10036090 |
| `Z50_TASK_CREATE` | `0x10172c6a` | `0x10219876` | task_create prologue verified |
| `Z50_TASK_START` | `0x10172c64` | `0x10199cd6` | ldr r0,[r0]; b.w 0x10035e6c |
| `Z50_TASK_TRAMPOLINE` | `0x10172c60` | `0x1021986c` | ldr r1,[r1,#4]; bx r1 verified |
| `Z50_UI_PHASE` | `0xc181e58c` | `0xc181f6fc` | getter 0x10418fd4 -> 0/1/2 (+2 0xc181e58e is menu-cleared sub-state) |
| `Z50_VIEW_KIND` | `0xc182c574` | `0xc18292ac` | profile.data[view_kind] |
| `Z50_WAI_FLG_TMO` | `0x101731ea` | `0x10199e4e` | wai_flg with timeout verified |

## Still Needed Before Either Payload Can Be Hooked Into `WL.PATCH`

### Pre-capture (`jpeg_queue_z50.c`)
- **Burst SDK & AF gate**: Z30 `0x10209f1a`, `0x1020a0aa`, `0x1020a630`, `0x1020aa1a`, `0x1020ab7a`, `0x1020ab86`, `0x1020ac80`, busy helpers `0x1020baec/bb8a/bbc4/bc2e`, `0x10062cec/3166/316e/5964`, `AF_STATE`, `AF_RESULT`, `AF_MODE` (Z50 candidate neighborhood `0x101FA7A0..0x101FB200` + `0x1005F34C`).
- **Key snapshot (`SW0`) & capture listener**: Z30 `0x101e3388`, `0x101e389c`, `0xc1f87a74`, and capture event codes (`0x04100078/79/7f` differ on Z50).
- **DCF save/close/notify & settings**: Z30 `0x102b0724..0x102b6fbe`, `0x10461c6c/ef4/fd0/ff0`, `0x10465990` (write), `0x1049c788` (silent), `0x104a15e4` (H+), `0x10188776`, `0x1018917c`, `0x101993de`, `0x101f5204`, `0xc2897b20`.
- **On-camera event trace** confirming burst count/order/pool 16 unit size (`Z50` has 100 IMBB pools vs Z30's 80).

### Live Photo (`live_photo_z50.c`)
- **P3 memory profile & 1080p source**: Z30 `0x10099434` (`GATE`), `0x100edf18` (`QUEUE`), `0x10141602/6e`, `0x101521a6`, `0x101642bc`, `PROFILE`, `POOL_BASE`, `P3_HANDLE`, `PHASE`, `KEEP_P3`, `PENDING`.
- **H.264 encoder & stop timer**: Z30 `0x102bbed8..0x102bbef4`, `ENC`, `ENC_ACK`, `FRAME`, `ENCODER`, `TIMER`, `0x105159c0/a3e` (Z50 candidates `0x10286774` / `0x10288c40`).
- **CaptureService queue, DMA & DCF path getter**: `Z50_QUEUE_SEND`/`Z50_CAPSVC_QUEUE`/`Z50_CAPSVC_FLAG`/`Z50_P3_LEAVE`/`Z50_PHASE` are now mapped — note Z50's CaptureService queue item is **76 B (`0x4c`, `item[19]`)**, NOT Z30's 92 B (`0x5c`), AND Z50 Profile 2 (`0x11369fa4`) & Profile 3 (`0x1136a118`) **both** allocate `pool 0x2e` and `pool 0x34` (Profile-2-only: `0x2f`; Profile-3-only: `0x30/0x31/0x32`). Remaining 8 unmapped: `Z50_TBD_C18A683D` (`KEEP_P3`, strong candidate `0xc18c0607`), `Z50_TBD_C18C7558` (`P3_HANDLE`, candidates `0xc18db664`/`0xc18db668`), `Z50_TBD_C18A7028` (`PENDING`), `Z50_TBD_101E2772` (`DMA`), `Z50_TBD_101E389C` (`keys`), `Z50_TBD_101993DE` (`card_ready`), `Z50_TBD_105159C0` / `Z50_TBD_10515A3E` (enc power).
- **On-camera logs** confirming P3 enter/exit latency, 1080p frame rate, SPS/PPS framing, and stop-timer behavior on Z50.

### Verified Hook Sites Ready for Z50
- `ENTER`: `0x100BA286` (exact 10 B match)
- `LEAVE`: `0x100BA2E0` (exact 10 B match, shared by pre-capture & Live Photo)
- `SAVE`: `0x100B32E4` (exact 8 B match)
- `TIMER`: `0x10293838` (`movw r1, #0xbb8` 3000 ms stop timer inside H.264 encoder)
