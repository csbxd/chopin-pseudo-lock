# kaeru port for chopin — status and findings

Port of [R0rt1z2/kaeru](https://github.com/R0rt1z2/kaeru) (ARMv7 LK
payload) to Redmi Note 10 Pro / POCO X3 GT (`chopin`, MT6891).
Files here are the delta against upstream `main`; apply them on top of
a fresh kaeru clone (or use `kaeru/build_kaeru.py`), then build with the
Docker/Podman toolchain (`kaeru-toolchain`, see upstream `Dockerfile`):

```bash
# Reproducible Route-2 + kaeru build (OVERRIDE default, plus WRAP):
python3 kaeru/build_kaeru.py \
    --kaeru-src /path/to/kaeru \
    --base-lk out/lk_a_patched_override.img \
    --cert-bypass-mode both \
    --update-manifest

# Direct build on unmodified stock lk_a.img (runtime Route-2 + embedded OEM pubkey):
python3 kaeru/build_kaeru.py \
    --kaeru-src /path/to/kaeru \
    --base-lk /path/to/stock_lk_a.img \
    --oem-key keys/vbmeta.pem \
    --cert-bypass-mode override \
    --output out/lk_a_kaeru_stock_override.img

# Upstream kaeru build script also works directly on stock lk_a.img once the delta
# (board-patches.diff + storage-ufs.patch + cert-override-seq.patch) is applied:
./build.sh chopin lk_a.img     # produces chopin-kaeru.bin (OVERRIDE)
```

## Verified addresses (stock `lk_a`, SHA-256 `abae072b…04740`)

| Config | Value | Evidence |
|---|---|---|
| `CONFIG_APP_ADDRESS` | `0x4822C0C4` | `.apps[0].init` (`mt_boot`) at `0x48335608` (ignores `r0`) |
| `CONFIG_BOOTLOADER_SIZE` | `0x177BB8` | stock `lk` `data_size` (`__bss_start` = `0x48377BB8`) |
| `CONFIG_BOOTMODE_ADDRESS` | `0x4837A614` | via GOT `0x483779E0` |
| `CONFIG_INIT_STORAGE_ADDRESS` | `0x48203680` | BL target of `0x48203880` inside `platform_init()` |
| `CONFIG_INIT_STORAGE_CALLER` | `0x48203880` | BL site in `platform_init()` (`0x48203840`) |
| `CONFIG_PLATFORM_INIT_CALLER` | `0x48227EB4` | `bl 0x4820013c` (`target_init`) in `bootstrap2()` |
| `CONFIG_PLATFORM_INIT_ADDRESS` | `0x4820013C` | `target_init()` (`bx lr` stub; sole caller is `0x48227EB4`) |
| `CONFIG_FASTBOOT_CMDLIST_ADDRESS` | `0x484A9020` | via GOT `0x483774F4`; enables `fastboot oem help` |
| `CONFIG_GET_ENV_ADDRESS` | `0x4825CAD8` | `get_env(name)` -> `get_env_with_area(name, 0)` |
| `CONFIG_SET_ENV_ADDRESS` | `0x4825CCF0` | `set_env(name, val)` -> `set_env_with_area(name, val, 0)` |
| `CONFIG_MTK_DETECT_KEY_ADDRESS` | `0x48205908` | `mtk_detect_key(unsigned short key)` (called by `0x48268d36`) |
| `CONFIG_MT_PART_GET_DEVICE_ADDRESS` | `0x4826A458` | `mt_part_get_device()` (`blkdev->blksz=4096`, `part_user=3`) |
| `CONFIG_FASTBOOT_USB_WRITE_ADDRESS` | `0x4822CA50` | `usb_write(buf, len)` used by `fastboot fetch` |
| `CONFIG_FASTBOOT_GETVAR_ADDRESS` | `0x48230074` | stock `cmd_getvar()` fallback for `fastboot fetch` |
| `CONFIG_STORAGE_BLOCK_SIZE` | `4096` | UFS 3.1 logical block size (`kaeru/storage-ufs.patch`, default 512) |
| `CONFIG_STORAGE_USER_PART` | `3` | `UFS_LU_USER = 3` (`blkdev + 0x1f`, default 8 for eMMC) |
| `CONFIG_PARTITION_GET_SIZE_BY_NAME_ADDRESS` | `0x4825C7B4` | name → index (A/B suffix aware) → size wrapper |
| `CONFIG_PARTITION_READ_ADDRESS` | `0x4825DA18` | `partition_read(name, off64, buf, sz)` |
| `CONFIG_THREAD_CREATE_ADDRESS` | `0x48228664` | `thread_create()` (called by `apps_init`) |
| `CONFIG_THREAD_RESUME_ADDRESS` | `0x48228878` | `thread_resume()` (called by `apps_init`) |
| `CONFIG_LK_LOG_STORE_ADDRESS` | `0x48255164` | `lk_log_store(int c)` |
| `CONFIG_VIDEO_PRINTF_ADDRESS` | `0x4822F084` | 2× scaled display `video_printf()` (`0x48241208` is 1×) |
| `CONFIG_CERT_BYPASS_MODE` | `"override"` | default for chopin (`SEQUENCE { [0] { ... } } \|\| orig_cert2`, 1049B; works on unmodified stock preloader via `kaeru/cert-override-seq.patch` & vendored `liblk`; `"wrap"` also supported) |
| `CONFIG_XIAOMI_CHOPIN_ROUTE2` | `y` (default `n` in Kconfig) | runtime Route-2 pseudo-lock patches (`force_tee_green`, `spoof_device_locked`, `force_green_state`, `spoof_lock_state`) + optional `CONFIG_XIAOMI_CHOPIN_OEM_PUBKEY`; mutually exclusive with `CONFIG_SPOOF_SUPPORT` |

Additional reference addresses: `cmdline1 = 0x4837D764`,
`cmdline2 = 0x4837CF60`, stock `fastboot_register("getvar:", ...)` call
site = `0x4822D33C`.

## UFS 4K storage patch (`kaeru/storage-ufs.patch`)

Upstream `kaeru` hardcodes eMMC 512-byte blocks (`BLOCK_SIZE = 512`,
`GPT_BLOCK_SIZE = 512`, `USER_PART = 8`). `kaeru/storage-ufs.patch`
parameterises those via `CONFIG_STORAGE_BLOCK_SIZE` (default `512`, `4096`
on chopin) and `CONFIG_STORAGE_USER_PART` (default `8`, `3` = `UFS_LU_USER`
on chopin, verified at `0x48271246..0x4827125c`), and moves
`blkdev_unaligned.h`'s block bounce buffer off the LK thread stack into
64-byte-aligned static storage. This enables:

* `CONFIG_STORAGE_SUPPORT=y` and `fastboot oem partitions` (full UFS GPT)
* `CONFIG_FASTBOOT_FETCH_COMMAND=y` (`fastboot fetch <part> <out>`, with
  stock `getvar:` re-registration at `0x4822D33C` NOPed so `cmd_fetch.c`'s
  `getvar:` wrapper stays at the head of `cmdlist`)
* `CONFIG_BOOTLOADER_MESSAGE_SUPPORT=y` (AOSP `/misc` BCB helper library;
  `board_late_init()` runs a read-only probe and publishes `kaeru-bcb=ok`)

## Fixed `OVERRIDE` `cert2` bypass (`kaeru/cert-override-seq.patch`)

Upstream `liblk` / `lkpatcher` encodes `OVERRIDE` as a bare `[0]` block
(`0xA0 0x58 ...`) prepended to `original_cert2`. Disassembly of chopin's
stock preloader (`0x247de0` `x509_sig_verify`, `0x2478f4` `asn1_get_tag`)
shows why bare `[0]` is rejected:

* Loop 1 searches for `tbsCertificate` with two calls:
  `asn1_get_tag(0x30, ..., mode=1)` followed by
  `asn1_get_tag(0x30, ..., mode=2)`.
* `mode=1` always advances by `1 + len_bytes` even on primitive tags
  (`0x06`, `0x03`), so a bare `0xA0` causes Loop 1 to step into `0xA0`,
  then into the raw `0x06` OID bytes (`60 86 ...`), misparsing `0x86` as
  a 6-byte DER length and desynchronizing into random hash bytes.
* Wrapping `[0]` in a 2-byte `SEQUENCE` (`0x30 0x5A`, making `cert2` 1049
  bytes: `SEQUENCE { [0] { OID_hdr, hdr_hash, OID_img, img_hash } } ||
  orig_cert2`) fixes `OVERRIDE` purely inside `lk`: Call 1 matches outer
  `0x30` (`mode=1`, enters to `0xA0`), Call 2 mismatches on `0xA0 != 0x30`
  and **atomically skips the entire 90-byte `[0]` TLV** (`mode=2`),
  landing directly on `orig_cert2`, while `asn1_find_oid()` (`mode=0`)
  still enters both `0x30` and `0xA0` and reads the forged hashes first.

### Why `0x48227EB4` (`target_init`) instead of `0x482403BC`

In `bootstrap2()` (`0x48227E70`), LK executes strictly in order:
1. `0x48227EA8`: `bl 0x48203840` — real `platform_init()` (initialises
   storage at `0x48203880`, `env_init()` at `0x4820397E`, display,
   `lk_log_store`).
2. `0x48227EB4`: `bl 0x4820013C` — `target_init()` (2-byte `bx lr` stub).
3. `0x48227EC0`: `bl 0x4822952C` — `apps_init()` (invokes `.apps[0].init`
   = `mt_boot_init` at `0x4822C0C4`).

Hooking `0x48227EB4` (`bl target_init`) avoids all bugs of the earlier
`0x482403BC` (`ccci_load_modem_image`) hook:
* Native `BL` directly to `stage1` (no `b.w` trampoline; compatible with
  both `kaeru/build_kaeru.py` and upstream `./build.sh`).
* Storage and `env` are already initialised by `platform_init()`, so
  `stage1-main-loadonly.c` does not double-call `init_storage()` and
  `get_env()` / `set_env()` work immediately.
* `kaeru_early_init()` runs once on the main `bootstrap2` thread in **all**
  boot modes (Normal, Fastboot, Recovery, KPOC), patches `.apps[0].init`
  (`0x48335608`) before `apps_init()` executes, and both `board_early_init()`
  and `board_late_init()` run strictly before `mt_boot_init()`.

## Runtime patches in `kaeru/board-chopin.c`

* **Early clock cleanup** (`CONFIG_XIAOMI_CHOPIN_STRIP_CLK_IGNORE_UNUSED`,
  default `n` in Kconfig, `y` in `chopin_defconfig`) removes each standalone
  `clk_ignore_unused` argument from the early command line so Linux can run
  `clk_disable_unused()`. `fastboot getvar kaeru-strip-clk-ignore` returns
  `1` whenever the option is enabled, even if the argument was absent.
* **`get_vfy_policy` (`0x4821AF2C`) and `get_dl_policy` (`0x4821AF38`)**:
  patched via `FORCE_RETURN(..., 0)` after verifying their Thumb prologues
  (leaving PWM2 `0x11006090` at `0x4833B5B8` and `g_policy_table` at
  `0x4833B5BC` completely intact).
* **`ccci_ld_md_sec_ptr_hdr_verify` (`0x48257EC4`)**: patched via
  `FORCE_RETURN(..., 0)` to bypass modem image signature verification;
  its dead body at `0x48257EC8` also hosts the 12-byte absolute veneer for
  `recovery_cmdline_hook`.
* **Fastboot command lock gates (`0x4822CE2E`, `0x4822CE38`)**: NOPed so
  fastboot commands are never refused even if lock state reports locked.
* **`avb_cmdline_extract` (`0x48268B80`)**: patches `0x42BE` (`cmp r6, r7`)
  to `0xE7E3` (`b 0x48268b4a`) if not already applied statically by Route 2,
  keeping `androidboot.vbmeta.{hash_alg,size,digest}` in `/proc/cmdline`
  while preserving `/proc/device-tree/firmware/android/vbmeta.*` across all
  boot modes. See [`docs/digest-analysis.md`](../docs/digest-analysis.md).
* **Recovery cmdline hook (`0x4822B064` → veneer `0x48257EC8`)**: wraps
  `get_header_version()` (`0x48253E40`) right before `boot_linux_fdt()`
  commits `/chosen/bootargs`; when `get_bootmode() == BOOTMODE_RECOVERY`,
  flips `androidboot.verifiedbootstate` from `green` to `orange` in both
  cmdline buffers (`0x4837D764`, `0x4837CF60`) so recovery `adbd` and
  `fastbootd` stay unlocked while normal Android boots remain `locked`/`green`.
* **`dm_verity_corruption` (`0x48268CB8`) and `show_warning` (`0x482541B4`)**:
  patched in `board_late_init()` via `FORCE_RETURN(..., 0)` to suppress
  "Your device is corrupt" and Orange/Yellow/Red boot warnings/delays.
* **`stage1-main-loadonly.c`**: calls `arch_sync_cache_range()` on the
  heap-loaded `stage2` buffer before jumping to it (ARMv7 D/I-cache
  coherency).
* **Route-2 pseudo-lock (`CONFIG_XIAOMI_CHOPIN_ROUTE2`, default `n` in Kconfig, `y` in `chopin_defconfig`)**:
  mutually exclusive with `CONFIG_SPOOF_SUPPORT`. Applies the four Route-2
  instruction patches at runtime (`0x48227610`, `0x482757CE`, `0x48254250`,
  `0x482630D6`, idempotent if already statically patched by
  `scripts/build_route2.py`), optionally writes a 512-hex-char big-endian
  RSA-2048 modulus from `CONFIG_XIAOMI_CHOPIN_OEM_PUBKEY` into `0x483770C0`,
  and publishes `kaeru-route2=1`.
* **Dynamic lock-state spoofing (`CONFIG_SPOOF_SUPPORT`, disabled by default in `chopin_defconfig`, fully supported when enabled)**:
  when enabled (with `CONFIG_XIAOMI_CHOPIN_ROUTE2=n`), installs a veneer at
  `sec_get_lock_state` (`0x482748EC`, tail-called via `0x48227744` by all 7
  lock-state consumers in chopin LK) → `get_lock_state()`, patches the three
  `load_and_verify_vbmeta()` key trust checks (`0x482657A4`, `0x48265AD0`,
  `0x48265B42`), registers `fastboot oem bldr_spoof <on|off|status>`,
  publishes `is-spoofing`, and integrates with `CONFIG_RECOVERY_CMDLINE_PATCH`
  (`0x4837D764` / `0x4837CF60`).
* **`board_late_init()`**: publishes `kaeru-late-init=1` (plus `kaeru-route2=1`
  or `is-spoofing` depending on Kconfig) so fastboot `getvar` confirms `.apps`
  patching and active mode.

## Verified features on `_a` (`_b` untouched)

* Normal Android boot: `locked` / `green`, full `androidboot.vbmeta.{hash_alg,size,digest}`
  in `/proc/cmdline` and `/proc/device-tree/firmware/android/vbmeta.*`,
  green MITEE key attestation (`verifiedBootKey=c21e0edc…`, `deviceLocked=true`,
  `verifiedBootState=VERIFIED`, `verifiedBootHash=ead98398…`).
* Fastboot: `fastboot getvar kaeru-version`, `fastboot getvar kaeru-late-init`,
  `fastboot getvar kaeru-route2`, `fastboot getvar kaeru-bcb`,
  `fastboot getvar max-fetch-size`, `fastboot oem kaeru-version`,
  `fastboot oem help`, `fastboot oem env`, `fastboot oem mem`,
  `fastboot oem partitions`, `fastboot fetch <partition> <out>`, and
  writable flashing all work on `_a`.

## Gotchas

* `utils/patch.py:apply_cert_bypass` does **not** call `_rebuild_contents()`;
  `patch.py` main does. Manual re-signing flows must call
  `img._rebuild_contents()` before `img.save()` or the saved image keeps
  the stale `cert2`.
* `part.data` in `liblk` starts at VA `0x48200000` (header excluded), so
  `part.data` offset is `VA - 0x48200000`, whereas raw file offset on the
  8 MiB image is `VA - 0x48200000 + 0x200`.
* `fastboot getvar` prints on stderr in this build; scripts must read `2>&1`.
