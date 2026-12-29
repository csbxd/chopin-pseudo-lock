# Route 2 design: static LK patch + self-signed AVB closed loop

Target: Redmi Note 10 Pro (`chopin`, MT6891), Android 17 / GKI 6.18,
A/B slots, old (2022-02-24) preloader. The device is running slot `_b`;
only the inactive slot `_a` is ever flashed, so a bad `lk_a` falls back
to `_b` via `ab_bootcheck` + 5 s watchdog.

## Why the stock `lk` cannot be used as-is

The stock `lk_a`/`lk_b` images are byte-identical
(`abae072b…04740`, the MIUI 14 `V14.0.8.0.TKPCNXM` baseline). LK verifies
the top-level `vbmeta` with a hard-coded 256-byte RSA-2048 public key, but
the current top-level `vbmeta` is signed with RSA-4096. LK therefore takes
the "unlocked" fallback path and never writes `vbmeta.digest` /
`hash_alg` / `size` into `/proc/cmdline`. Forcing `device_state=locked`
without fixing the key would make Android 17's `first_stage_init`
(`libfs_avb`) reject the `super` partitions.

Route 2 closes the loop in two places:

1. **LK side** – replace the 256-byte OEM public-key table with the
   modulus of the RSA-2048 key already used by `boot`, `vbmeta_system`
   and `vbmeta_vendor` (`keys/vbmeta.pem`, the single RSA-2048 release
   key; avbtool public-key SHA1
   `abd7edd16fc634b18cd871111744d8432246b135`). LK's
   `avb_hal_verify_public_key` (`0x4826247a`) then really passes, so LK
   writes a real `vbmeta.digest` and a non-zero `verifiedBootKey` into
   the MITEE Root of Trust.
2. **AVB side** – rebuild only the top-level `vbmeta` with that same
   RSA-2048 key, preserving the source image's `flags` (currently `0`,
   dm-verity enforced) and `rollback_index`, and keeping the chain
   descriptors `boot:1`, `vbmeta_system:2`, `vbmeta_vendor:3`. `boot` and
   the two chained `vbmeta` images do not need to be touched.

## The seven LK patches

All offsets are virtual addresses; the LK load base is `0x48200000` and
the MTK header is 512 bytes, so `file offset = VA − 0x48200000 + 0x200`.
The first six are the `chopin` definitions from R0rt1z2/fenrir
(`feat/add_chopin`); the seventh is this device's addition.

| # | Patch | Address | Before | After | Effect |
|---|-------|---------|--------|-------|--------|
| 1 | `force_tee_green` | `0x48227610` | `1a 68` (`ldr r2,[r3]`) | `00 22` (`movs r2,#0`) | SMC `0x82000120` reports `bootState = GREEN` to MITEE |
| 2 | `spoof_device_locked` | `0x482757ce` | `03 3b` (`subs r3,#3`) | `01 23` (`movs r3,#1`) | `deviceLocked = 1` sent to MITEE |
| 3 | `force_green_state` | `0x48254250` | `1b 68` (`ldr r3,[r3]`) | `00 23` (`movs r3,#0`) | `androidboot.verifiedbootstate=green` |
| 4 | `spoof_lock_state` | `0x482630d6` | `3b bb` (`cbnz r3,…`) | `00 bf` (`nop`) | `androidboot.vbmeta.device_state=locked` |
| 5 | `disable_vfy_policy` | table `0x4833b5d0…0x4833b7e4` | `01 00 03 02` ×17 | `00 00 00 00` | `get_vfy_policy` entries zeroed: loaded images are not verified |
| 6 | `disable_vfy_policy_ro` | table `0x4833b638…0x4833b670` | `…03 00 03 00` ×3 | all zero | boot/recovery/system policy entries zeroed |
| 7 | OEM public-key table | `0x483770c0` | OEM RSA-2048 modulus | `vbmeta.pem` modulus (256 B) | LK really verifies the self-signed `vbmeta` |

Patch 4 is the one that makes `first_stage_init` run in locked mode.
Patches 5–6 stop LK from rejecting the modified images it loads
(`boot`, `dtbo`, `vendor_boot`, …). Mounting the modified `super` in
locked mode is enabled by the rebuilt top-level `vbmeta`: its chain
really verifies, and `flags=1` (`HASHTREE_DISABLED`) makes `fs_mgr`
skip dm-verity.

## `cert2` bypass (no re-signing needed)

`preloader` checks each partition's SHA-256 digests against its `cert2`
certificate but only verifies the *signature* of the original certificate
once. The `cert2` bypass exploits this: after patching, the new digests
are placed in a forged structure while the original, validly signed
certificate is kept. Two modes are built:

* **OVERRIDE (primary)** – prepend a `SEQUENCE { [0] { ... } }`
  hash-override block (`0x30 0x5A 0xA0 0x58 ...`, 92 bytes) carrying the
  new digests in front of the untouched original certificate (1049 bytes
  total). The 2022 preloader's TBS scanner (`0x247de0`) calls
  `asn1_get_tag(0x30, mode=1)` (enter) then `asn1_get_tag(0x30, mode=2)`
  (skip full TLV): wrapping `[0]` in `SEQUENCE (0x30)` makes the first
  call match `0x30` and enter `[0]`, and the second call mismatch on
  `0xA0 != 0x30` and atomically skip the entire `[0]` block directly to
  `original_cert2` (whereas a bare `[0]` causes `mode=1` to step into
  the primitive OID/hash bytes and fail). Meanwhile, the hash scan
  (`0x247ca8`, `mode=0`) enters both `0x30` and `0xA0` and hits the
  forged hashes first.
* **WRAP (fallback)** – wrap the original certificate in a BIT STRING
  and append a re-encoded copy with the new hashes.

Only the `lk` partition changes, so `lk_main_dtb` keeps its original
certificate in both modes.

## What is NOT changed

* `boot_a` / `boot_b`, `vbmeta_system_*`, `vbmeta_vendor_*`, `dtbo`,
  `vendor_boot`, `tee`, `mitee`, `gz`, `md1img` — all already signed
  with `vbmeta.pem` (RSA-2048 single-key release).
* `seccfg` still says `3 (UNLOCK)`; only the LK outputs (MITEE,
  `/proc/cmdline`, `verifiedbootstate`) are spoofed. Fastboot writes are
  therefore unrestricted.
* The 🔓 boot icon and `fastboot getvar unlocked` are **not** handled by
  Route 2 (that is Route 3 / `kaeru` territory).

## Cost

Every time `boot_a`/`boot_b` (or a chained `vbmeta`) is rebuilt, the
top-level `vbmeta` must be re-generated with the same key, otherwise the
locked-mode check rejects it. `scripts/build_route2.py` automates this.
