# Verification log (2026-12-27, RSA-2048 single-key release — files only)

Device: `chopin` (`ibrgxwnbw4hmmznr`), running slot `_b`,
kernel `6.18.67-android17-6-csbxd`. Inputs come from
`../chopin-backup-20261227-rsa2048` (79/79 partitions verified
on-device, `EXACT_MATCH`; `SHA256SUMS` 101 items OK).

## Measured facts (this session)

* Stock `lk_a` and `lk_b` are byte-identical:
  `abae072b56740da7babe55bbc1bd1822107c6b326a1d7fd278ad9ba771f04740`.
* The AVB chain is now signed by **one RSA-2048 key** (`keys/vbmeta.pem`,
  avbtool public-key SHA1 `abd7edd16fc634b18cd871111744d8432246b135`):
  top-level `vbmeta` (flags `0`, rollback `0`), `boot`,
  `vbmeta_system` and `vbmeta_vendor` (rollback `1796083200`) all use
  it. `veritymode=enforcing`; `/proc/cmdline` still says
  `device_state=unlocked` / `verifiedbootstate=orange` because the
  stock LK has not yet been patched.
* LK load base `0x48200000`, MTK header 512 bytes, so
  `file offset = VA − 0x48200000 + 0x200`. All patch offsets were
  confirmed by Capstone disassembly of the backup `lk_a.img`; the
  six fenrir `chopin` patterns hit exactly (`disable_vfy_policy` ×17,
  `disable_vfy_policy_ro` ×3, the other four ×1 each).
* The OEM public-key table lives at VA `0x483770c0` (pointer chain
  `0x48262580` → `0x48377540` → `0x483770c0`); `avb_hal_verify_public_key`
  (`0x4826247a`) requires a 256-byte modulus (`cmp.w r7, #0x100`).
  The 256 bytes after the table hold another pointer table, so an
  RSA-4096 (512-byte) modulus cannot be substituted there — RSA-2048
  is required for this static-patch route.

## Build

```
$ python3 scripts/build_route2.py
stock lk_a: abae072b56740da7babe55bbc1bd1822107c6b326a1d7fd278ad9ba771f04740
  lk_a_patched_override.img      8388608 bytes  f1b452760564aa4b4ad9b9b334cf4f05f68253e35dd804ca6e7f97c5e9462ee5
  lk_a_patched_wrap.img          8388608 bytes  2364547a64e80158a90199b6d9c450d345d975971a8fd84714b80c994eb134bd
  vbmeta_a_new.img               8388608 bytes  99e4e79bf2c4627d41525cfcfb41238dd4398ee660b2ef3b960b0bb6dadb534f
```

Notable: `vbmeta_a_new.img` is **byte-identical to the `vbmeta_a`
already on the device** (`99e4e79b…`). Rebuilding the top-level
`vbmeta` from the same key reproduces the current release exactly,
so flashing it changes nothing — only `lk_a` is new. The builder
preserves the source `vbmeta`'s `flags` (0) and `rollback_index`.

## Verify

```
$ python3 scripts/verify_route2.py
...
ALL CHECKS PASSED        (31 checks, exit code 0)
```

Checks cover: patch bytes, policy-table zeroing, OEM public-key table
== RSA modulus of `vbmeta.pem`, `liblk` parsing, forged `cert2`
hashes (OVERRIDE `[0]` block and WRAP second certificate), and the
rebuilt `vbmeta` (RSA-2048, flags/rollback preserved from the source,
key SHA1 appearing 4 times: top level + 3 chain descriptors).

Independent chain check (not via the builder):

```
$ avbtool.py verify_image --image vbmeta.img --follow_chain_partitions
vbmeta: Successfully verified SHA256_RSA2048 vbmeta struct in vbmeta.img
vbmeta: Successfully verified footer and SHA256_RSA2048 vbmeta struct in boot.img
boot:   Successfully verified sha256 hash of boot.img ...
vbmeta: Successfully verified SHA256_RSA2048 vbmeta struct in vbmeta_system.img
```

(`product.img` is reported missing only because `vbmeta_system`'s
hashtree descriptor references the `super` logical partition, which
is not present as a standalone file.)

## Extra evidence

* Patched vs. stock `lk_a`: 136,570 differing bytes. The patches
  themselves are only 20 bytes + 256 pubkey bytes; the rest is the
  `cert2` growth (957 → 1047 bytes for OVERRIDE) shifting the following
  partitions in `_rebuild_contents`.
* Capstone on the patched image: `0x48227610: movs r2, #0`,
  `0x482757ce: movs r3, #1`, `0x48254250: movs r3, #0`,
  `0x482630d6: nop`.
* After building, the device was re-checked and is still untouched:
  slot `_b`, `lk_a` on device still hashes to the stock
  `abae072b…04740`. **Nothing was flashed.**

## On-device flash results (2026-12-27)

* **OVERRIDE `lk_a` (2026-12-27, upstream bare `[0]`)**: flashed,
  `set_active a`, rebooted — rejected by stock preloader (`0x247de0`
  `mode=1` stepped into bare `0xA0`'s primitive OID/hash bytes) and fell
  back to `_b`.
* **OVERRIDE `lk_a` (2026-12-29, fixed `SEQUENCE { [0] { ... } }`, 1049B)**:
  flashed `out/lk_a_kaeru_override.img` (`7dee4ef4…be58`) to `lk_a` with
  stock preloader untouched — booted `_a` on first try into Fastboot
  (`current-slot=a`, `kaeru-late-init=1`, `kaeru-route2=1`,
  `kaeru-bcb=ok`, `oem partitions`, `fastboot fetch lk_a` exact match)
  and Android (`locked`/`green`, full `vbmeta.{hash_alg,size,digest}` in
  both `/proc/cmdline` and DT, clean `adb reboot` → `bootreason=reboot`).
* **WRAP `lk_a`**: flashed, booted into `_a` in ~20 s.
  `/proc/cmdline`: `androidboot.vbmeta.device_state=locked`,
  `androidboot.verifiedbootstate=green`, `veritymode=enforcing`.
  `lk_b` untouched (stock `abae072b…`).
* **MITEE key attestation** (custom probe APK, EC P-256 key with
  attestation challenge, TEE security level, keymaster v4):
  * `verifiedBootState = 0 (VERIFIED)`, `deviceLocked = true`
  * `verifiedBootKey = c21e0edc…ecf26` (32 bytes, non-zero) — equals
    SHA-256 of the RSA-2048 modulus of `vbmeta.pem`
  * `verifiedBootHash = 523d7fa9…b13ba5a` (32 bytes) — equals
    `ro.boot.vbmeta.digest`
  * `osVersion = 170000`, `osPatchLevel = 202612`
* Note: `/proc/cmdline` still lacks `vbmeta.digest` / `hash_alg` /
  `size` — LK writes the forced `locked`/`green` state but does not
  emit the digest; `first_stage_init` mounts `super` using the digest
  computed from the `vbmeta` image itself. The MITEE Root of Trust,
  however, carries the real (non-zero) key and hash, which is what
  key attestation reports.
* `vbmeta.digest` fix attempts (2026-12-27, both reverted): forcing
  the `tbb` index at `0x482630ea` to `1` booted but still emitted no
  digest (the digest block returns early on a descriptor lookup);
  forcing index `4` crashed `lk_a` (no boot, no fastboot). The
  digest emission is gated by more than this index, so the shipped
  build keeps the original six patches + public-key replacement.
