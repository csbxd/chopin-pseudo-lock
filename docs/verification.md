# Verification log (2026-12-27, files only — nothing flashed yet)

Device: `chopin` (`ibrgxwnbw4hmmznr`), running slot `_b`,
kernel `6.18.67-android17-6-maybe-dirty-4k`. All inputs come from
`../chopin-backup-20261227` (79/79 partitions verified on-device).

## Measured facts (this session)

* Stock `lk_a` and `lk_b` are byte-identical:
  `abae072b56740da7babe55bbc1bd1822107c6b326a1d7fd278ad9ba771f04740`.
* `lk` image contains two partitions: `lk` (1,539,000 bytes) and
  `lk_main_dtb` (201,784 bytes); both have a `cert2` and both match
  their hashes in the stock image.
* LK load base `0x48200000`, MTK header 512 bytes, so
  `file offset = VA − 0x48200000 + 0x200`. All patch offsets below were
  confirmed by Capstone disassembly of the backup `lk_a.img`.
* The six fenrir `chopin` patterns hit exactly: `disable_vfy_policy`
  ×17, `disable_vfy_policy_ro` ×3, the other four ×1 each.
* The OEM public-key table lives at VA `0x483770c0` (pointer chain
  `0x48262580` → `0x48377540` → `0x483770c0`); `avb_hal_verify_public_key`
  (`0x4826247a`) requires a 256-byte modulus (`cmp.w r7, #0x100`).
* Current AVB chain: top-level `vbmeta` is RSA-4096 (`flags=1`,
  rollback 0, chain descriptors `boot:1`, `vbmeta_system:2`,
  `vbmeta_vendor:3`); `boot`, `vbmeta_system` and `vbmeta_vendor` are
  already RSA-2048 with key `avb-test.pem` (public-key SHA1
  `cdbb77177f731920bbe0a0f94f84d9038ae0617d`).
* A chain descriptor's public key is the 520-byte
  `AvbRSAPublicKeyHeader` binary, **not** PEM text
  (`avbtool extract_public_key` output, SHA1 `cdbb7717…`).

## Build

```
$ python3 scripts/build_route2.py
stock lk_a: abae072b56740da7babe55bbc1bd1822107c6b326a1d7fd278ad9ba771f04740
  lk_a_patched_override.img      8388608 bytes  2d8cc368358504f842d5da8c2cb77cf021c42a6ce433c0bfec66da86793ecaeb
  lk_a_patched_wrap.img          8388608 bytes  402b15cd161345660157e89ee100a0f2c5453d609ad017c11dfe3d6ef3d18dc3
  vbmeta_a_new.img               8388608 bytes  c6db9da980b2e0b44a59598aec2b30056853725ed7222bce4dcc0b3df9b799d6
```

## Verify

```
$ python3 scripts/verify_route2.py
...
ALL CHECKS PASSED        (31 checks, exit code 0)
```

Checks cover: patch bytes, policy-table zeroing, OEM public-key table
== RSA modulus of `avb-test.pem`, `liblk` parsing, forged `cert2`
hashes (OVERRIDE `[0]` block and WRAP second certificate), and the
rebuilt `vbmeta` (RSA-2048, flags=1, rollback 0, key SHA1 appearing
4 times: top level + 3 chain descriptors).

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

## Still to verify on the device (next step)

Flash only `lk_a` + `vbmeta_a` (OVERRIDE), reboot into `_a`, then check
`/proc/cmdline` and MITEE key attestation. If `lk_a` fails, the
preloader falls back to `_b` automatically.
