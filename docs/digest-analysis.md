# Why `/proc/cmdline` lacks `vbmeta.digest` — full analysis

Question: after the WRAP pseudo-lock boots `_a` with
`device_state=locked` / `verifiedbootstate=green`, why is there no
`androidboot.vbmeta.digest` / `hash_alg` / `size` in `/proc/cmdline`?
MITEE key attestation is fully green, so the Root of Trust is real;
only the cmdline digest is missing.

## Reference implementation

The function is AOSP `libavb/avb_cmdline.c:avb_append_options`
(U-Boot mirror, fetched for reference). Its order is:

1. `androidboot.vbmeta.device` (+ `public_key_digest`)
2. `androidboot.vbmeta.avb_version`
3. `androidboot.vbmeta.device_state` (via `read_is_device_unlocked`)
4. **switch on `algorithm_type`**: SHA256_* → write `hash_alg=sha256`,
   `size=<sum of vbmeta_image sizes>`, `digest=<SHA-256 over the
   vbmeta images>`; SHA512_* → same with SHA-512.
5. `veritymode` / `veritymode.managed` / `invalidate_on_error` /
   `restart_on_corruption`.

## What the chopin LK binary does

The function is at `0x48263034` (entry, `push.w`). After writing
`device_state` (`0x482630e2`), it executes:

```
0x482630ea: ldr  r3, [sp, #0xd0]     ; first stack argument
0x482630ec: cmp  r3, #7
0x482630ee: bhi  #0x48263232         ; -> veritymode only, no digest
0x482630f2: tbb  [pc, r3]            ; cases 0..7 -> digest blocks
```

Jump table (`0x482630f6`): cases 0–3 → `0x482631b0` (descriptor loop,
then `hash_alg`/`size`/`digest` writes), cases 4–6 → `0x48263146`
(`snprintf`-formatted digest block), case 7 → `0x4826312e`.

On this device the index is always > 7, so `bhi` always skips the
digest blocks — including with the stock LK. The first stack argument
is not `algorithm_type` (which would be 1 for SHA256_RSA2048); it is
a pointer-sized value (e.g. `public_key_data` / `public_key_length`
= 520 in the reference signature order), so the digest switch is
effectively dead code in this LK build.

## Attempts (all flashed to `_a` only, `_b` untouched)

| Patch | Result |
|---|---|
| `movs r3, #1` at `0x482630ea` | Boots, but still no digest — the case 0–3 block returns early on a descriptor lookup before writing |
| `movs r3, #4` at `0x482630ea` | `lk_a` crashes: no boot, no fastboot (needed manual fastboot entry) |
| `ldr r3, [sp, #0xd4]` at `0x482630ea` | No boot (24 polls, no device) |
| `ldr r3, [sp, #0x10]; ldr r3, [r3, #0x1c]` (read `algorithm_type` from the header) | No boot (24 polls, then fastboot) |

All three were reverted. The shipped build keeps the original six
patches + public-key replacement and boots `_a` with locked/green
cmdline and full MITEE attestation.

## Proper fix paths

1. **Understand the descriptor lookup.** The case 0–3 block walks an
   array at `sb` (`[sb, #8]` = count, stride 16, match on `[r3, #8]`)
   and returns early when nothing matches. Identifying that array
   (probably `slot_data->vbmeta_images` searched by a field the
   caller left unset) tells exactly what condition to force.
2. **Hook instead of static patch.** The `kaeru` payload approach
   (hook `avb_append_options` / `load_and_verify_vbmeta` in C) can
   append the three options itself using the already-computed global
   digest buffer (`0x4837b9fc`, also used by
   `send_root_of_trust_info`). This is the Route-3 direction.
3. **Code cave.** Append `hash_alg`/`size`/`digest` after the
   `device_state` write by jumping into a free cave with the digest
   hex already computed by `avb_slot_verify_data_calculate_vbmeta_digest`
   (helper at `0x48262dfc` callers). Needs a verified-free cave and a
   trampoline — highest risk, last resort.

Until one of these lands, `first_stage_init` mounts `super` using the
digest recomputed from the `vbmeta` image itself, and MITEE key
attestation reports the real `VERIFIED` / `deviceLocked=true` /
non-zero `verifiedBootKey` / `verifiedBootHash`.
