# Flash plan (Route 2, slot `_a` only)

Goal: boot slot `_a` with the patched `lk_a` (OVERRIDE) + rebuilt
RSA-2048 `vbmeta_a`, while slot `_b` stays untouched as the fallback.
The device is currently on `_b` with stock images
(`lk_a`/`lk_b` = `abae072b…04740`, `vbmeta_a` = `c17dbe7d…93fe`).

## 0. Preconditions

- [ ] PC, USB cable, this repo, and the backup
      `../chopin-backup-20261227` present.
- [ ] Backup integrity checked once:
      `cd ../chopin-backup-20261227 && ./restore.sh verify`
- [ ] Build outputs present and verified (they are committed in `out/`):
      ```bash
      python3 scripts/verify_route2.py        # expect: ALL CHECKS PASSED
      (cd out && sha256sum -c SHA256SUMS)     # expect: 3 x OK
      ```
      Rebuilding is optional — it is byte-for-byte reproducible.
- [ ] Phone on slot `_b`:
      `adb shell getprop ro.boot.slot_suffix` → `_b`
- [ ] Battery > 50%. Do not interrupt power or USB during the flash.

## 1. Enter fastboot

```bash
adb reboot bootloader
# wait until:
fastboot devices        # expect: ibrgxwnbw4hmmznr  fastboot
fastboot getvar current-slot   # expect: b
```

If the phone does not enter fastboot, power off and hold
**Volume Down + Power** until the fastboot screen appears.

## 2. Dry run first

```bash
./scripts/flash_route2.sh
```

Expected output: SHA-256 checks OK, `current slot: _b`, then
`[DRY-RUN] fastboot flash vbmeta_a …` and
`[DRY-RUN] fastboot flash lk_a …`, and nothing is written.

## 3. Apply

```bash
./scripts/flash_route2.sh --apply
# or, if the OVERRIDE cert2 is rejected by the preloader:
./scripts/flash_route2.sh --apply --mode wrap
```

What it does, in order: verify `out/SHA256SUMS` → refuse if the
current slot is `_a` → `fastboot flash vbmeta_a` → `fastboot flash lk_a`
(the commit step) → `fastboot set_active a` → `fastboot reboot`.
Flashing `vbmeta_a` first means an interrupted flash leaves
old `lk` + new `vbmeta`, which falls back to unlocked mode — never a
half-patched `lk`.

## 4. Post-boot verification

```bash
adb wait-for-device
adb shell getprop ro.boot.slot_suffix        # expect: _a
adb shell cat /proc/cmdline                  # check below
adb shell getprop ro.boot.verifiedbootstate  # expect: green
adb shell getprop ro.boot.vbmeta.device_state # expect: locked
```

`/proc/cmdline` must contain all of:

- `androidboot.vbmeta.device_state=locked`
- `androidboot.verifiedbootstate=green`
- `androidboot.vbmeta.digest=<non-empty 64-hex>` (plus `hash_alg`/`size`)
- `androidboot.veritymode=disabled` is still acceptable
  (`HASHTREE_DISABLED` skips dm-verity; this is expected)

Then confirm the hardware Root of Trust with a key-attestation tool
(e.g. `AttestDump`): expect `verifiedBootState = GREEN`,
`deviceLocked = true`, non-zero `verifiedBootKey` and
`verifiedBootHash`, and `osVersion`/`osPatchLevel` from the boot image.

`fastboot getvar unlocked` still reporting `yes` is **expected**:
only LK outputs are spoofed, `seccfg` still says `UNLOCK`, so fastboot
writes stay unrestricted.

## 5. If something looks wrong

| Symptom | Likely cause | Action |
|---|---|---|
| Phone reboots into `_b` by itself | `lk_a` failed preloader check or crashed; `ab_bootcheck` fell back | See [rescue-plan.md](rescue-plan.md) Tier 0/1 |
| Boots into `_a` but `device_state=unlocked` | LK took the unlocked fallback (vbmeta/pubkey mismatch) | Re-check `vbmeta_a` was flashed; try `--mode wrap` |
| Boots into `_a` but no `vbmeta.digest` | `avb_hal_verify_public_key` rejected the key | Rebuild and re-verify; do not flash again blindly |
| Fastboot unreachable | `lk_a`/`lk_b` problem (should not happen — `_b` untouched) | Rescue Tier 3 |

Never flash `lk_b` or `vbmeta_b` with the patched images, and never
flash both slots in one session — that removes the fallback.
