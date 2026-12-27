# Rescue plan (restore the stock state)

The only partitions ever written by the Route-2 flash are `lk_a` and
`vbmeta_a`. Slot `_b` is never touched, so in almost every failure
the phone recovers by itself. Work through the tiers in order — do
not skip ahead.

Stock reference hashes (from `../chopin-backup-20261227`):

| Partition | Stock SHA-256 |
|---|---|
| `lk_a` / `lk_b` | `abae072b56740da7babe55bbc1bd1822107c6b326a1d7fd278ad9ba771f04740` |
| `vbmeta_a` / `vbmeta_b` | `c17dbe7df7e3960587af92a70c58b3f1f6cd2824ed65c37fcc9899b6b20393fe` |

## Tier 0 — automatic fallback (do nothing)

If `lk_a` fails the preloader `cert2` check or crashes, the 2022
preloader's `ab_bootcheck` decrements `tries` and the 5 s watchdog
reboots into `_b`. Symptoms: the phone boots on its own into the
normal system, `ro.boot.slot_suffix` = `_b`. Wait for 2–3 boot cycles
before touching anything. If it lands on `_b`, you are safe; the
patched `_a` can be retried with `--mode wrap` or restored (Tier 1).

## Tier 1 — fastboot works: restore stock `lk_a` + `vbmeta_a`

Use the rescue script (dry-run by default):

```bash
./scripts/rescue.sh                 # dry run: prints the commands
./scripts/rescue.sh --apply         # restores stock _a, set_active b, reboot
```

It restores `vbmeta_a` first and `lk_a` second from
`../chopin-backup-20261227` (via `restore.sh fastboot-flash --apply`,
which re-verifies every image's SHA-256 before flashing), then
`fastboot set_active b` and reboots. After reboot, verify:

```bash
adb shell getprop ro.boot.slot_suffix            # expect: _b
adb shell sha256sum /dev/block/by-name/lk_a      # expect: abae072b…
adb shell sha256sum /dev/block/by-name/vbmeta_a  # expect: c17dbe7d…
adb shell cat /proc/cmdline                      # expect: unlocked / orange
```

## Tier 2 — fastboot works but `_a` still fails after Tier 1

Restore the rest of the `_a` boot chain from the backup (all
`restore.sh` commands are dry-run unless `--apply` is given):

```bash
cd ../chopin-backup-20261227
./restore.sh fastboot-flash --apply boot_a dtbo_a vendor_boot_a vbmeta_system_a vbmeta_vendor_a
fastboot set_active b && fastboot reboot
```

`super` is **not** involved in this flash and must not be restored
unless `super` itself was corrupted (it was not — only `lk_a` and
`vbmeta_a` were written). If `super` ever does need restoring:

```bash
./restore.sh make-super-sparse /tmp/super_restore.simg
fastboot flash super /tmp/super_restore.simg
```

## Tier 3 — fastboot unreachable (last resort)

Only plausible if both `lk` slots are bad, which this flash cannot
cause (`lk_b` is never written). Recovery then needs the preloader
level: the backup contains `preloader_raw_a/b` and the full UFS Boot
LUNs `sda`/`sdb`, restorable in BROM mode via MTKClient. This is a
last resort — do not touch `sda`/`sdb`, `nvram`, `nvdata`, `nvcfg`,
`persist`, `protect1/2`, `proinfo` or `seccfg` in normal rescue work;
`restore.sh` refuses those without `--allow-sensitive` for a reason.

## Rules

- Restore in the order `vbmeta_a` → `lk_a` (and `set_active b` at
  the end), mirroring the flash plan.
- Always end on slot `_b` after a rescue, then verify the two stock
  hashes above before doing anything else.
- `userdata` was never backed up and is never touched by any of
  these steps.
