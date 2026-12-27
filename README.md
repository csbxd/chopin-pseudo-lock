# chopin-pseudo-lock

Pseudo-lock (fake "locked bootloader") for the Redmi Note 10 Pro
(`chopin`, MT6891) running Android 17 / GKI 6.18.

**Route 2 first**: static LK patch + self-signed AVB closed loop.
See [docs/route2-design.md](docs/route2-design.md) for the design and
[docs/verification.md](docs/verification.md) for the measured evidence.

> Status: all files prepared, **nothing flashed yet**. The device is
> still running the stock `lk_b` on slot `_b`.

## Quick start

```bash
# 1. Build the patched lk_a (cert2 OVERRIDE + WRAP) and the new vbmeta_a
python3 scripts/build_route2.py

# 2. Verify the outputs without touching the device
python3 scripts/verify_route2.py

# 3. Preview the flash (dry run, default)
./scripts/flash_route2.sh

# 4. Actually flash the inactive slot _a and reboot into it
./scripts/flash_route2.sh --apply
```

Requirements: Python 3.10+, `zstd`, `openssl`, and the packages in
`requirements.txt` (`pyasn1`, `cryptography`, `capstone`). The stock
images are read from the sibling backup directory
`../chopin-backup-20261227-rsa2048` (override with `--backup-dir`).

## Layout

| Path | What |
|------|------|
| `keys/vbmeta.pem` | RSA-2048 single release key signing `vbmeta` / `boot` / `vbmeta_system` / `vbmeta_vendor` |
| `scripts/build_route2.py` | patch `lk_a`, apply `cert2` bypass, rebuild `vbmeta` |
| `scripts/verify_route2.py` | independent checks of the outputs in `out/` |
| `scripts/flash_route2.sh` | dry-run by default; `--apply` flashes `_a` and reboots |
| `scripts/rescue.sh` | dry-run by default; `--apply` restores stock `lk_a` + `vbmeta_a` and reboots into `_b` |
| `third_party/` | vendored `liblk`, `lkpatcher/cert_bypass.py`, AOSP `avbtool.py` |
| `out/` | build outputs + `SHA256SUMS` + `build-report.json` (committed) |
| `docs/` | design notes, verification log, [flash plan](docs/flash-plan.md), [rescue plan](docs/rescue-plan.md) |

## Expected result after flashing

* `adb shell cat /proc/cmdline` shows
  `androidboot.vbmeta.device_state=locked` and
  `androidboot.verifiedbootstate=green`, plus a real `vbmeta.digest`.
* MITEE key attestation reports `verifiedBootState = GREEN`,
  `deviceLocked = true`, non-zero `verifiedBootKey` / `verifiedBootHash`.
* Fastboot writes still work (only LK outputs are spoofed).

If `lk_a` fails to boot, the preloader falls back to `_b` automatically.
