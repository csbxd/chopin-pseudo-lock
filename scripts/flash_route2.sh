#!/usr/bin/env bash
# Flash the Route-2 pseudo-lock images to slot _a only.
#
# The builder produces _a images and the device is expected to be running
# slot _b, so _a is always the target. If lk_a fails, the 2022 preloader's
# ab_bootcheck decrements `tries` and the 5 s watchdog falls back to _b --
# a bad lk_a cannot brick the phone.
#
# Usage:
#   ./scripts/flash_route2.sh                # dry run (default, no flashing)
#   ./scripts/flash_route2.sh --apply        # flash vbmeta_a + lk_a, then
#                                            # set_active a and reboot
#   ./scripts/flash_route2.sh --apply --mode wrap
#
# Safety: the script refuses to run if the device is on slot _a, and it
# verifies out/SHA256SUMS before touching the device. vbmeta_a is flashed
# first and lk_a last, so lk_a is the "commit" step: an interrupted flash
# leaves old lk + new vbmeta (unlocked fallback), never a half-patched lk.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO_ROOT/out"
SLOT="a"
APPLY=0
MODE="override"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply) APPLY=1; shift ;;
        --mode)
            MODE="$2"; shift 2
            [[ "$MODE" == "override" || "$MODE" == "wrap" ]] || {
                echo "invalid --mode '$MODE' (expected override|wrap)" >&2; exit 2; } ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

LK_IMG="$OUT_DIR/lk_a_patched_${MODE}.img"
VB_IMG="$OUT_DIR/vbmeta_a_new.img"

[[ -f "$LK_IMG" ]] || { echo "missing $LK_IMG -- run scripts/build_route2.py first" >&2; exit 1; }
[[ -f "$VB_IMG" ]] || { echo "missing $VB_IMG -- run scripts/build_route2.py first" >&2; exit 1; }

echo "== verifying out/SHA256SUMS =="
(cd "$OUT_DIR" && sha256sum -c SHA256SUMS)

echo "== fastboot devices =="
fastboot devices

# `fastboot getvar current-slot` prints the result on stderr (this build):
#   current-slot: b
#   Finished. Total time: 0.000s
# Take the last field of the last matching line.
CURRENT_SLOT="$(fastboot getvar current-slot 2>&1 \
    | grep -i 'current-slot:' | tail -n 1 | awk '{print $NF}' || true)"
echo "current slot: _${CURRENT_SLOT}"
if [[ -z "$CURRENT_SLOT" || "$CURRENT_SLOT" == "$SLOT" ]]; then
    echo "REFUSING: target slot _${SLOT} is the running slot (or unknown)!" >&2
    exit 1
fi

flash() {
    if [[ "$APPLY" == 1 ]]; then
        echo ">>> fastboot flash $1 $2"
        fastboot flash "$1" "$2"
    else
        echo "[DRY-RUN] fastboot flash $1 $2"
    fi
}

flash "vbmeta_${SLOT}" "$VB_IMG"
flash "lk_${SLOT}" "$LK_IMG"

if [[ "$APPLY" == 1 ]]; then
    fastboot set_active "$SLOT"
    fastboot reboot
    echo "Rebooted into slot _${SLOT}. Check: adb shell cat /proc/cmdline"
    echo "Expected: androidboot.vbmeta.device_state=locked, verifiedbootstate=green"
else
    echo "dry run only -- add --apply to flash"
fi
