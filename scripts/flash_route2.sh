#!/usr/bin/env bash
# Flash the Route-2 pseudo-lock images to the INACTIVE slot only.
#
# The device is expected to be running slot _b, so only _a is flashed.
# If lk_a fails, the 2022 preloader's ab_bootcheck decrements `tries` and
# the 5 s watchdog falls back to _b -- a bad lk_a cannot brick the phone.
#
# Usage:
#   ./scripts/flash_route2.sh                # dry run (default, no flashing)
#   ./scripts/flash_route2.sh --apply        # flash lk_a + vbmeta_a, then
#                                            # set_active a and reboot
#   ./scripts/flash_route2.sh --apply --mode wrap
#   ./scripts/flash_route2.sh --apply --slot b   # only if running on _a
#
# Safety: the script refuses to flash the currently running slot, and it
# verifies out/SHA256SUMS before touching the device.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO_ROOT/out"
APPLY=0
MODE="override"
SLOT="a"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply) APPLY=1; shift ;;
        --mode)  MODE="$2"; shift 2 ;;
        --slot)  SLOT="$2"; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

# The builder produces _a images; --slot selects which physical slot they
# are flashed into (default _a, the inactive slot while running on _b).
LK_IMG="$OUT_DIR/lk_a_patched_${MODE}.img"
VB_IMG="$OUT_DIR/vbmeta_a_new.img"

[[ -f "$LK_IMG" ]] || { echo "missing $LK_IMG -- run scripts/build_route2.py first" >&2; exit 1; }
[[ -f "$VB_IMG" ]] || { echo "missing $VB_IMG -- run scripts/build_route2.py first" >&2; exit 1; }

echo "== verifying out/SHA256SUMS =="
(cd "$OUT_DIR" && sha256sum -c SHA256SUMS)

echo "== fastboot devices =="
fastboot devices

CURRENT_SLOT="$(fastboot getvar current-slot 2>/dev/null | awk 'NR==1 {print $2}')"
echo "current slot: _${CURRENT_SLOT}"
if [[ "_${CURRENT_SLOT}" == "_${SLOT}" ]]; then
    echo "REFUSING: target slot _${SLOT} is the running slot!" >&2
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

flash "lk_${SLOT}" "$LK_IMG"
flash "vbmeta_${SLOT}" "$VB_IMG"

if [[ "$APPLY" == 1 ]]; then
    fastboot set_active "$SLOT"
    fastboot reboot
    echo "Rebooted into slot _${SLOT}. Check: adb shell cat /proc/cmdline"
    echo "Expected: androidboot.vbmeta.device_state=locked, verifiedbootstate=green"
else
    echo "dry run only -- add --apply to flash"
fi
