#!/usr/bin/env bash
# Rescue: restore stock lk_a + vbmeta_a from the RSA-2048 backup and
# reboot into slot _b. Dry-run by default; --apply actually flashes.
#
# Usage:
#   ./scripts/rescue.sh [--apply] [--backup-dir DIR]
#
# The restore goes through the backup's restore.sh, which extracts each
# image and verifies its uncompressed SHA-256 before flashing. vbmeta_a
# is restored first and lk_a second, then set_active b + reboot.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_DIR="${CHOPIN_BACKUP:-$REPO_ROOT/../chopin-backup-20261227-rsa2048}"
APPLY=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply) APPLY=1; shift ;;
        --backup-dir) BACKUP_DIR="$2"; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

RESTORE="$BACKUP_DIR/restore.sh"
[[ -x "$RESTORE" ]] || { echo "missing $RESTORE -- backup not found" >&2; exit 1; }

if [[ "$APPLY" == 1 ]]; then
    echo ">>> restoring stock vbmeta_a + lk_a from $BACKUP_DIR"
    "$RESTORE" fastboot-flash --apply vbmeta_a lk_a
    fastboot set_active b
    fastboot reboot
    echo "Rebooted into slot _b. Verify:"
    echo "  adb shell sha256sum /dev/block/by-name/lk_a      # abae072b…04740"
    echo "  adb shell sha256sum /dev/block/by-name/vbmeta_a  # c17dbe7d…93fe"
else
    echo "[DRY-RUN] would run:"
    echo "  $RESTORE fastboot-flash --apply vbmeta_a lk_a"
    echo "  fastboot set_active b && fastboot reboot"
    echo "Dry-run preview from restore.sh:"
    "$RESTORE" fastboot-flash vbmeta_a lk_a
fi
