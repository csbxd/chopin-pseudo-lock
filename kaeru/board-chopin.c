//
// SPDX-FileCopyrightText: 2026 csbxd
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Redmi Note 10 Pro / POCO X3 GT (chopin, MT6891) board support for kaeru.
//
// v1: stage1/2 loading + verification-policy bypass only. Lock-state
// spoofing is intentionally not enabled yet: the LK build used here
// does not expose the get_env()/set_env() addresses kaeru's spoof
// control needs, and the stock lock-state getter patterns from other
// boards do not match this binary. See docs in the chopin-pseudo-lock
// repo for the static-patch route that already works on this device.
//

#include <board_ops.h>

// get_vfy_policy table (fenrir 'disable_vfy_policy' /
// 'disable_vfy_policy_ro' ranges, measured on this LK build). The
// function reads these entries at runtime, so zeroing them from
// board_early_init is equivalent to the static table patch.
#define VFY_POLICY_TABLE_START 0x4833B5B8u
#define VFY_POLICY_TABLE_END   0x4833B7CCu

void board_early_init(void) {
    printf("Entering early init for Redmi Note 10 Pro / POCO X3 GT (chopin)\n");

    for (uint32_t addr = VFY_POLICY_TABLE_START; addr < VFY_POLICY_TABLE_END;
         addr += 4) {
        WRITE32(addr, 0);
    }
    printf("Zeroed get_vfy_policy table 0x%08X..0x%08X\n",
           VFY_POLICY_TABLE_START, VFY_POLICY_TABLE_END);
}

void board_late_init(void) {
    printf("Entering late init for Redmi Note 10 Pro / POCO X3 GT (chopin)\n");
}
