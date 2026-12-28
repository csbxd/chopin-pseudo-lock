//
// SPDX-FileCopyrightText: 2026 csbxd
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Redmi Note 10 Pro / POCO X3 GT (chopin, MT6891) board support for kaeru.
//

#include <board_ops.h>

// RSA-2048 modulus of the single-key release signing key (vbmeta.pem),
// used to replace the OEM public-key table so LK really verifies the
// self-signed vbmeta chain (see the static Route 2 build).
static const uint8_t vbmeta_modulus[256] = {
#include "vbmeta_modulus.inc"
};

// get_vfy_policy table (fenrir 'disable_vfy_policy' /
// 'disable_vfy_policy_ro' ranges, measured on this LK build). The
// function reads these entries at runtime, so zeroing them from
// board_early_init is equivalent to the static table patch.
#define VFY_POLICY_TABLE_START 0x4833B5B8u
#define VFY_POLICY_TABLE_END   0x4833B7CCu

// sec_get_lock_state_adapter trampoline: b.w #0x482748ec. Redirecting
// it to kaeru's get_lock_state() makes every lock-state consumer in
// LK report the spoofed state. The veneer lives in BSS (written at
// runtime, past the end of the stage1 blob).
#define LOCK_STATE_TRAMPOLINE 0x48227744u
#define LOCK_STATE_VENEER     0x48377FB8u

static int chopin_get_lock_state(uint32_t *lock_state) {
    *lock_state = LKS_LOCK;
    return 0;
}

static void hook_lock_state(void) {
    // ldr.w ip, [pc, #4] ; bx ip ; nop ; .word target|1
    WRITE32(LOCK_STATE_VENEER,     0xC004F8DF);
    WRITE16(LOCK_STATE_VENEER + 4, 0x4760);
    WRITE16(LOCK_STATE_VENEER + 6, 0xBF00);
    WRITE32(LOCK_STATE_VENEER + 8, (uint32_t)chopin_get_lock_state | 1);

    // Replace the trampoline's b.w with a b.w to the veneer
    // (encoding computed offline with a Capstone oracle).
    WRITE16(LOCK_STATE_TRAMPOLINE, 0xF150);
    WRITE16(LOCK_STATE_TRAMPOLINE + 2, 0xBC38);
    arch_clean_cache_range(LOCK_STATE_TRAMPOLINE, 4);
    printf("Hooked sec_get_lock_state_adapter -> %p (always locked)\n",
           (void *)chopin_get_lock_state);
}

void board_early_init(void) {
    printf("Entering early init for Redmi Note 10 Pro / POCO X3 GT (chopin)\n");

    for (uint32_t addr = VFY_POLICY_TABLE_START; addr < VFY_POLICY_TABLE_END;
         addr += 4) {
        WRITE32(addr, 0);
    }
    printf("Zeroed get_vfy_policy table 0x%08X..0x%08X\n",
           VFY_POLICY_TABLE_START, VFY_POLICY_TABLE_END);

    hook_lock_state();
}

void board_late_init(void) {
    printf("Entering late init for Redmi Note 10 Pro / POCO X3 GT (chopin)\n");
}
