//
// SPDX-FileCopyrightText: 2025 Shomy <shomy@shomy.is-a.dev>
//                         2025 Roger Ortiz <roger@r0rt1z2.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include <arch/cache.h>
#include <stage1/common.h>
#include <stage1/lkloader.h>
#include <stage1/memory.h>

#define MAX_STAGE2_SIZE 128 * 1024

static inline void kaeru_stage1(void) {
    int ret = 0;
    void* kaeru_stage2 = NULL;

    dprintf("Hello from kaeru stage 1!\n");
    // Storage is already initialised by the time this hook runs.

    kaeru_stage2 = malloc(MAX_STAGE2_SIZE);

    if (kaeru_stage2 == NULL) {
        dprintf("kaeru stage 1 malloc failed\n");
        goto fail;
    }

    ret = load_kaeru_partition(kaeru_stage2, MAX_STAGE2_SIZE);
    if (ret <= 0 || ret > MAX_STAGE2_SIZE) {
        dprintf("Failed to load kaeru stage 2!\n");
        goto fail;
    }

    dprintf("Jumping to kaeru stage 2\n");
    ((void (*)(void))((uint32_t)kaeru_stage2 | 1))();

    return;

fail:
    if (kaeru_stage2) {
        free(kaeru_stage2);
    }

    // We failed to load stage 2, but that doesn't necessarily mean we
    // have to stop here.
    //
    // Invoke the original platform_init() to resume normal boot. This
    // means kaeru won't be available, but at least the device won't be
    // bricked.
    platform_init();
}

// bootstrap2 called us via a BL instruction. This would have
// executed the original platform_init(), but we take control
// instead.
//
// NOTE: platform_init() is a void function, so there is no
// return value to handle here.
__attribute__ ((section (".text.start"))) void main(void) {
    kaeru_stage1();
}