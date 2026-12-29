//
// SPDX-FileCopyrightText: 2026 csbxd
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Redmi Note 10 Pro / POCO X3 GT (chopin, MT6891) board support for kaeru.
//

#include <board_ops.h>

#if defined(CONFIG_XIAOMI_CHOPIN_ROUTE2) && defined(CONFIG_SPOOF_SUPPORT)
#error "CONFIG_XIAOMI_CHOPIN_ROUTE2 and CONFIG_SPOOF_SUPPORT are mutually exclusive"
#endif

// Verified addresses on chopin stock lk_a (SHA-256 abae072b...04740):
//
// - get_vfy_policy (0x4821AF2C):
//     b508        push {r3, lr}
//     f7ff ff63   bl   0x4821adf8     ; get_sec_policy(idx)
//     f3c0 0040   ubfx r0, r0, #1, #1
//     bd08        pop  {r3, pc}
//
// - get_dl_policy (0x4821AF38):
//     b508        push {r3, lr}
//     f7ff ff5d   bl   0x4821adf8     ; get_sec_policy(idx)
//     f000 0001   and.w r0, r0, #1
//     bd08        pop  {r3, pc}
//
// Patching the accessors directly avoids modifying g_policy_table
// (0x4833B5BC, stride 0x1c, 23 entries) or the adjacent PWM MMIO base
// table (0x4833B5B0..0x4833B5B8: 0x11006010, 0x11006050, 0x11006090).
#define GET_VFY_POLICY_ADDR 0x4821AF2Cu
#define GET_DL_POLICY_ADDR  0x4821AF38u

// Modem image certificate/hash verification (ccci_ld_md_sec_ptr_hdr_verify).
// Forcing return 0 bypasses modem signature checks and frees its dead body
// (starting at +4) for 12-byte absolute veneers into heap-resident stage2.
#define CCCI_SEC_VERIFY_ADDR 0x48257EC4u
#define RECOVERY_VENEER_ADDR (CCCI_SEC_VERIFY_ADDR + 4u)

// Fastboot command dispatcher (0x4822CD24) security/lock skip branches:
//   0x4822CE2E: b970  cbnz r0, 0x4822ce4e  (skip when security gate fails)
//   0x4822CE38: b148  cbz  r0, 0x4822ce4e  (skip when lock check reports locked)
// NOPing both ensures fastboot commands stay unlocked even if lock state
// reports locked.
#define FASTBOOT_GATE_SEC_ADDR  0x4822CE2Eu
#define FASTBOOT_GATE_LOCK_ADDR 0x4822CE38u

// fastboot_init() registers stock "getvar:" (0x48230074) via
// `bl 0x4822c774` (`f7ff fa1a`) at 0x4822D33C. Because fastboot_register()
// prepends onto cmdlist (0x484A9020) and fastboot_init() runs after
// kaeru_early_init(), stock "getvar:" would shadow cmd_fetch.c's "getvar:"
// wrapper (which answers max-fetch-size / partition-size:* and forwards
// everything else to lk_getvar @ 0x48230074). NOPing this single BL when
// CONFIG_FASTBOOT_FETCH_COMMAND is enabled keeps kaeru's wrapper active.
#define FASTBOOT_REG_GETVAR_CALL_ADDR 0x4822D33Cu

// avb_cmdline_extract (0x482687d4), called from 0x48268e00 for:
//   - androidboot.vbmeta.hash_alg
//   - androidboot.vbmeta.size
//   - androidboot.vbmeta.digest
// copies each key=val into g_cmdline_entries (written to FDT
// /firmware/android/vbmeta.*) and then strips the parameter from
// slot_data->cmdline starting at 0x48268B80 (`cmp r6, r7` = 0x42be).
// Replacing 0x42be with `b 0x48268b4a` (0xe7e3) skips only the deletion,
// keeping both /proc/cmdline and /firmware/android/vbmeta.* intact across
// all boot modes (normal and recovery), even without the static Route-2
// patch.
#define KEEP_VBMETA_CMDLINE_ADDR 0x48268B80u

// boot_linux_fdt() checks boot header version via `bl 0x48253e40` at
// 0x4822B064 right before committing either cmdline buffer (0x4837D764 for
// header v0..v3, or 0x4837CF60 for header v4) into /chosen/bootargs.
// Wrapping that BL lets us flip androidboot.verifiedbootstate from "green"
// to "orange" on BOOTMODE_RECOVERY so recovery adbd / fastbootd stay
// unlocked while normal Android boots remain locked/green.
#define BOOTARGS_HDR_VER_CALL_ADDR 0x4822B064u
#define GET_HDR_VERSION_ADDR       0x48253E40u
#define CMDLINE_BUF1_ADDR          0x4837D764u
#define CMDLINE_BUF2_ADDR          0x4837CF60u
#define CMDLINE_BUF_SIZE           0x800u
#define CMDLINE_TAIL_PTR_ADDR      0x4833C4D8u

// Verified boot warning screens:
// - dm_verity_corruption (0x48268CB8): "Your device is corrupt" 5s halt/off
// - show_warning (0x482541B4): Orange/Yellow/Red state warning + delay/off
#define DM_VERITY_CORRUPTION_ADDR 0x48268CB8u
#define SHOW_WARNING_ADDR         0x482541B4u

#ifdef CONFIG_XIAOMI_CHOPIN_ROUTE2
// Route-2 pseudo-lock instruction sites (idempotent if already applied
// statically by scripts/build_route2.py):
//   0x48227610: 681a  ldr  r2, [r3]    -> 2200  movs r2, #0 (SMC bootState GREEN)
//   0x482757CE: 3b03  subs r3, #3      -> 2301  movs r3, #1 (TEE deviceLocked)
//   0x48254250: 681b  ldr  r3, [r3]    -> 2300  movs r3, #0 (verifiedbootstate green)
//   0x482630D6: bb3b  cbnz r3, ...     -> bf00  nop         (vbmeta.device_state locked)
//   0x483770C0: 256-byte big-endian RSA-2048 OEM public-key modulus table
#define FORCE_TEE_GREEN_ADDR      0x48227610u
#define SPOOF_DEVICE_LOCKED_ADDR  0x482757CEu
#define FORCE_GREEN_STATE_ADDR    0x48254250u
#define SPOOF_LOCK_STATE_ADDR     0x482630D6u
#define OEM_PUBKEY_ADDR           0x483770C0u
#define OEM_PUBKEY_SIZE           256u
#endif

#ifdef CONFIG_SPOOF_SUPPORT
// sec_get_lock_state (0x482748EC), tail-called via 0x48227744 (`b.w 0x482748ec`)
// by all 7 lock-state consumers in chopin LK (avb_ops->read_is_device_unlocked,
// TEE SMC deviceLocked helper, AVB boot-state check, fastboot, sec_policy).
// Same ABI as upstream get_lock_state(uint32_t *lock_state).
#define SEC_GET_LOCK_STATE_ADDR 0x482748ECu

// load_and_verify_vbmeta() public-key trust checks:
//   0x482657A4: 429a       cmp   r2, r3          (chained key len)  -> 451b cmp r3, r3
//   0x48265AD0: f47f ae6b  bne.w 0x482657aa      (chained memcmp)   -> 2x nop
//   0x48265B42: 2b00       cmp   r3, #0          (main key trusted) -> 2301 movs r3, #1
#define AVB_CHAIN_KEY_LEN_ADDR  0x482657A4u
#define AVB_CHAIN_KEY_BNE_ADDR  0x48265AD0u
#define AVB_MAIN_KEY_TRUST_ADDR 0x48265B42u
#endif

static void install_veneer(uint32_t slot, void *target) {
    WRITE32(slot + 0u, 0xC004F8DFu);           // ldr.w ip, [pc, #4]
    WRITE16(slot + 4u, 0x4760u);               // bx ip
    WRITE16(slot + 6u, 0xBF00u);               // nop
    WRITE32(slot + 8u, (uint32_t)target | 1u); // .word target | 1
    arch_sync_cache_range(slot, 12u);
}

#ifdef CONFIG_XIAOMI_CHOPIN_ROUTE2
static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void apply_route2_patches(void) {
    if (READ16(FORCE_TEE_GREEN_ADDR) == 0x681Au) {
        PATCH_MEM(FORCE_TEE_GREEN_ADDR, 0x2200u);
        printf("Route-2: patched force_tee_green @ 0x%08X\n",
               FORCE_TEE_GREEN_ADDR);
    }

    if (READ16(SPOOF_DEVICE_LOCKED_ADDR) == 0x3B03u) {
        PATCH_MEM(SPOOF_DEVICE_LOCKED_ADDR, 0x2301u);
        printf("Route-2: patched spoof_device_locked @ 0x%08X\n",
               SPOOF_DEVICE_LOCKED_ADDR);
    }

    if (READ16(FORCE_GREEN_STATE_ADDR) == 0x681Bu) {
        PATCH_MEM(FORCE_GREEN_STATE_ADDR, 0x2300u);
        printf("Route-2: patched force_green_state @ 0x%08X\n",
               FORCE_GREEN_STATE_ADDR);
    }

    if (READ16(SPOOF_LOCK_STATE_ADDR) == 0xBB3Bu) {
        PATCH_MEM(SPOOF_LOCK_STATE_ADDR, 0xBF00u);
        printf("Route-2: patched spoof_lock_state @ 0x%08X\n",
               SPOOF_LOCK_STATE_ADDR);
    }

#ifdef CONFIG_XIAOMI_CHOPIN_OEM_PUBKEY
    static const char oem_key_hex[] = CONFIG_XIAOMI_CHOPIN_OEM_PUBKEY;
    if (sizeof(oem_key_hex) - 1u == OEM_PUBKEY_SIZE * 2u) {
        uint8_t key_buf[OEM_PUBKEY_SIZE];
        bool ok = true;
        for (size_t i = 0; i < OEM_PUBKEY_SIZE; i++) {
            int hi = hex_nibble(oem_key_hex[i * 2u]);
            int lo = hex_nibble(oem_key_hex[i * 2u + 1u]);
            if (hi < 0 || lo < 0) {
                ok = false;
                break;
            }
            key_buf[i] = (uint8_t)((hi << 4) | lo);
        }
        if (ok) {
            volatile uint8_t *dst = (volatile uint8_t *)(uintptr_t)OEM_PUBKEY_ADDR;
            for (size_t i = 0; i < OEM_PUBKEY_SIZE; i++)
                dst[i] = key_buf[i];
            arch_clean_invalidate_cache_range(OEM_PUBKEY_ADDR, OEM_PUBKEY_SIZE);
            printf("Route-2: patched OEM pubkey table @ 0x%08X (%u bytes)\n",
                   OEM_PUBKEY_ADDR, OEM_PUBKEY_SIZE);
        } else {
            printf("Route-2: invalid hex in CONFIG_XIAOMI_CHOPIN_OEM_PUBKEY\n");
        }
    } else if (sizeof(oem_key_hex) > 1u) {
        printf("Route-2: ignoring CONFIG_XIAOMI_CHOPIN_OEM_PUBKEY (len %u != %u)\n",
               (unsigned)(sizeof(oem_key_hex) - 1u), OEM_PUBKEY_SIZE * 2u);
    }
#endif
}
#endif

#ifdef CONFIG_SPOOF_SUPPORT
static void apply_spoof_patches(void) {
    if (READ16(SEC_GET_LOCK_STATE_ADDR) == 0xB1D0u &&
        READ16(SEC_GET_LOCK_STATE_ADDR + 2u) == 0xB510u &&
        READ16(SEC_GET_LOCK_STATE_ADDR + 4u) == 0x4604u &&
        READ16(SEC_GET_LOCK_STATE_ADDR + 6u) == 0xF7FFu) {
        install_veneer(SEC_GET_LOCK_STATE_ADDR, (void *)get_lock_state);
        printf("Spoof: hooked sec_get_lock_state @ 0x%08X -> get_lock_state\n",
               SEC_GET_LOCK_STATE_ADDR);
    }

    if (READ16(AVB_CHAIN_KEY_LEN_ADDR) == 0x429Au &&
        READ16(AVB_CHAIN_KEY_BNE_ADDR) == 0xF47Fu &&
        READ16(AVB_CHAIN_KEY_BNE_ADDR + 2u) == 0xAE6Bu &&
        READ16(AVB_MAIN_KEY_TRUST_ADDR) == 0x2B00u) {
        PATCH_MEM(AVB_CHAIN_KEY_LEN_ADDR, 0x451Bu);
        NOP(AVB_CHAIN_KEY_BNE_ADDR, 2);
        PATCH_MEM(AVB_MAIN_KEY_TRUST_ADDR, 0x2301u);
        printf("Spoof: patched AVB key checks @ 0x%08X / 0x%08X / 0x%08X\n",
               AVB_CHAIN_KEY_LEN_ADDR, AVB_CHAIN_KEY_BNE_ADDR,
               AVB_MAIN_KEY_TRUST_ADDR);
    }
}

FASTBOOT_CMD(bldr_spoof, "oem bldr_spoof", cmd_spoof_bootloader_lock, 0);
#endif

#ifdef CONFIG_XIAOMI_CHOPIN_STRIP_CLK_IGNORE_UNUSED
static bool cmdline_strip_token(char *buf, size_t cap, char **tail_ptr,
                                const char *token) {
    size_t len = 0;
    while (len < cap && buf[len] != '\0')
        len++;
    if (len == cap || token[0] == '\0')
        return false;

    bool removed = false;
    for (size_t i = 0; i < len;) {
        if (buf[i] == ' ' || (i && buf[i - 1] != ' ')) {
            i++;
            continue;
        }

        size_t n = 0;
        while (i + n < len && token[n] && buf[i + n] == token[n])
            n++;
        if (token[n] || (i + n < len && buf[i + n] != ' ')) {
            i++;
            continue;
        }

        // bootargs_init() uses "%s", so keep the next argument's leading space.
        size_t end = i + n;
        if (i)
            i--;
        else if (buf[end] == ' ')
            end++;

        size_t cut = end - i;
        for (size_t j = end; j <= len; j++)
            buf[j - cut] = buf[j];
        len -= cut;
        removed = true;
    }

    if (removed) {
        // LK's cmdline_append() (0x48230cc8) overwrites buf[len] with ' ' and
        // calls strncat(buf + len + 1, ...), relying on zero-filled BSS past
        // the NUL terminator. Zero the freed tail so later appends stay synced.
        for (size_t z = len; z < cap; z++)
            buf[z] = '\0';
        if (tail_ptr && (uintptr_t)*tail_ptr >= (uintptr_t)buf &&
            (uintptr_t)*tail_ptr < (uintptr_t)(buf + cap))
            *tail_ptr = buf + len;
    }
    return removed;
}
#endif

static uint32_t recovery_cmdline_hook(void) {
#if defined(CONFIG_RECOVERY_CMDLINE_PATCH)
    handle_recovery_boot();
#elif defined(CONFIG_SPOOF_SUPPORT)
    if (get_bootmode() == BOOTMODE_RECOVERY && is_spoofing_enabled()) {
        printf("Recovery boot detected, switching verifiedbootstate to orange\n");
        cmdline_replace((char *)(uintptr_t)CMDLINE_BUF1_ADDR,
                        "androidboot.verifiedbootstate=", "green", "orange");
        cmdline_replace((char *)(uintptr_t)CMDLINE_BUF2_ADDR,
                        "androidboot.verifiedbootstate=", "green", "orange");
    }
#else
    if (get_bootmode() == BOOTMODE_RECOVERY) {
        printf("Recovery boot detected, switching verifiedbootstate to orange\n");
        cmdline_replace((char *)(uintptr_t)CMDLINE_BUF1_ADDR,
                        "androidboot.verifiedbootstate=", "green", "orange");
        cmdline_replace((char *)(uintptr_t)CMDLINE_BUF2_ADDR,
                        "androidboot.verifiedbootstate=", "green", "orange");
    }
#endif
    return ((uint32_t (*)(void))(GET_HDR_VERSION_ADDR | 1u))();
}

void board_early_init(void) {
    printf("Entering early init for Redmi Note 10 Pro / POCO X3 GT (chopin)\n");

#ifdef CONFIG_XIAOMI_CHOPIN_STRIP_CLK_IGNORE_UNUSED
    if (cmdline_strip_token((char *)(uintptr_t)CMDLINE_BUF1_ADDR, CMDLINE_BUF_SIZE,
                            (char **)(uintptr_t)CMDLINE_TAIL_PTR_ADDR,
                            "clk_ignore_unused"))
        printf("Stripped clk_ignore_unused from early cmdline\n");
#endif

    if (READ16(GET_VFY_POLICY_ADDR) == 0xB508u &&
        READ16(GET_VFY_POLICY_ADDR + 2u) == 0xF7FFu &&
        READ16(GET_VFY_POLICY_ADDR + 4u) == 0xFF63u) {
        FORCE_RETURN(GET_VFY_POLICY_ADDR, 0);
        printf("Patched get_vfy_policy @ 0x%08X -> return 0\n",
               GET_VFY_POLICY_ADDR);
    }

    if (READ16(GET_DL_POLICY_ADDR) == 0xB508u &&
        READ16(GET_DL_POLICY_ADDR + 2u) == 0xF7FFu &&
        READ16(GET_DL_POLICY_ADDR + 4u) == 0xFF5Du) {
        FORCE_RETURN(GET_DL_POLICY_ADDR, 0);
        printf("Patched get_dl_policy @ 0x%08X -> return 0\n",
               GET_DL_POLICY_ADDR);
    }

    bool ccci_patched = false;
    if (READ16(CCCI_SEC_VERIFY_ADDR) == 0xE92Du &&
        READ16(CCCI_SEC_VERIFY_ADDR + 2u) == 0x41F0u &&
        READ16(CCCI_SEC_VERIFY_ADDR + 4u) == 0x460Au &&
        READ16(CCCI_SEC_VERIFY_ADDR + 6u) == 0x4604u) {
        FORCE_RETURN(CCCI_SEC_VERIFY_ADDR, 0);
        ccci_patched = true;
        printf("Patched ccci_ld_md_sec_ptr_hdr_verify @ 0x%08X -> return 0\n",
               CCCI_SEC_VERIFY_ADDR);
    }

    if (READ16(FASTBOOT_GATE_SEC_ADDR) == 0xB970u &&
        READ16(FASTBOOT_GATE_LOCK_ADDR) == 0xB148u) {
        NOP(FASTBOOT_GATE_SEC_ADDR, 1);
        NOP(FASTBOOT_GATE_LOCK_ADDR, 1);
        printf("Patched fastboot command lock gates @ 0x%08X / 0x%08X\n",
               FASTBOOT_GATE_SEC_ADDR, FASTBOOT_GATE_LOCK_ADDR);
    }

#ifdef CONFIG_FASTBOOT_FETCH_COMMAND
    if (READ16(FASTBOOT_REG_GETVAR_CALL_ADDR) == 0xF7FFu &&
        READ16(FASTBOOT_REG_GETVAR_CALL_ADDR + 2u) == 0xFA1Au) {
        NOP(FASTBOOT_REG_GETVAR_CALL_ADDR, 2);
        printf("Patched stock getvar registration @ 0x%08X for fastboot fetch\n",
               FASTBOOT_REG_GETVAR_CALL_ADDR);
    }
#endif

    if (READ16(KEEP_VBMETA_CMDLINE_ADDR) == 0x42BEu) {
        PATCH_MEM(KEEP_VBMETA_CMDLINE_ADDR, 0xE7E3u);
        printf("Patched avb_cmdline_extract @ 0x%08X to keep vbmeta cmdline\n",
               KEEP_VBMETA_CMDLINE_ADDR);
    }

#ifdef CONFIG_XIAOMI_CHOPIN_ROUTE2
    apply_route2_patches();
#endif

#ifdef CONFIG_SPOOF_SUPPORT
    apply_spoof_patches();
#endif

    if (ccci_patched &&
        READ16(BOOTARGS_HDR_VER_CALL_ADDR) == 0xF028u &&
        READ16(BOOTARGS_HDR_VER_CALL_ADDR + 2u) == 0xFEECu &&
        READ16(BOOTARGS_HDR_VER_CALL_ADDR + 4u) == 0x2804u) {
        install_veneer(RECOVERY_VENEER_ADDR, (void *)recovery_cmdline_hook);
        PATCH_CALL(BOOTARGS_HDR_VER_CALL_ADDR,
                   (void *)(uintptr_t)RECOVERY_VENEER_ADDR, TARGET_THUMB);
        printf("Installed recovery cmdline hook @ 0x%08X via veneer 0x%08X\n",
               BOOTARGS_HDR_VER_CALL_ADDR, RECOVERY_VENEER_ADDR);
    }
}

void board_late_init(void) {
    printf("Entering late init for Redmi Note 10 Pro / POCO X3 GT (chopin)\n");

    if (READ16(DM_VERITY_CORRUPTION_ADDR) == 0xB530u &&
        READ16(DM_VERITY_CORRUPTION_ADDR + 2u) == 0xB083u &&
        READ16(DM_VERITY_CORRUPTION_ADDR + 4u) == 0xAB02u &&
        READ16(DM_VERITY_CORRUPTION_ADDR + 6u) == 0x2200u) {
        FORCE_RETURN(DM_VERITY_CORRUPTION_ADDR, 0);
        printf("Patched dm_verity_corruption @ 0x%08X -> return 0\n",
               DM_VERITY_CORRUPTION_ADDR);
    }

    if (READ16(SHOW_WARNING_ADDR) == 0xB508u &&
        READ16(SHOW_WARNING_ADDR + 2u) == 0x4B19u &&
        READ16(SHOW_WARNING_ADDR + 4u) == 0x4A19u &&
        READ16(SHOW_WARNING_ADDR + 6u) == 0x447Bu) {
        FORCE_RETURN(SHOW_WARNING_ADDR, 0);
        printf("Patched show_warning @ 0x%08X -> return 0\n",
               SHOW_WARNING_ADDR);
    }

#ifdef CONFIG_BOOTLOADER_MESSAGE_SUPPORT
    {
        struct bootloader_message bcb;
        if (read_bootloader_message(&bcb)) {
            fastboot_publish("kaeru-bcb", "ok");
        }
    }
#endif
#ifdef CONFIG_SPOOF_SUPPORT
    fastboot_publish("is-spoofing", is_spoofing_enabled() ? "1" : "0");
#endif
#ifdef CONFIG_XIAOMI_CHOPIN_ROUTE2
    fastboot_publish("kaeru-route2", "1");
#endif
#ifdef CONFIG_XIAOMI_CHOPIN_STRIP_CLK_IGNORE_UNUSED
    fastboot_publish("kaeru-strip-clk-ignore", "1");
#endif
    fastboot_publish("kaeru-late-init", "1");
}
