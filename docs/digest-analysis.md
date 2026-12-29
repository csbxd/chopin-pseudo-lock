# Why `/proc/cmdline` lacked `vbmeta.digest` — root cause and fix

Question: after the WRAP pseudo-lock boots `_a` with
`device_state=locked` / `verifiedbootstate=green`, why were
`androidboot.vbmeta.hash_alg`, `androidboot.vbmeta.size`, and
`androidboot.vbmeta.digest` absent from `/proc/cmdline` while MITEE key
attestation was fully green?

## True root cause (verified in chopin LK disassembly + live DT)

An earlier draft hypothesized that `avb_append_options` (`0x48263034`)
received a bad `algorithm_type` at `[sp, #0xd0]`. Disassembly of the
call site (`avb_slot_verify` @ `0x48267004`) and the live device tree
disproved that hypothesis:

1. `avb_append_options` **does** receive `algorithm_type = 1`
   (`SHA256_RSA2048`) at `[sp, #0xd0]` (`push` 9 regs = `0x24`,
   `sub sp, #0xac` -> total frame `0xd0`) and **does** append all three
   parameters (`androidboot.vbmeta.hash_alg=sha256`,
   `androidboot.vbmeta.size=9024`, `androidboot.vbmeta.digest=...`) into
   `slot_data->cmdline` (`r4 + 0x14`).
2. Immediately after `avb_slot_verify` returns, its caller
   (`0x482692ee`) invokes **`0x48268e00`**, which checks
   `avb_user_verification_get` (`0x48268614`). When verification is
   enabled, `0x48268e00` runs two loops:
   * **Loop 1 (`0x48268f20..0x48268f3e`)** walks the table at
     `0x48377284`:
     * `"androidboot.vbmeta.hash_alg"` (`0x4832cb18`)
     * `"androidboot.vbmeta.size"` (`0x4832cb3c`)
     * `"androidboot.vbmeta.digest"` (`0x4832cb54`)
     and calls **`avb_cmdline_extract` (`0x482687d4`)** (sole caller in
     the entire binary). That function copies each `key=value` into
     `g_cmdline_entries` (`0x484143cc`, stride `0xc2`: `key[0x41]` at
     `+0x00`, `val[0x81]` at `+0x41`; count `g_cur_cmdline_entry_idx` at
     `0x48414fec`) **and deletes the matched parameter from
     `slot_data->cmdline`** (`0x48268b80..0x48268bbe`).
   * **Loop 2 (`0x48268f60..0x48268fda`)** writes the extracted entries
     into FDT `/firmware/android/vbmeta.{hash_alg,size,digest}` (confirmed
     present in `/proc/device-tree/firmware/android/` on the device).
3. `0x48268eb8` then calls `cmdline_append(slot_data->cmdline)`
   (`0x48230cc8`) with the stripped string, so those three parameters
   appear only under `/proc/device-tree/firmware/android/` and not in
   `/proc/cmdline`.

## Fixes implemented

Both layers preserve `/proc/device-tree/firmware/android/vbmeta.*`
intact while exposing all three parameters in `/proc/cmdline`
(current `/chosen/bootargs` is ~1657 bytes; adding ~155 bytes stays well
within LK's 2048-byte `cmdline` buffer at `0x4837d764`):

1. **kaeru runtime fix (`kaeru/board-chopin.c:board_early_init`)**:
   With the hook at `bootstrap2()`'s `target_init()` call (`0x48227eb4`),
   `board_early_init()` runs once on the main thread before `apps_init()` /
   `mt_boot_init()` in all boot modes (normal, recovery, fastboot, KPOC).
   If `0x48268b80` still holds the stock `0x42be` (`cmp r6, r7`), kaeru
   patches it in memory via `PATCH_MEM(0x48268B80u, 0xE7E3u)` so even an
   unpatched stock LK with kaeru injected keeps all three
   `androidboot.vbmeta.*` parameters in `/proc/cmdline` while still
   populating `/firmware/android/vbmeta.*`.
2. **Static 2-byte Route-2 patch (`keep_vbmeta_cmdline` @ `0x48268b80`)**:
   Inside `avb_cmdline_extract` (`0x482687d4`), immediately after
   `0x48268b7c: blx memcpy` copies an unquoted value into
   `g_cmdline_entries[idx].val`, replacing `be 42` (`cmp r6, r7`) with
   `e3 e7` (`b 0x48268b4a`) jumps directly to
   `g_cur_cmdline_entry_idx++; return 0;` without deleting the parameter
   from `slot_data->cmdline`. This covers static Route-2 builds as well;
   both layers are idempotent and compose cleanly.
