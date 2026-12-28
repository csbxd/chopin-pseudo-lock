# kaeru port for chopin — status and findings

Port of [R0rt1z2/kaeru](https://github.com/R0rt1z2/kaeru) (ARMv7 LK
payload) to Redmi Note 10 Pro / POCO X3 GT (`chopin`, MT6891).
Files here are the delta against upstream `main`; apply them on top of
a fresh kaeru clone, then build with the Docker toolchain
(`kaeru-toolchain`, see upstream `Dockerfile`):

```bash
./build.sh chopin lk_a.img     # produces chopin-kaeru.bin
```

## What was measured (stock `lk_a`, SHA-256 `abae072b…04740`)

`utils/parse.py` auto-detected 16 addresses. Hand-verified additions:

| Config | Value | Evidence |
|---|---|---|
| `CONFIG_APP_ADDRESS` | `0x4822C0C4` | `.apps` entry `mtk_boot` at `0x48335604` |
| `CONFIG_INIT_STORAGE_ADDRESS` | `0x48203680` | BL target of `0x48203880` |
| `CONFIG_INIT_STORAGE_CALLER` | `0x48203880` | BL site in `0x48203844` function |
| `CONFIG_PLATFORM_INIT_ADDRESS` | `0x48258A18` | tail-call target of `0x482403BC` |
| `CONFIG_PLATFORM_INIT_CALLER` | `0x482403BC` | `b.w #0x48258a18` (not a BL!) |
| `CONFIG_BOOTMODE_ADDRESS` | `0x4837CF54` | via pointer global `0x48377584` |
| `CONFIG_PARTITION_GET_SIZE_BY_NAME_ADDRESS` | `0x4825C7B4` | name→index→size wrapper |
| `CONFIG_CERT_BYPASS_MODE` | `"wrap"` | `override` is rejected by this preloader |

All `SEARCH_PATTERN`s from `board-pissarro.c` / `board-ruby.c` miss
this LK build (0 hits), so `board-chopin.c` uses runtime table
zeroing for `get_vfy_policy` instead of pattern patches. Spoof
support is not enabled yet: LK's `get_env`/`set_env` addresses were
not located (their `printf` strings are not referenced by any
PC-relative load), and the lock-state getter patterns do not match.

## What works / what does not (all tested on `_a`, `_b` untouched)

* `patch_bss` relocation + appended payload + `cert2` WRAP signing:
  boots (each BSS marker alone, all three together, and with a
  24-byte zero payload, all correctly signed).
* **Working hook**: replace the `b.w #platform_init` at `0x482403bc`
  with a `b.w` to a trampoline appended after stage1:
  `push {lr}; bl stage1; pop {lr}; b.w #platform_init`. The `lr`
  save/restore is essential — a plain `bl` + `b.w` looped forever
  because the return address was clobbered.
* **Working stage1**: `stage1-loadonly.patch` removes the early
  `init_storage()` call and the `CONFIG_INIT_STORAGE_CALLER` NOP.
  Calling `init_storage()` (0x48203680) from stage1 crashes; storage
  is already initialised by the time the hook runs, so stage2 loads
  directly.
* With those two changes, `fastboot oem kaeru-version` reports
  `kaeru v2.0.0-g7e114d7-dirty` on `_a` and the system boots
  normally. The lock-state hook (`sec_get_lock_state_adapter` at
  `0x48227744` redirected to `get_lock_state`) is active: fastboot
  refuses writes with `not allowed in locked state`.
* **Working green build**: the full Route 2 static patch set
  (public-key table, `deviceLocked`, `force_tee_green`,
  `spoof_lock_state`, `force_green_state`, vfy-table zeroing) plus
  a return-only stage1 (no stage2 load) boots `_a` with
  `locked`/`green` cmdline and full MITEE attestation
  (`VERIFIED`, `deviceLocked=true`, non-zero `verifiedBootKey` /
  `verifiedBootHash`).
* Loading stage2 (`load_kaeru_partition`) breaks boot whenever the
  static public-key replacement is present, so kaeru's payload
  cannot currently run together with the green attestation. The
  load-only stage1 build (runtime public-key loop + lock-state
  hook) boots and reports `kaeru v2.0.0`, but its attestation
  stays `UNVERIFIED`.
* Isolation: the static patch set alone (no kaeru) boots and gives
  green attestation; adding stage1/stage2 breaks boot only when
  the static public-key table is present. `init_storage()` called
  from stage1 crashes in every variant, so stage1 must not call
  it (storage is already initialised at the hook site).
* Moving the three static patches into stage1 (before
  `platform_init`) also does not fix attestation: the first check
  in `send_root_of_trust_info` reads a runtime global that stays
  above 2 unless `avb_slot_verify` fully succeeds, and making it
  succeed in the kaeru context does not boot.
* Isolation results: static public-key replacement alone, plus
  `spoof_lock_state`/`force_green_state`, plus `deviceLocked`/
  `force_tee_green`, each break boot in the kaeru context (but not
  in the pure static Route 2 build). The only kaeru build that
  boots is the runtime public-key loop + lock-state hook, whose
  attestation stays `UNVERIFIED`.

## Gotchas found during the port

* `utils/patch.py:apply_cert_bypass` does **not** call
  `_rebuild_contents()`; `patch.py` main does. Manual re-signing
  flows must call `img._rebuild_contents()` before `img.save()` or
  the saved image keeps the stale `cert2`.
* `part.data` includes the 512-byte MTK header, so VA → file offset
  is `VA - 0x48200000` (no `+0x200`). Getting this wrong silently
  patches the wrong bytes.
* `fastboot getvar` prints on stderr in this build; scripts must
  read `2>&1`.
