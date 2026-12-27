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
* A pure veneer (`ldr.w ip, [pc, #4]; bx ip` → `platform_init`) via
  the table entry at `0x48377b24`: boots. The hook mechanism works.
* `B.W` → `BL` hook to stage1: does not boot (return falls into the
  error-print path; `bx lr` fix also fails).
* Table-entry hook (`0x48377b24` → stage1): does not boot.
* Trampoline (`bl stage1; b.w #platform_init`): does not boot, even
  with a return-only stage1. The `0x482403bc` `b.w` site is not a
  plain tail call — the enclosing function apparently does more
  after `platform_init` returns, so replacing it changes behaviour.

The remaining blocker is identifying the enclosing function of
`0x482403bc` and hooking a point where `platform_init` can be
intercepted without disturbing its caller (e.g. a `BL` site inside
that function, or the `main` app entry at `0x4822C0C4`).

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
