# Vendored third-party code

| File | Source | Commit |
|------|--------|--------|
| `liblk/` | https://github.com/R0rt1z2/liblk | `75c8f14f16457b6c53d950d18d1ed7d2a665bed6` |
| `cert_bypass.py` | https://github.com/R0rt1z2/lkpatcher (`lkpatcher/cert_bypass.py`) | `a6cf1da03a79906bd964ed01417269acd6603a67` |
| `avbtool.py` | AOSP `external/avb` (host copy in `chopin-gki618/local/host/external/avb`) | avbtool 1.4.0 |

`liblk` and `lkpatcher` are GPL-3.0-or-later (Roger Ortiz). Only the
parts actually used here were copied; `__pycache__` is excluded.

Local fix applied on top of upstream vendored copies:
* `liblk/structures/certificate.py` (`build_hash_override_block`) and
  `cert_bypass.py` (`build_bypass_cert2_override`): wrap the `[0]` (`0xA0`)
  hash-override block inside a DER `SEQUENCE` (`0x30`) so MTK preloaders
  whose TBS scanner uses `mode=1` then `mode=2` (such as `chopin`
  MT6891/MT6893 `0x247de0`) atomically skip the override block instead of
  desynchronizing inside its primitive OID/hash bytes.
