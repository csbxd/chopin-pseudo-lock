# Vendored third-party code

| File | Source | Commit |
|------|--------|--------|
| `liblk/` | https://github.com/R0rt1z2/liblk | `75c8f14f16457b6c53d950d18d1ed7d2a665bed6` |
| `cert_bypass.py` | https://github.com/R0rt1z2/lkpatcher (`lkpatcher/cert_bypass.py`) | `a6cf1da03a79906bd964ed01417269acd6603a67` |
| `avbtool.py` | AOSP `external/avb` (host copy in `chopin-gki618/local/host/external/avb`) | avbtool 1.4.0 |

`liblk` and `lkpatcher` are GPL-3.0-or-later (Roger Ortiz). Only the
parts actually used here were copied; `__pycache__` is excluded.
