#!/usr/bin/env python3
"""
Route 2 (static LK patch + self-signed AVB closed loop) builder for chopin.

Reads the stock images from the 2026-12-27 full backup, patches the stock
`lk_a` image in place (Thumb-2 instructions + OEM public-key table), re-signs
it with the MTK `cert2` bypass, and rebuilds the top-level `vbmeta` with the
same RSA-2048 key already used by `boot` / `vbmeta_system` / `vbmeta_vendor`.

The device is never touched by this script: it only writes files under
`out/`. Flashing is a separate step (see `scripts/flash_route2.sh`).

Provenance of every patch offset: measured in this session from the backup
`lk_a.img` (SHA-256 abae072b...04740). The LK load base is 0x48200000 and
the MTK image header is 512 bytes, so file offset = VA - 0x48200000 + 0x200.
The six instruction patches are the ones defined for `chopin` in
R0rt1z2/fenrir (branch feat/add_chopin, commit d1a0b6bb); the seventh patch
(replacing the OEM public-key table) is specific to this device's
RSA-4096 top-level `vbmeta`.

Usage:
    python3 scripts/build_route2.py [--backup-dir DIR] [--out-dir DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "third_party"))

from liblk.image import LkImage  # noqa: E402
from cert_bypass import CertBypassMode, apply_cert_bypass  # noqa: E402

LK_LOAD_BASE = 0x48200000
LK_HEADER_SIZE = 0x200  # MTK ImageHeader
OEM_PUBKEY_VA = 0x483770c0  # 256-byte RSA-2048 modulus table (see docs)
STOCK_LK_SHA256 = "abae072b56740da7babe55bbc1bd1822107c6b326a1d7fd278ad9ba771f04740"
VB_META_PARTITION_SIZE = 8 * 1024 * 1024  # vbmeta_a/b partition size
LK_PARTITION_SIZE = 8 * 1024 * 1024  # lk_a/b partition size

# (name, VA, expected bytes, replacement bytes) -- single-occurrence patches.
SINGLE_PATCHES = [
    # SMC 0x82000120 bootState: load from memory -> constant 0 (GREEN).
    ("force_tee_green", 0x48227610, "1a 68", "00 22"),
    # Return value of the deviceLocked helper: `subs r3, #3` -> `movs r3, #1`.
    ("spoof_device_locked", 0x482757CE, "03 3b", "01 23"),
    # androidboot.verifiedbootstate: load from memory -> constant 0 (green).
    ("force_green_state", 0x48254250, "1b 68", "00 23"),
    # androidboot.vbmeta.device_state: skip the "unlocked" branch entirely.
    ("spoof_lock_state", 0x482630D6, "3b bb", "00 bf"),
    # avb_cmdline_extract (0x482687d4): after copying unquoted key=val into
    # g_cmdline_entries for /firmware/android/vbmeta.*, skip deleting it from
    # slot_data->cmdline (`cmp r6, r7` -> `b 0x48268b4a` -> idx++; return 0).
    ("keep_vbmeta_cmdline", 0x48268B80, "be 42", "e3 e7"),
]

# (name, pattern, replacement, expected hit count) -- replace ALL hits.
ALL_PATCHES = [
    # get_vfy_policy table entries: zero them, verification is skipped.
    ("disable_vfy_policy", "01 00 03 02", "00 00 00 00", 17),
    # get_vfy_policy_ro entries (boot/recovery/system): zero them as well.
    ("disable_vfy_policy_ro",
     "00 00 00 00 00 00 00 00 03 00 03 00",
     "00 00 00 00 00 00 00 00 00 00 00 00", 3),
]


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def va_to_fileoff(va: int) -> int:
    return va - LK_LOAD_BASE + LK_HEADER_SIZE


def extract_partition(backup_dir: Path, name: str, work_dir: Path) -> Path:
    """Decompress `<backup>/partitions/<name>.img.zst` into `work_dir`."""
    src = backup_dir / "partitions" / f"{name}.img.zst"
    dst = work_dir / f"{name}.img"
    with open(dst, "wb") as out:
        subprocess.run(["zstd", "-dcq", str(src)], stdout=out, check=True)
    return dst


def patch_at(data: bytearray, va: int, expected_hex: str, new_hex: str,
             name: str) -> None:
    """Assert and replace the bytes at a virtual address."""
    off = va_to_fileoff(va)
    expected = bytes.fromhex(expected_hex)
    replacement = bytes.fromhex(new_hex)
    assert len(expected) == len(replacement), name
    got = bytes(data[off:off + len(expected)]).hex(" ")
    assert got == expected_hex, (
        f"{name} @ {va:#x}: expected '{expected_hex}', found '{got}'")
    data[off:off + len(expected)] = replacement


def patch_all(data: bytearray, pattern_hex: str, replacement_hex: str,
              expected_hits: int, name: str) -> int:
    """Replace every occurrence of a pattern; return the hit count."""
    pattern = bytes.fromhex(pattern_hex)
    replacement = bytes.fromhex(replacement_hex)
    hits = 0
    start = 0
    while True:
        idx = data.find(pattern, start)
        if idx == -1:
            break
        data[idx:idx + len(pattern)] = replacement
        hits += 1
        start = idx + len(pattern)
    assert hits == expected_hits, f"{name}: {hits} hits, expected {expected_hits}"
    return hits


def rsa2048_modulus(key_path: Path) -> bytes:
    """Return the 256-byte big-endian RSA modulus of a PEM private key."""
    try:
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_private_key(key_path.read_bytes(), None)
        assert key.key_size == 2048, f"expected RSA-2048, got {key.key_size}"
        return key.public_key().public_numbers().n.to_bytes(256, "big")
    except ImportError:  # Fallback: parse `openssl rsa -modulus` output.
        out = subprocess.run(
            ["openssl", "rsa", "-in", str(key_path), "-modulus", "-noout"],
            capture_output=True, text=True, check=True).stdout
        modulus_hex = out.strip().split("=", 1)[1]
        return bytes.fromhex(modulus_hex.zfill(512))


def patch_lk(stock_lk: bytes, key_path: Path) -> tuple[bytearray, dict]:
    """Apply all seven Route-2 patches to the stock `lk` bytes."""
    data = bytearray(stock_lk)
    assert sha256_of(stock_lk) == STOCK_LK_SHA256, "stock lk_a hash mismatch"
    report = {}

    for name, va, expected, new in SINGLE_PATCHES:
        patch_at(data, va, expected, new, name)
        report[name] = {"va": hex(va), "from": expected, "to": new}

    for name, pattern, replacement, hits in ALL_PATCHES:
        patch_all(data, pattern, replacement, hits, name)
        report[name] = {"pattern": pattern, "replacement": replacement,
                        "hits": hits}

    modulus = rsa2048_modulus(key_path)
    off = va_to_fileoff(OEM_PUBKEY_VA)
    report["oem_pubkey_table"] = {
        "va": hex(OEM_PUBKEY_VA), "file_offset": hex(off), "bytes": 256,
        "sha256": sha256_of(modulus),
        "first32": modulus[:32].hex(" "),
    }
    data[off:off + 256] = modulus
    return data, report


def build_lk_variant(patched: bytearray, mode: CertBypassMode, out_path: Path):
    """Re-sign a patched `lk` image with the given cert2 bypass mode."""
    image = LkImage(bytes(patched))
    signed = apply_cert_bypass(image, mode=mode)
    image.save(out_path)
    # `_rebuild_contents` trims trailing zeros; pad back to the full
    # partition size so no stale bytes survive the flash.
    with open(out_path, "r+b") as f:
        f.seek(0, 2)
        if f.tell() < LK_PARTITION_SIZE:
            f.write(b"\x00" * (LK_PARTITION_SIZE - f.tell()))
    return signed


def vbmeta_header_fields(data: bytes) -> tuple[int, int, int]:
    """Return (rollback_index, flags, rollback_index_location) of a vbmeta."""
    import struct
    assert data[:4] == b"AVB0", "not a vbmeta image"
    rollback_index, = struct.unpack_from(">Q", data, 112)
    flags, = struct.unpack_from(">I", data, 120)
    location, = struct.unpack_from(">I", data, 124)
    return rollback_index, flags, location


def build_vbmeta(key_path: Path, out_path: Path, work_dir: Path,
                 source_vbmeta: Path) -> None:
    """Rebuild top-level `vbmeta` as RSA-2048, preserving source fields.

    `boot`, `vbmeta_system` and `vbmeta_vendor` already use this same key,
    so only the top-level image needs to be regenerated; the chain
    descriptors keep rollback locations 1/2/3 as in the source image.
    The source image's `flags` (currently 0: dm-verity enforced) and
    `rollback_index` are preserved rather than forced.

    Note: a chain descriptor's public key must be the 520-byte
    `AvbRSAPublicKeyHeader` binary (see `avbtool extract_public_key`), not
    the PEM text -- libavb parses the header, not PEM.
    """
    rollback_index, flags, location = vbmeta_header_fields(
        source_vbmeta.read_bytes()[:256])
    pubkey_bin = work_dir / "vbmeta.pubkey.bin"
    subprocess.run(
        [sys.executable, str(REPO_ROOT / "third_party" / "avbtool.py"),
         "extract_public_key", "--key", str(key_path),
         "--output", str(pubkey_bin)],
        check=True, capture_output=True, text=True)
    assert pubkey_bin.stat().st_size == 520, "expected 520-byte RSA-2048 pubkey"

    cmd = [
        sys.executable, str(REPO_ROOT / "third_party" / "avbtool.py"),
        "make_vbmeta_image",
        "--key", str(key_path),
        "--algorithm", "SHA256_RSA2048",
        "--flags", str(flags),  # preserve the source vbmeta's flags
        "--rollback_index", str(rollback_index),
        "--rollback_index_location", str(location),
        "--chain_partition", f"boot:1:{pubkey_bin}",
        "--chain_partition", f"vbmeta_system:2:{pubkey_bin}",
        "--chain_partition", f"vbmeta_vendor:3:{pubkey_bin}",
        "--padding_size", str(VB_META_PARTITION_SIZE),
        "--output", str(out_path),
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-dir", type=Path,
                        default=REPO_ROOT.parent / "chopin-backup-20261227-rsa2048",
                        help="backup root (default: sibling of this repo)")
    parser.add_argument("--out-dir", type=Path, default=REPO_ROOT / "out")
    parser.add_argument("--key", type=Path, default=REPO_ROOT / "keys" / "vbmeta.pem")
    args = parser.parse_args()

    if not shutil.which("zstd"):
        sys.exit("error: `zstd` not found in PATH")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = args.out_dir / ".work"
    work_dir.mkdir(exist_ok=True)

    stock_lk = extract_partition(args.backup_dir, "lk_a", work_dir).read_bytes()
    patched, patch_report = patch_lk(stock_lk, args.key)

    outputs = {}
    for mode, suffix in [(CertBypassMode.OVERRIDE, "override"),
                         (CertBypassMode.WRAP, "wrap")]:
        path = args.out_dir / f"lk_a_patched_{suffix}.img"
        signed = build_lk_variant(patched, mode, path)
        outputs[f"lk_a_patched_{suffix}.img"] = {
            "sha256": sha256_of(path.read_bytes()),
            "size": path.stat().st_size,
            "cert_bypass": mode.value,
            "re_signed_partitions": signed,
        }

    vbmeta_path = args.out_dir / "vbmeta_a_new.img"
    source_vbmeta = extract_partition(args.backup_dir, "vbmeta_a", work_dir)
    build_vbmeta(args.key, vbmeta_path, work_dir, source_vbmeta)
    src_rb, src_flags, src_loc = vbmeta_header_fields(
        source_vbmeta.read_bytes()[:256])
    outputs["vbmeta_a_new.img"] = {
        "sha256": sha256_of(vbmeta_path.read_bytes()),
        "size": vbmeta_path.stat().st_size,
        "algorithm": "SHA256_RSA2048",
        "flags": src_flags, "rollback_index": src_rb,
        "rollback_index_location": src_loc,
    }

    with open(args.out_dir / "SHA256SUMS", "w") as f:
        for name, info in outputs.items():
            f.write(f"{info['sha256']}  {name}\n")

    report = {
        "device": "chopin (Redmi Note 10 Pro, MT6891)",
        "stock_lk_sha256": STOCK_LK_SHA256,
        "key": str(args.key.relative_to(REPO_ROOT)) if args.key.is_relative_to(REPO_ROOT) else str(args.key),
        "patches": patch_report,
        "outputs": outputs,
        "flash_target": "lk_a + vbmeta_a only (inactive slot, device on _b)",
    }
    with open(args.out_dir / "build-report.json", "w") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"stock lk_a: {STOCK_LK_SHA256}")
    for name, info in outputs.items():
        print(f"  {name:<28} {info['size']:>9} bytes  {info['sha256']}")
    print(f"wrote {args.out_dir}/SHA256SUMS and build-report.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
