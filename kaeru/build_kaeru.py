#!/usr/bin/env python3
"""
Build and inject kaeru (stage1 + stage2) into a chopin `lk_a` image with a
direct `target_init()` BL hook and valid `cert2` bypass (`wrap` and/or
`override`).

Run inside the `kaeru-toolchain` container (which provides
`arm-linux-gnueabihf-gcc`, `liblk`, and `pyasn1`), or on any host with those
tools installed.

Examples:
    # Build both OVERRIDE (default) and WRAP:
    python3 kaeru/build_kaeru.py \
        --kaeru-src /path/to/kaeru \
        --base-lk out/lk_a_patched_override.img \
        --cert-bypass-mode both \
        --update-manifest

    # Build a single OVERRIDE image:
    python3 kaeru/build_kaeru.py \
        --kaeru-src /path/to/kaeru \
        --base-lk out/lk_a_patched_override.img \
        --output out/lk_a_kaeru_override.img \
        --cert-bypass-mode override \
        --update-manifest
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "third_party"))

from cert_bypass import (  # noqa: E402
    CertBypassMode,
    build_bypass_cert2_override,
    build_bypass_cert2_wrap,
)
from liblk import LkImage  # noqa: E402
from liblk.structures.certificate import Certificate  # noqa: E402
from pyasn1.codec.der import decoder as der_decoder  # noqa: E402

LK_BASE = 0x48200000
LK_PARTITION_SIZE = 8 * 1024 * 1024
# bootstrap2() calls target_init() (0x4820013c, a 2-byte `bx lr` stub) via
# `bl 0x4820013c` at 0x48227eb4 — immediately after platform_init() (storage,
# env, lk_log_store already initialised) and immediately before apps_init().
TARGET_INIT_CALLER = 0x48227EB4
TARGET_INIT_ORIG_BL = bytes.fromhex("d8 f7 42 f9")
KEEP_VBMETA_CMDLINE_VA = 0x48268B80
KEEP_VBMETA_ORIG = bytes.fromhex("be 42")
KEEP_VBMETA_PATCH = bytes.fromhex("e3 e7")


def encode_thumb_branch(src: int, dst: int, link: bool) -> bytes:
    """Encode a 32-bit Thumb-2 B.W (link=False) or BL (link=True)."""
    off = dst - (src + 4)
    if not (-0x1000000 <= off <= 0xFFFFFE) or (off & 1):
        raise ValueError(f"branch out of range: {src:#x} -> {dst:#x} ({off:#x})")
    s = (off >> 24) & 1
    i1 = (off >> 23) & 1
    i2 = (off >> 22) & 1
    imm10 = (off >> 12) & 0x3FF
    imm11 = (off >> 1) & 0x7FF
    j1 = (~i1 ^ s) & 1
    j2 = (~i2 ^ s) & 1
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def split_der(data: bytes) -> list[bytes]:
    """Split concatenated DER TLV elements into top-level chunks."""
    elements: list[bytes] = []
    pos = 0
    while pos < len(data):
        start = pos
        pos += 1
        first_len = data[pos]
        pos += 1
        if first_len & 0x80:
            n = first_len & 0x7F
            length = int.from_bytes(data[pos : pos + n], "big")
            pos += n
        else:
            length = first_len
        pos += length
        elements.append(data[start:pos])
    return elements


def der_value(tlv: bytes) -> bytes:
    """Return the value octets of a single-byte-tag DER TLV element."""
    pos = 2 if tlv[1] < 0x80 else 2 + (tlv[1] & 0x7F)
    return tlv[pos:]


def unwrap_original_cert2(cert2_data: bytes) -> bytes:
    """Recover the authentic OEM-signed cert2 from stock, WRAP, or OVERRIDE."""
    try:
        Certificate.from_bytes(cert2_data)
        return cert2_data
    except Exception:
        pass

    elements = split_der(cert2_data)
    if not elements:
        raise ValueError("empty cert2")

    # OVERRIDE (fixed): SEQUENCE (0x30) { [0] (0xA0) { ... } } followed by untouched original cert2.
    if (
        len(elements) >= 2
        and elements[0][0] == 0x30
        and der_value(elements[0]).startswith(b"\xa0")
    ):
        orig = b"".join(elements[1:])
        Certificate.from_bytes(orig)  # validate
        return orig

    # OVERRIDE (legacy bare [0]): 0xA0 block followed by untouched original cert2.
    if elements[0][0] == 0xA0 and len(elements) >= 2:
        orig = b"".join(elements[1:])
        Certificate.from_bytes(orig)  # validate
        return orig

    # WRAP: BIT STRING (0x03) wrapping original cert2, followed by forged cert2.
    if elements[0][0] == 0x03:
        el, _rest = der_decoder.decode(cert2_data)
        orig = bytes(el.asOctets())
        Certificate.from_bytes(orig)  # validate
        return orig

    raise ValueError(f"unsupported cert2 format (leading tag 0x{elements[0][0]:02x})")


def extract_forged_hashes(cert2_data: bytes, mode: CertBypassMode) -> tuple[bytes, bytes]:
    """Extract (header_hash, image_hash) from a bypassed cert2 and verify mode."""
    elements = split_der(cert2_data)
    if mode == CertBypassMode.OVERRIDE:
        assert len(elements) == 2 and elements[0][0] == 0x30, (
            "expected OVERRIDE SEQUENCE { [0] { ... } } || orig_cert2"
        )
        inner_elements = split_der(der_value(elements[0]))
        assert len(inner_elements) == 1 and inner_elements[0][0] == 0xA0, (
            "expected single [0] hash-override block inside SEQUENCE"
        )
        Certificate.from_bytes(elements[1])  # untouched original cert2 must be valid
        children, rest = [], der_value(inner_elements[0])
        while rest:
            child, rest = der_decoder.decode(rest)
            children.append(child)
        assert len(children) == 4, f"expected 4 items in [0], got {len(children)}"
        return bytes(children[1].asOctets()), bytes(children[3].asOctets())

    assert len(elements) >= 2 and elements[0][0] == 0x03, "expected WRAP BIT STRING"
    forged = Certificate.from_bytes(elements[1])
    return forged.header_hash, forged.image_hash


def rsa2048_modulus_hex(key_path: Path) -> str:
    """Return the 512-char lowercase hex RSA-2048 public modulus of a PEM key."""
    try:
        from cryptography.hazmat.primitives import serialization

        key = serialization.load_pem_private_key(key_path.read_bytes(), None)
        assert key.key_size == 2048, f"expected RSA-2048, got {key.key_size}"
        return key.public_key().public_numbers().n.to_bytes(256, "big").hex()
    except ImportError:
        out = subprocess.run(
            ["openssl", "rsa", "-in", str(key_path), "-modulus", "-noout"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        modulus_hex = out.strip().split("=", 1)[1].lower()
        return modulus_hex.zfill(512)


def apply_defconfig_overrides(defconfig_path: Path, overrides: list[str]) -> None:
    """Apply KEY=VAL overrides (or KEY=n to disable) to a defconfig file."""
    if not overrides:
        return
    lines = defconfig_path.read_text().splitlines()
    for item in overrides:
        if "=" not in item:
            raise ValueError(f"invalid --config-override '{item}' (expected KEY=VAL)")
        key, val = item.split("=", 1)
        if not key.startswith("CONFIG_"):
            key = "CONFIG_" + key
        lines = [
            ln
            for ln in lines
            if not (ln.startswith(f"{key}=") or ln == f"# {key} is not set")
        ]
        if val == "n":
            lines.append(f"# {key} is not set")
        else:
            lines.append(f"{key}={val}")
    defconfig_path.write_text("\n".join(lines) + "\n")


def compile_kaeru(
    kaeru_src: Path,
    work_dir: Path,
    config_overrides: list[str] | None = None,
) -> tuple[bytes, bytes]:
    """Copy kaeru_src, overlay chopin delta, compile stage1 + stage2."""
    tree = work_dir / "kaeru-build"
    shutil.copytree(kaeru_src, tree, symlinks=True)

    kaeru_dir = REPO_ROOT / "kaeru"
    shutil.copy2(kaeru_dir / "board-chopin.c", tree / "board/xiaomi/board-chopin.c")
    defconfig_dst = tree / "configs/xiaomi/chopin_defconfig"
    shutil.copy2(kaeru_dir / "chopin_defconfig", defconfig_dst)
    shutil.copy2(kaeru_dir / "stage1-main-loadonly.c", tree / "stage1/main.c")

    # Apply board Kconfig/Makefile patch if not already present.
    if "XIAOMI_CHOPIN" not in (tree / "board/xiaomi/Kconfig").read_text():
        subprocess.run(
            ["git", "apply", str(kaeru_dir / "board-patches.diff")],
            cwd=tree,
            check=True,
        )

    # Apply UFS 4K storage patch if not already present in upstream tree.
    if "STORAGE_BLOCK_SIZE" not in (tree / "lib/Kconfig").read_text():
        subprocess.run(
            ["git", "apply", str(kaeru_dir / "storage-ufs.patch")],
            cwd=tree,
            check=True,
        )

    # Apply SEQUENCE-wrapped OVERRIDE fix to upstream utils/patch.py if needed.
    if "override.startswith(b'\\xa0')" not in (tree / "utils/patch.py").read_text():
        subprocess.run(
            ["git", "apply", str(kaeru_dir / "cert-override-seq.patch")],
            cwd=tree,
            check=True,
        )

    if config_overrides:
        apply_defconfig_overrides(defconfig_dst, config_overrides)

    subprocess.run(
        ["make", "clean"],
        cwd=tree,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["make", "distclean"],
        cwd=tree,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(["make", "chopin_defconfig"], cwd=tree, check=True)
    subprocess.run(["make", f"-j{os.cpu_count() or 4}"], cwd=tree, check=True)

    stage1 = (tree / "stageone").read_bytes()
    stage2 = (tree / "kaeru").read_bytes()
    return stage1, stage2


def inject_kaeru(
    base_lk_path: Path,
    stage1: bytes,
    stage2: bytes,
    output_path: Path,
    cert_bypass_mode: CertBypassMode = CertBypassMode.OVERRIDE,
    apply_static_vbmeta_patch: bool = True,
) -> dict:
    lk = LkImage(str(base_lk_path))
    part = lk.partitions["lk"]
    assert part.lk_address == LK_BASE, f"unexpected lk load address {part.lk_address:#x}"

    orig_cert2 = unwrap_original_cert2(bytes(part.cert2.data))

    image_size = part.header.data_size
    bss_start = LK_BASE + image_size

    # Keep 16-byte image_size alignment (matching upstream utils/patch.py).
    blob = bytearray(stage1)
    pad = -(image_size + len(blob)) % 16
    if pad:
        blob.extend(b"\x00" * pad)

    dest_addr = (bss_start + len(blob) + 3) & ~3

    data = bytearray(part.data)
    if apply_static_vbmeta_patch:
        off = KEEP_VBMETA_CMDLINE_VA - LK_BASE
        cur = bytes(data[off : off + 2])
        if cur == KEEP_VBMETA_ORIG:
            data[off : off + 2] = KEEP_VBMETA_PATCH
        elif cur != KEEP_VBMETA_PATCH:
            raise AssertionError(
                f"unexpected bytes at {KEEP_VBMETA_CMDLINE_VA:#x}: {cur.hex(' ')}"
            )

    # Relocate __bss_start markers so crt0 does not zero stage1.
    marker = struct.pack("<I", bss_start)
    hits = 0
    pos = data.find(marker)
    while pos >= 0:
        data[pos : pos + 4] = struct.pack("<I", dest_addr)
        hits += 1
        pos = data.find(marker, pos + 4)
    assert hits > 0, f"no BSS markers found for {bss_start:#x}"

    # Append stage1 directly at end of LK payload.
    data[image_size:image_size] = blob

    # Patch 0x48227eb4 (`bl 0x4820013c`) -> `bl bss_start` (stage1 main).
    caller_off = TARGET_INIT_CALLER - LK_BASE
    orig_caller = bytes(data[caller_off : caller_off + 4])
    assert orig_caller == TARGET_INIT_ORIG_BL, (
        f"unexpected instruction at {TARGET_INIT_CALLER:#x}: {orig_caller.hex(' ')}"
    )
    data[caller_off : caller_off + 4] = encode_thumb_branch(
        TARGET_INIT_CALLER, bss_start, link=True
    )
    part.data = bytes(data)

    # Store stage2 in the 'kaeru' sub-partition (replace if already present).
    if "kaeru" in lk.partitions:
        lk.partitions["kaeru"].data = stage2
    else:
        lk.add_partition(
            name="kaeru",
            data=stage2,
            memory_address=0,
            use_extended=True,
        )

    # Re-sign 'lk' in the requested bypass mode using the authentic OEM cert2.
    header_hash, image_hash = part.compute_hashes()
    builder = (
        build_bypass_cert2_override
        if cert_bypass_mode == CertBypassMode.OVERRIDE
        else build_bypass_cert2_wrap
    )
    part.cert2.data = builder(orig_cert2, header_hash, image_hash)

    # Rebuild container contents before saving (required by liblk).
    lk._rebuild_contents()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lk.save(str(output_path))

    # Pad to full 8 MiB partition size so no stale flash bytes remain.
    with open(output_path, "r+b") as f:
        f.seek(0, 2)
        if f.tell() < LK_PARTITION_SIZE:
            f.write(b"\x00" * (LK_PARTITION_SIZE - f.tell()))

    # Independent verification on the saved file.
    verify_img = LkImage(str(output_path))
    vpart = verify_img.partitions["lk"]
    forged_hdr, forged_img = extract_forged_hashes(
        bytes(vpart.cert2.data), cert_bypass_mode
    )
    assert (forged_hdr, forged_img) == vpart.compute_hashes(), (
        f"forged cert2 ({cert_bypass_mode.value}) hash mismatch"
    )
    assert verify_img.partitions["lk_main_dtb"].matches_cert2() is True, (
        "lk_main_dtb cert2 mismatch"
    )
    assert "kaeru" in verify_img.partitions, "missing kaeru sub-partition"
    assert bytes(verify_img.partitions["kaeru"].data) == stage2, "stage2 mismatch"

    sha256 = hashlib.sha256(output_path.read_bytes()).hexdigest()
    return {
        "output": str(output_path),
        "sha256": sha256,
        "size": output_path.stat().st_size,
        "cert_bypass": cert_bypass_mode.value,
        "hook_va": hex(TARGET_INIT_CALLER),
        "stage1_va": hex(bss_start),
        "stage1_size": len(stage1),
        "bss_relocated_to": hex(dest_addr),
        "bss_marker_hits": hits,
        "stage2_size": len(stage2),
        "static_vbmeta_patch": apply_static_vbmeta_patch,
    }


def update_manifests(output_path: Path, info: dict) -> None:
    """Update SHA256SUMS and build-report.json in output_path's directory."""
    out_dir = output_path.parent
    name = output_path.name

    sums_path = out_dir / "SHA256SUMS"
    if sums_path.exists():
        lines = [
            ln
            for ln in sums_path.read_text().splitlines()
            if ln.strip() and not ln.strip().endswith(f"  {name}")
        ]
        lines.append(f"{info['sha256']}  {name}")
        sums_path.write_text("\n".join(lines) + "\n")

    report_path = out_dir / "build-report.json"
    if report_path.exists():
        report = json.loads(report_path.read_text())
        report.setdefault("outputs", {})[name] = {
            "sha256": info["sha256"],
            "size": info["size"],
            "cert_bypass": info["cert_bypass"],
            "re_signed_partitions": ["lk"],
            "hook_va": info["hook_va"],
            "stage1_va": info["stage1_va"],
            "stage1_size": info["stage1_size"],
            "stage2_size": info["stage2_size"],
            "bss_relocated_to": info["bss_relocated_to"],
        }
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kaeru-src", type=Path, required=True, help="upstream kaeru checkout")
    parser.add_argument(
        "--base-lk",
        type=Path,
        default=REPO_ROOT / "out" / "lk_a_patched_override.img",
        help="Input lk_a image (stock, WRAP-signed, or OVERRIDE-signed)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output path for single-mode build (defaults to out/lk_a_kaeru_<mode>.img)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "out",
        help="Output directory when --output is omitted or --cert-bypass-mode=both",
    )
    parser.add_argument(
        "--cert-bypass-mode",
        choices=("wrap", "override", "both"),
        default="override",
        help="cert2 bypass strategy (default: override)",
    )
    parser.add_argument(
        "--oem-key",
        type=Path,
        default=None,
        help="Optional RSA-2048 PEM key to embed as CONFIG_XIAOMI_CHOPIN_OEM_PUBKEY",
    )
    parser.add_argument(
        "--config-override",
        action="append",
        default=[],
        metavar="KEY=VAL",
        help="Override a chopin_defconfig entry (repeatable, use KEY=n to disable)",
    )
    parser.add_argument(
        "--no-static-vbmeta-patch",
        action="store_true",
        help="Skip the 2-byte static 0x48268b80 patch (rely solely on board-chopin.c)",
    )
    parser.add_argument(
        "--update-manifest",
        action="store_true",
        help="Update SHA256SUMS and build-report.json alongside the output image(s)",
    )
    args = parser.parse_args()

    overrides = list(args.config_override)
    if args.oem_key is not None:
        overrides.append(
            f'CONFIG_XIAOMI_CHOPIN_OEM_PUBKEY="{rsa2048_modulus_hex(args.oem_key)}"'
        )

    modes = (
        [CertBypassMode.WRAP, CertBypassMode.OVERRIDE]
        if args.cert_bypass_mode == "both"
        else [CertBypassMode(args.cert_bypass_mode)]
    )

    with tempfile.TemporaryDirectory(prefix="kaeru-chopin-") as td:
        stage1, stage2 = compile_kaeru(args.kaeru_src, Path(td), overrides)
        for mode in modes:
            if args.output is not None and len(modes) == 1:
                out_path = args.output
            else:
                out_path = args.out_dir / f"lk_a_kaeru_{mode.value}.img"
            info = inject_kaeru(
                args.base_lk,
                stage1,
                stage2,
                out_path,
                cert_bypass_mode=mode,
                apply_static_vbmeta_patch=not args.no_static_vbmeta_patch,
            )
            if args.update_manifest:
                update_manifests(out_path, info)
            print(f"[{mode.value}]")
            for k, v in info.items():
                print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
