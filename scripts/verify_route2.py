#!/usr/bin/env python3
"""
Independent verification of the Route-2 and kaeru outputs in `out/`.

Checks, without re-running the builder:
  * every patched instruction / table still holds the expected bytes
    (and the OEM public-key table equals the key's RSA modulus);
  * `liblk` parses the patched `lk` and all signed partitions' `cert2` hashes
    match the patched contents (i.e. the cert2 bypass worked);
  * for `lk_a_kaeru_wrap.img` (if present), verifies the `target_init()` BL
    hook at `0x48227eb4`, relocated `__bss_start` markers, and `kaeru`
    stage2 sub-partition;
  * the rebuilt top-level `vbmeta` is RSA-2048, preserves source flags and
    rollback index, and all three chain descriptors point at the same key
    (`abd7edd1...`);
  * output sizes equal the partition sizes they will be flashed into.

Exit code 0 = all checks passed, 1 = at least one failed.
"""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "third_party"))

from liblk.image import LkImage  # noqa: E402

LK_LOAD_BASE = 0x48200000
LK_HEADER_SIZE = 0x200
STOCK_LK_SHA256 = "abae072b56740da7babe55bbc1bd1822107c6b326a1d7fd278ad9ba771f04740"
EXPECTED_KEY_SHA1 = "abd7edd16fc634b18cd871111744d8432246b135"
KAERU_HOOK_VA = 0x48227EB4
KAERU_STAGE1_VA = 0x48377BB8
KAERU_MAX_STAGE2_SIZE = 128 * 1024

# name -> (VA, expected bytes after patching)
PATCHES = {
    "force_tee_green": (0x48227610, "00 22"),
    "spoof_device_locked": (0x482757CE, "01 23"),
    "force_green_state": (0x48254250, "00 23"),
    "spoof_lock_state": (0x482630D6, "00 bf"),
    "keep_vbmeta_cmdline": (0x48268B80, "e3 e7"),
}
OEM_PUBKEY_VA = 0x483770C0

failures = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'OK' if ok else 'FAIL'}] {label}" + (f" -- {detail}" if detail else ""))
    if not ok:
        failures.append(label)


def va_to_fileoff(va: int) -> int:
    return va - LK_LOAD_BASE + LK_HEADER_SIZE


def decode_thumb_bl(src: int, insn: bytes) -> tuple[bool, int]:
    """Decode a 32-bit Thumb-2 BL instruction, returning (is_bl, target_va)."""
    hw1, hw2 = struct.unpack("<HH", insn)
    is_bl = (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    i1 = (~(j1 ^ s)) & 1
    i2 = (~(j2 ^ s)) & 1
    off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        off -= 1 << 25
    return is_bl, (src + 4 + off) & 0xFFFFFFFF


def rsa_modulus(key_path: Path) -> bytes:
    try:
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_private_key(key_path.read_bytes(), None)
        return key.public_key().public_numbers().n.to_bytes(256, "big")
    except ImportError:
        out = subprocess.run(
            ["openssl", "rsa", "-in", str(key_path), "-modulus", "-noout"],
            capture_output=True, text=True, check=True).stdout
        modulus_hex = out.strip().split("=", 1)[1]
        return bytes.fromhex(modulus_hex.zfill(512))


def split_der(data: bytes) -> list[bytes]:
    """Split DER bytes into their top-level elements (tag + length + value)."""
    elements, pos = [], 0
    while pos < len(data):
        start = pos
        pos += 1  # tag byte (all cert2 tags here are single-byte)
        first_len = data[pos]
        pos += 1
        if first_len & 0x80:  # long form
            n = first_len & 0x7F
            length = int.from_bytes(data[pos:pos + n], "big")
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


def forged_hashes(cert2_data: bytes, expected_mode: str | None = None) -> tuple[bytes, bytes]:
    """Extract (header_hash, image_hash) from a bypassed cert2.

    OVERRIDE: the first element is ``SEQUENCE { [0] { OID, header, OID, image } }``
    followed by the untouched original certificate (so preloaders whose TBS
    scanner uses ``mode=1`` + ``mode=2`` atomically skip ``[0]``).
    WRAP: the first element is a BIT STRING wrapping the original cert, and the
    second element is a re-encoded cert with the new hashes.
    """
    from pyasn1.codec.der import decoder as der_decoder
    from liblk.structures.certificate import Certificate

    elements = split_der(cert2_data)
    if (
        len(elements) == 2
        and elements[0][0] == 0x30
        and der_value(elements[0]).startswith(b"\xa0")
    ):
        if expected_mode is not None:
            assert expected_mode == "override", f"expected {expected_mode}, got override"
        inner_elements = split_der(der_value(elements[0]))
        assert len(inner_elements) == 1 and inner_elements[0][0] == 0xA0, (
            "expected single [0] element inside OVERRIDE SEQUENCE"
        )
        Certificate.from_bytes(elements[1])  # untouched original cert2 must be valid
        children, rest = [], der_value(inner_elements[0])
        while rest:
            child, rest = der_decoder.decode(rest)
            children.append(child)
        assert len(children) == 4, f"expected 4 items in [0], got {len(children)}"
        assert str(children[0]) == "2.16.886.2454.2.4", f"unexpected header OID {children[0]}"
        assert str(children[2]) == "2.16.886.2454.2.1", f"unexpected image OID {children[2]}"
        return bytes(children[1].asOctets()), bytes(children[3].asOctets())

    if elements and elements[0][0] == 0xA0:
        raise AssertionError(
            "bare [0] OVERRIDE without outer SEQUENCE is rejected by chopin preloader"
        )

    # WRAP: BIT STRING + forged cert.
    if expected_mode is not None:
        assert expected_mode == "wrap", f"expected {expected_mode}, got wrap"
    assert len(elements) >= 2 and elements[0][0] == 0x03, "expected WRAP BIT STRING"
    cert = Certificate.from_bytes(elements[1])
    return cert.header_hash, cert.image_hash


def verify_lk(
    path: Path,
    key_path: Path,
    expect_kaeru: bool = False,
    expected_mode: str | None = None,
) -> None:
    print(f"\n== {path.name} ==")
    data = path.read_bytes()
    check("size is the lk_a partition size (8 MiB)", len(data) == 8 * 1024 * 1024,
          f"{len(data)} bytes")

    for name, (va, expected) in PATCHES.items():
        off = va_to_fileoff(va)
        n = len(bytes.fromhex(expected))
        got = data[off:off + n].hex(" ")
        check(f"{name} @ {va:#x}", got == expected, f"found '{got}'")

    check("disable_vfy_policy: no '01 00 03 02' left",
          data.count(bytes.fromhex("01 00 03 02")) == 0)
    check("disable_vfy_policy_ro: no '... 03 00 03 00' left",
          data.count(bytes.fromhex("00 00 00 00 00 00 00 00 03 00 03 00")) == 0)

    off = va_to_fileoff(OEM_PUBKEY_VA)
    check("OEM public-key table == RSA-2048 modulus of vbmeta.pem",
          data[off:off + 256] == rsa_modulus(key_path),
          f"first bytes {data[off:off + 8].hex(' ')}")

    image = LkImage(data)
    expected_parts = ["lk", "lk_main_dtb", "kaeru"] if expect_kaeru else ["lk", "lk_main_dtb"]
    check(f"liblk parses partitions {' + '.join(expected_parts)}",
          list(image.partitions) == expected_parts,
          str(list(image.partitions)))

    if expect_kaeru and "lk" in image.partitions:
        lk_part = image.partitions["lk"]
        lk_bytes = bytes(lk_part.data)
        hook_off = KAERU_HOOK_VA - LK_LOAD_BASE
        is_bl, target = decode_thumb_bl(KAERU_HOOK_VA, lk_bytes[hook_off:hook_off + 4])
        check(f"target_init BL hook @ {KAERU_HOOK_VA:#x} -> stage1 ({KAERU_STAGE1_VA:#x})",
              is_bl and target == KAERU_STAGE1_VA,
              f"is_bl={is_bl}, target={target:#x}")
        new_bss = LK_LOAD_BASE + lk_part.header.data_size
        check("stage1 appended cleanly with 16-byte alignment",
              lk_part.header.data_size > (KAERU_STAGE1_VA - LK_LOAD_BASE)
              and (lk_part.header.data_size % 16) == 0,
              f"data_size={lk_part.header.data_size:#x}, new_bss={new_bss:#x}")
        check("original __bss_start markers relocated",
              lk_bytes.count(struct.pack("<I", KAERU_STAGE1_VA)) == 0
              and lk_bytes.count(struct.pack("<I", new_bss)) >= 3,
              f"old_hits={lk_bytes.count(struct.pack('<I', KAERU_STAGE1_VA))}, "
              f"new_hits={lk_bytes.count(struct.pack('<I', new_bss))}")
        if "kaeru" in image.partitions:
            s2_len = len(image.partitions["kaeru"].data)
            check("kaeru stage2 sub-partition non-empty and <= 128 KiB",
                  0 < s2_len <= KAERU_MAX_STAGE2_SIZE,
                  f"{s2_len} bytes")

    for name, part in image.partitions.items():
        if part.cert2 is None:
            continue
        if part.matches_cert2() is True:
            check(f"cert2 hashes match for partition '{name}' (original cert)",
                  True, f"cert2 length {len(part.cert2.data)}")
        else:  # bypassed cert2: verify the forged hashes directly
            header_hash, image_hash = forged_hashes(part.cert2.data, expected_mode)
            mode_label = f" ({expected_mode})" if expected_mode else ""
            check(f"forged cert2{mode_label} hashes match for partition '{name}'",
                  (header_hash, image_hash) == part.compute_hashes(),
                  f"cert2 length {len(part.cert2.data)}")


def source_vbmeta_fields(backup_dir: Path) -> tuple[int, int] | None:
    """(rollback_index, flags) of the backup's vbmeta_a, or None."""
    zst = backup_dir / "partitions" / "vbmeta_a.img.zst"
    if not zst.exists():
        return None
    head = subprocess.run(["zstd", "-dcq", str(zst)],
                          capture_output=True, check=True).stdout[:256]
    if head[:4] != b"AVB0":
        return None
    rb, = struct.unpack_from(">Q", head, 112)
    flags, = struct.unpack_from(">I", head, 120)
    return rb, flags


def verify_vbmeta(path: Path, backup_dir: Path) -> None:
    print(f"\n== {path.name} ==")
    check("size is the vbmeta partition size (8 MiB)",
          path.stat().st_size == 8 * 1024 * 1024, f"{path.stat().st_size} bytes")
    out = subprocess.run(
        [sys.executable, str(REPO_ROOT / "third_party" / "avbtool.py"),
         "info_image", "--image", str(path)],
        capture_output=True, text=True, check=True).stdout
    print("  " + "\n  ".join(out.splitlines()[:12]))

    def has(needle: str) -> bool:
        return needle in out

    check("algorithm is SHA256_RSA2048", has("Algorithm:                SHA256_RSA2048"))
    src = source_vbmeta_fields(backup_dir)
    if src is not None:
        rb, flags = src
        check(f"flags preserved from source vbmeta ({flags})",
              has(f"Flags:                    {flags}"))
        check(f"rollback index preserved from source vbmeta ({rb})",
              has(f"Rollback Index:           {rb}"))
    check("top-level public key sha1 == chain key sha1",
          out.count(EXPECTED_KEY_SHA1) == 4,  # top-level + 3 chain descriptors
          f"{out.count(EXPECTED_KEY_SHA1)} occurrences of {EXPECTED_KEY_SHA1}")
    for part in ("boot", "vbmeta_system", "vbmeta_vendor"):
        check(f"chain partition '{part}' present", f"Partition Name:          {part}" in out)


def main() -> int:
    out_dir = REPO_ROOT / "out"
    key_path = REPO_ROOT / "keys" / "vbmeta.pem"
    backup_dir = REPO_ROOT.parent / "chopin-backup-20261227-rsa2048"
    for name, mode in (
        ("lk_a_patched_override.img", "override"),
        ("lk_a_patched_wrap.img", "wrap"),
    ):
        verify_lk(out_dir / name, key_path, expect_kaeru=False, expected_mode=mode)
    for name, mode in (
        ("lk_a_kaeru_wrap.img", "wrap"),
        ("lk_a_kaeru_override.img", "override"),
    ):
        kaeru_img = out_dir / name
        if kaeru_img.exists():
            verify_lk(kaeru_img, key_path, expect_kaeru=True, expected_mode=mode)
    verify_vbmeta(out_dir / "vbmeta_a_new.img", backup_dir)

    print(f"\n{'ALL CHECKS PASSED' if not failures else 'FAILURES: ' + ', '.join(failures)}")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
