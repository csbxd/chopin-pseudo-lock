#!/usr/bin/env python3
"""
Independent verification of the Route-2 outputs in `out/`.

Checks, without re-running the builder:
  * every patched instruction / table still holds the expected bytes
    (and the OEM public-key table equals the key's RSA modulus);
  * `liblk` parses the patched `lk` and both partitions' `cert2` hashes
    match the patched contents (i.e. the cert2 bypass worked);
  * the rebuilt top-level `vbmeta` is RSA-2048, flags=1, rollback 0 and
    all three chain descriptors point at the same key (`cdbb7717...`);
  * output sizes equal the partition sizes they will be flashed into.

Exit code 0 = all checks passed, 1 = at least one failed.
"""

from __future__ import annotations

import hashlib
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

# name -> (VA, expected bytes after patching)
PATCHES = {
    "force_tee_green": (0x48227610, "00 22"),
    "spoof_device_locked": (0x482757CE, "01 23"),
    "force_green_state": (0x48254250, "00 23"),
    "spoof_lock_state": (0x482630D6, "00 bf"),
}
OEM_PUBKEY_VA = 0x483770c0

failures = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'OK' if ok else 'FAIL'}] {label}" + (f" -- {detail}" if detail else ""))
    if not ok:
        failures.append(label)


def va_to_fileoff(va: int) -> int:
    return va - LK_LOAD_BASE + LK_HEADER_SIZE


def rsa_modulus(key_path: Path) -> bytes:
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(key_path.read_bytes(), None)
    return key.public_key().public_numbers().n.to_bytes(256, "big")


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


def forged_hashes(cert2_data: bytes) -> tuple[bytes, bytes]:
    """Extract (header_hash, image_hash) from a bypassed cert2.

    OVERRIDE: the first element is a [0] block with
    OID, header BIT STRING, OID, image BIT STRING.
    WRAP: the second element is a re-encoded cert with the new hashes.
    """
    from pyasn1.codec.der import decoder as der_decoder
    elements = split_der(cert2_data)
    if elements[0][0] == 0xA0:  # OVERRIDE: [0] { OID, header, OID, image }
        body = elements[0]
        pos = 2 if body[1] < 0x80 else 1 + 1 + (body[1] & 0x7F)
        children, rest = [], body[pos:]
        while rest:
            child, rest = der_decoder.decode(rest)
            children.append(child)
        return bytes(children[1].asOctets()), bytes(children[3].asOctets())
    # WRAP: second element is the forged cert.
    from liblk.structures.certificate import Certificate
    cert = Certificate.from_bytes(elements[1])
    return cert.header_hash, cert.image_hash


def verify_lk(path: Path, key_path: Path) -> None:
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
    check("liblk parses partitions lk + lk_main_dtb",
          list(image.partitions) == ["lk", "lk_main_dtb"],
          str(list(image.partitions)))
    for name, part in image.partitions.items():
        if part.matches_cert2() is True:
            check(f"cert2 hashes match for partition '{name}' (original cert)",
                  True, f"cert2 length {len(part.cert2.data)}")
        else:  # bypassed cert2: verify the forged hashes directly
            header_hash, image_hash = forged_hashes(part.cert2.data)
            check(f"forged cert2 hashes match for partition '{name}'",
                  (header_hash, image_hash) == part.compute_hashes(),
                  f"cert2 length {len(part.cert2.data)}")


def source_vbmeta_fields(backup_dir: Path) -> tuple[int, int] | None:
    """(rollback_index, flags) of the backup's vbmeta_a, or None."""
    import struct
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
    for name in ("lk_a_patched_override.img", "lk_a_patched_wrap.img"):
        verify_lk(out_dir / name, key_path)
    verify_vbmeta(out_dir / "vbmeta_a_new.img", backup_dir)

    print(f"\n{'ALL CHECKS PASSED' if not failures else 'FAILURES: ' + ', '.join(failures)}")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
