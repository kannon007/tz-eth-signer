#!/usr/bin/env python3
"""Wrap a gzipped cpio initramfs into a deterministic U-Boot legacy ramdisk image (`rootfs.cpio.uboot`)."""

import os
import struct
import sys
import zlib

IH_MAGIC = 0x27051956
IH_OS_LINUX = 5
IH_ARCH_ARM64 = 22
IH_TYPE_RAMDISK = 3
IH_COMP_NONE = 0


def main() -> None:
    if len(sys.argv) != 3:
        sys.stderr.write(f"Usage: {sys.argv[0]} <in.cpio.gz> <out.cpio.uboot>\n")
        sys.exit(2)

    in_path, out_path = sys.argv[1], sys.argv[2]
    with open(in_path, "rb") as f:
        data = f.read()

    # LR-10: Deterministic timestamp via SOURCE_DATE_EPOCH (defaults to 1700000000).
    timestamp = int(os.environ.get("SOURCE_DATE_EPOCH", "1700000000")) & 0xFFFFFFFF
    data_size = len(data)
    data_crc = zlib.crc32(data) & 0xFFFFFFFF
    name = b"ramdisk".ljust(32, b"\x00")[:32]

    # Build 64-byte U-Boot legacy image header with header CRC = 0 first, then compute CRC.
    hdr_zero = struct.pack(
        ">IIIIIIIBBBB32s",
        IH_MAGIC,
        0,
        timestamp,
        data_size,
        0,
        0,
        data_crc,
        IH_OS_LINUX,
        IH_ARCH_ARM64,
        IH_TYPE_RAMDISK,
        IH_COMP_NONE,
        name,
    )
    hdr_crc = zlib.crc32(hdr_zero) & 0xFFFFFFFF
    hdr = struct.pack(
        ">IIIIIIIBBBB32s",
        IH_MAGIC,
        hdr_crc,
        timestamp,
        data_size,
        0,
        0,
        data_crc,
        IH_OS_LINUX,
        IH_ARCH_ARM64,
        IH_TYPE_RAMDISK,
        IH_COMP_NONE,
        name,
    )
    assert len(hdr) == 64

    with open(out_path, "wb") as f:
        f.write(hdr)
        f.write(data)


if __name__ == "__main__":
    main()
