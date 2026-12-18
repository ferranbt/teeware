#!/usr/bin/env python3
"""Makes the disk Azure takes of a raw disk: `vhd.py disk.raw disk.vhd`.

A fixed VHD is the disk, of whole mebibytes, then a footer of 512 bytes.
"""
import shutil
import struct
import sys
import uuid

raw, vhd = sys.argv[1:]
shutil.copyfile(raw, vhd)
with open(vhd, "r+b") as disk:
    size = disk.seek(0, 2)
    size += -size % (1 << 20)
    # The geometry the format asks for, which nothing reads: the largest it can say.
    footer = struct.pack(
        ">8sIIQI4sI4sQQHBBII16sB427x",
        b"conectix", 2, 0x10000, 0xFFFFFFFFFFFFFFFF, 0, b"tee ", 0x10000, b"Wi2k",
        size, size, 65535, 16, 255, 2, 0, uuid.uuid4().bytes, 0,
    )
    checksum = ~sum(footer) & 0xFFFFFFFF
    disk.truncate(size)
    disk.seek(size)
    disk.write(footer[:64] + struct.pack(">I", checksum) + footer[68:])
