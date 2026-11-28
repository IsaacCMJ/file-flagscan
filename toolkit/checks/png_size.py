"""Check: recovers a PNG's real width and height when they were edited to hide part of the picture.

The IHDR chunk holds the width and height, and its checksum was worked out from them when the
file was made. Lowering the height in a hex editor makes viewers draw fewer rows, but people
rarely fix the checksum too. So the checksum still describes the real size: trying heights (and
then widths) until the checksum matches again gives the real size back.
"""
import os
import struct
import zlib

from ..model import Finding, Kind, Target
from . import check, step

MAX_SIZE = 10_000   # the largest width or height tried


def real_size(header, stored_checksum):
    """Return (width, height) that the IHDR checksum was made for, or None.

    Heights are tried first with the width kept, then widths with the height kept, because the
    usual trick changes just one of them. 20,000 checksums take a few milliseconds.
    """
    width, height = struct.unpack(">II", header[:8])
    rest = header[8:]
    for new_height in range(1, MAX_SIZE + 1):
        if zlib.crc32(b"IHDR" + struct.pack(">II", width, new_height) + rest) == stored_checksum:
            return width, new_height
    for new_width in range(1, MAX_SIZE + 1):
        if zlib.crc32(b"IHDR" + struct.pack(">II", new_width, height) + rest) == stored_checksum:
            return new_width, height
    return None


@check("png_size", about="Recovers a PNG's real width and height from the IHDR checksum, and saves a repaired copy",
       types=("png",), title="PNG size")
def png_size(target, context):
    data = target.data
    # IHDR is always the first chunk: 4 bytes of length, "IHDR", 13 bytes of header, 4 of checksum
    if data[12:16] != b"IHDR" or len(data) < 33:
        return [step("png_size", "skipped: the IHDR chunk isn't where it should be")]
    header = data[16:29]
    stored = struct.unpack(">I", data[29:33])[0]
    if zlib.crc32(b"IHDR" + header) == stored:
        return [step("png_size", "the size matches its checksum")]   # the size is what it was made with

    width, height = struct.unpack(">II", header[:8])
    found = real_size(header, stored)
    if found is None:
        return [
            Finding(Kind.WARNING, f"no width or height up to {MAX_SIZE:,} fits the IHDR checksum: "
                    "the checksum itself may have been changed", check="png_size"),
            Finding(Kind.NEXT, "No size fits the checksum: try larger heights by hand in a hex editor "
                    "(the height is the 4 bytes at offset 0x14)", check="png_size"),
        ]

    real_width, real_height = found
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    new_name = f"{stem}.fixed_size.png"
    repaired = data[:16] + struct.pack(">II", real_width, real_height) + data[24:]
    return [
        Finding(Kind.WARNING, f"the checksum matches {real_width} x {real_height}, but the file says "
                f"{width} x {height}: that's the real size, and part of the picture was hidden", check="png_size"),
        Finding(Kind.DATA, f"repaired copy: {new_name}", check="png_size", save_as=new_name,
                data=Target(name=new_name, data=repaired,
                            origin=f"{target.name}, real size {real_width} x {real_height} put back")),
        Finding(Kind.NEXT, f"Open the repaired copy and look at the part that was hidden: {new_name}", check="png_size"),
    ]
