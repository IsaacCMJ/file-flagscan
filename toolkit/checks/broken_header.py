"""Check: a file whose first bytes were overwritten, so nothing recognises it any more.

The rest of the file still gives it away. Every PNG has the letters IHDR at byte 12, and a JPEG has
JFIF or Exif at byte 6, whatever was done to the bytes before them. When one of those is found,
the right header is put back and the repaired copy is handed on to be saved and scanned.
"""
import os

from ..filetype import PNG_MAGIC
from ..model import Finding, Kind, Target
from . import check


def repair(data):
    """Return (extension, description, repaired bytes, the header it should have had), or None."""
    if data[12:16] == b"IHDR" and data[:8] != PNG_MAGIC:
        return "png", "PNG image", PNG_MAGIC + data[8:], PNG_MAGIC
    if data[6:10] in (b"JFIF", b"Exif") and data[:3] != b"\xff\xd8\xff":
        header = b"\xff\xd8\xff" + (b"\xe0" if data[6:10] == b"JFIF" else b"\xe1")
        return "jpg", "JPEG image", header + data[4:], header
    return None


@check("broken_header", about="A PNG or JPEG whose first bytes were overwritten: repairs it and saves a copy",
       types=("unknown",))
def broken_header(target, context):
    repaired = repair(target.data)
    if repaired is None:
        return []
    extension, description, data, header = repaired
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    new_name = f"{stem}.repaired.{extension}"
    was = target.data[:len(header)].hex(" ")
    return [
        Finding(Kind.WARNING, f"this is a {description} with a broken header: it starts {was} "
                f"and should start {header.hex(' ')}", check="broken_header"),
        Finding(Kind.DATA, f"repaired copy: {new_name}", check="broken_header",
                data=Target(name=new_name, data=data, origin=f"{target.name}, header repaired"), save_as=new_name),
        Finding(Kind.NEXT, f"Open the repaired copy and look at it: {new_name}", check="broken_header"),
    ]
