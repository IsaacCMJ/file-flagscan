"""Check: files tucked inside other files, and data added after a file's official end.

Two classic hiding places. Most formats say where they finish (a PNG ends with its IEND chunk,
a JPEG with FF D9), and viewers stop reading there, so anything stuck on afterwards is invisible
when the file is opened. And every format starts with a signature, so finding one in the middle
of a file means another file probably starts there. Whatever is found is handed back as new
data, and the engine scans it as its own block.
"""
import os
import re
import struct

from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check, step

DEFAULT_MAX_HIDDEN = 20   # how many hidden files to report for one file

# Signatures trusted in the middle of a file: 4 bytes or more, so a chance match is very rare.
# Short ones (BM for a bitmap, MZ for a Windows program) turn up by accident all through a large file.
INSIDE_SIGNATURES = [
    (rb"\x89PNG\r\n\x1a\n", "png", "PNG image"),
    (rb"\xff\xd8\xff[\xdb\xe0\xe1\xee]", "jpg", "JPEG image"),
    (rb"GIF8[79]a", "gif", "GIF image"),
    (rb"%PDF-", "pdf", "PDF document"),
    (rb"PK\x03\x04", "zip", "ZIP archive"),
    (rb"\x1f\x8b\x08[\x00-\x1f]", "gz", "gzip archive"),
    (rb"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (rb"Rar!\x1a\x07", "rar", "RAR archive"),
    (rb"\x7fELF", "elf", "Linux program (ELF)"),
    (rb"SQLite format 3\x00", "sqlite", "SQLite database"),
]
_INSIDE = re.compile(b"|".join(b"(" + pattern + b")" for pattern, _, _ in INSIDE_SIGNATURES), re.DOTALL)

# Inside these, signatures are either compressed away or belong to the archive's own members
# (every file in a zip starts with PK), so the archives check is the one to open them.
ARCHIVES = {"zip", "gz", "bz2", "xz", "7z", "rar", "tar"}


def png_end(data):
    """Where a PNG officially ends: just after its IEND chunk. None if the chunks can't be followed."""
    position = 8
    while position + 12 <= len(data):
        length, name = struct.unpack(">I4s", data[position:position + 8])
        position += 12 + length   # 4 length + 4 name + the body + 4 checksum
        if name == b"IEND":
            return position if position <= len(data) else None
    return None


def jpeg_end(data):
    """Where a JPEG officially ends: just after the FF D9 that closes its image data."""
    position = 2
    while position + 4 <= len(data):
        if data[position] != 0xFF:
            return None
        marker = data[position + 1]
        if marker == 0xFF:                                   # padding
            position += 1
        elif marker in (0x01, 0xD8) or 0xD0 <= marker <= 0xD7:   # markers with no length
            position += 2
        elif marker == 0xD9:
            return position + 2
        else:
            length = struct.unpack(">H", data[position + 2:position + 4])[0]
            if marker == 0xDA:   # start of the image data, which runs until the end marker
                end = data.find(b"\xff\xd9", position + 2 + length)
                return end + 2 if end != -1 else None
            position += 2 + length
    return None


def pdf_end(data):
    """Where a PDF ends: after its last %%EOF. A PDF that was edited and re-saved can carry
    harmless extra data here, so this one gives false alarms now and then."""
    marker = data.rfind(b"%%EOF")
    return marker + 5 if marker != -1 else None


def zip_end(data):
    """Where a zip ends: after its end record (PK 05 06) and the comment that record allows."""
    record = data.rfind(b"PK\x05\x06")
    if record == -1 or record + 22 > len(data):
        return None
    return record + 22 + struct.unpack("<H", data[record + 20:record + 22])[0]


END_FINDERS = {"png": png_end, "jpg": jpeg_end, "pdf": pdf_end, "zip": zip_end}


def jpeg_app_ranges(data):
    """The byte ranges of a JPEG's APPn header segments (FF E0 to FF EF), where a camera or phone
    keeps its small preview. A JPEG signature inside one of these is a thumbnail, not a hidden file."""
    ranges, position = [], 2
    while position + 4 <= len(data) and data[position] == 0xFF:
        marker = data[position + 1]
        if marker == 0x01 or 0xD0 <= marker <= 0xD9:   # markers that carry no length
            position += 2
            continue
        length = struct.unpack(">H", data[position + 2:position + 4])[0]
        if 0xE0 <= marker <= 0xEF:
            ranges.append((position + 4, position + 2 + length))
        if marker == 0xDA:   # start of the image data: the header is over
            break
        position += 2 + length
    return ranges


def _child(parent, new_name, data, where):
    # the parent's scan already covered every signature in these bytes, so the copy isn't searched again
    return Target(name=new_name, data=data, origin=f"{parent.name}, {where}", skip_checks=("hidden_files",))


@check("hidden_files", about="Files inside other files, and data added after a file's official end")
def hidden_files(target, context):
    type_key, description = identify(target.data)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    findings, thumbs = [], []

    after_end_at = None
    finder = END_FINDERS.get(type_key)
    end = finder(target.data) if finder else None
    if end is not None and target.data[end:].strip(b"\x00\r\n\t "):
        after_end_at = end
        extra = target.data[end:]
        kind = identify(extra)
        extension = kind[0] if kind[0] not in ("unknown", "text") else ("txt" if kind[0] == "text" else "bin")
        new_name = f"{stem}_after_end.{extension}"
        what = f", which is a {kind[1]}" if kind[0] not in ("unknown", "text") else ""
        findings.append(Finding(Kind.WARNING, f"{len(extra):,} bytes of extra data after the end of the {description}{what}",
                                check="hidden_files", where=f"offset 0x{end:x}"))
        findings.append(Finding(Kind.DATA, f"the extra data: {new_name}", check="hidden_files",
                                data=_child(target, new_name, extra, f"after the end, offset 0x{end:x}")))

    if type_key not in ARCHIVES:
        app_ranges = jpeg_app_ranges(target.data) if type_key == "jpg" else []
        all_hits = [match for match in _INSIDE.finditer(target.data)
                    if match.start() > 0 and match.start() != after_end_at]
        hits = []
        for match in all_hits:
            extension = INSIDE_SIGNATURES[match.lastindex - 1][1]
            if extension == "jpg" and any(start <= match.start() < end for start, end in app_ranges):
                thumbs.append(match)   # a JPEG inside the photo's own header is the EXIF thumbnail
            else:
                hits.append(match)
        for match in thumbs:
            offset = match.start()
            thumbnail = target.data[offset:]
            end = jpeg_end(thumbnail)
            thumbnail = thumbnail[:end] if end else thumbnail
            new_name = f"{stem}.thumbnail.jpg"
            findings.append(Finding(Kind.NOTE, f"EXIF thumbnail, {len(thumbnail):,} bytes: compare it with the photo, "
                                    "an edited photo can keep its old thumbnail", check="hidden_files",
                                    where=f"offset 0x{offset:x}"))
            findings.append(Finding(Kind.DATA, f"the thumbnail: {new_name}", check="hidden_files", save_as=new_name,
                                    data=_child(target, new_name, thumbnail, "EXIF thumbnail")))
        most = context.config.get("limits", {}).get("hidden", DEFAULT_MAX_HIDDEN)
        for match in hits[:most]:
            _, extension, inner_description = INSIDE_SIGNATURES[match.lastindex - 1]
            offset = match.start()
            new_name = f"{stem}_0x{offset:x}.{extension}"
            findings.append(Finding(Kind.WARNING, f"{inner_description} found inside", check="hidden_files",
                                    where=f"offset 0x{offset:x}"))
            findings.append(Finding(Kind.DATA, f"the file inside: {new_name}", check="hidden_files",
                                    data=_child(target, new_name, target.data[offset:], f"offset 0x{offset:x}")))
        if len(hits) > most:
            findings.append(Finding(Kind.NOTE, f"{len(hits) - most} more signatures inside were not followed "
                                    f"(the limit is {most}: 'hidden' under [limits] in flagscan.toml)", check="hidden_files"))

    if findings:
        findings.append(Finding(Kind.NEXT, f"To save what was found inside to disk: binwalk -e {target.name}",
                                check="hidden_files"))
        inside = sum(1 for finding in findings if finding.kind is Kind.DATA) - (after_end_at is not None) - len(thumbs)
        parts = ([f"{inside} file{'s' if inside != 1 else ''} inside"] if inside else []) + \
                ([f"{len(thumbs)} EXIF thumbnail{'s' if len(thumbs) != 1 else ''}"] if thumbs else []) + \
                (["extra data after the end"] if after_end_at is not None else [])
        findings.insert(0, step("hidden_files", " and ".join(parts) + " (see below)" if parts
                                else "nothing followed (see below)"))
    return findings
