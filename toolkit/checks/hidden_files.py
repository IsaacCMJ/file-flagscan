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
from ..jpeg import EOI, SOS, walk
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
    """Where a JPEG officially ends: just after the FF D9 that closes its image data. The header is
    walked like everywhere else (toolkit/jpeg.py: fill bytes and junk between segments are stepped
    over); the image data after the start-of-scan segment runs until the first FF D9."""
    segments = walk(data, header_only=True).segments
    if not segments:
        return None
    offset, marker, body = segments[-1]
    if marker == EOI:
        return offset + 2
    if marker == SOS:
        end = data.find(b"\xff\xd9", offset + 4 + len(body))
        return end + 2 if end != -1 else None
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


def _app_segments(data):
    """A JPEG's APPn header segments (FF E0 to FF EF) as [(where the body starts, marker, body)]."""
    return [(offset + 4, marker, body) for offset, marker, body in walk(data, header_only=True).segments
            if 0xE0 <= marker <= 0xEF]


def jpeg_app_ranges(data):
    """The byte ranges of a JPEG's APPn header segments (FF E0 to FF EF), where a camera or phone
    keeps its small preview. A JPEG signature inside one of these is a thumbnail, not a hidden file."""
    return [(start, start + len(body)) for start, _, body in _app_segments(data)]


# Which APP segment a thumbnail sits in says what kept it there
THUMBNAIL_KINDS = [(0xE1, b"Exif\x00", "EXIF thumbnail"), (0xED, b"Photoshop 3.0\x00", "Photoshop thumbnail"),
                   (0xED, b"Adobe_Photoshop2.5", "Photoshop thumbnail"), (0xE2, b"FPXR\x00", "FlashPix preview")]


def _thumbnail_kind(segments, offset):
    """What a thumbnail found at `offset` is called, from the APP segment it sits in."""
    for start, marker, body in segments:
        if start <= offset < start + len(body):
            for kind_marker, name_start, kind in THUMBNAIL_KINDS:
                if marker == kind_marker and body.startswith(name_start):
                    return kind
            return f"thumbnail in the APP{marker - 0xE0} segment"
    return "thumbnail"


def mpf_pictures(data):
    """The extra pictures a phone or 3D camera lists in a JPEG's MPF index (an APP2 segment that
    starts "MPF"), as [(where it starts in the file, its size)], leaving out the first entry, which
    is the main picture itself. Empty when there is no index, or it doesn't make sense.

    Phones store a depth map or an HDR gain map, and 3D cameras the second half of a stereo pair,
    after the main picture's end marker. The index says exactly where each one sits."""
    for start, marker, body in _app_segments(data):
        if marker == 0xE2 and body.startswith(b"MPF\x00"):
            return _mpf_index(data, start + 4, body[4:])
    return []


def _mpf_index(data, header_at, header):
    """Read an MPF index. It is laid out like EXIF: a TIFF header, then a table of tagged entries.
    Tag B002 lists the pictures, 16 bytes each: what it is, its size, and where it starts, counted
    from the header's own position (`header_at` in the file)."""
    order = {b"II*\x00": "<", b"MM\x00*": ">"}.get(header[:4])
    if order is None or len(header) < 8:
        return []
    table = struct.unpack(order + "I", header[4:8])[0]
    if table + 2 > len(header):
        return []
    entries = None
    for number in range(struct.unpack(order + "H", header[table:table + 2])[0]):
        at = table + 2 + 12 * number
        if at + 12 > len(header):
            return []
        tag, _, count, value = struct.unpack(order + "HHII", header[at:at + 12])
        if tag == 0xB002:
            entries = (value, count)
    if entries is None:
        return []
    start, count = entries
    if count % 16 or start + count > len(header):
        return []
    pictures = []
    for number in range(1, count // 16):   # entry 0 is the main picture itself
        _, size, offset, _, _ = struct.unpack(order + "IIIHH", header[start + 16 * number:start + 16 * number + 16])
        where = header_at + offset
        if size == 0 or where + size > len(data):
            return []   # an index that points outside the file: trust none of it
        pictures.append((where, size))
    return sorted(pictures)


def _child(parent, new_name, data, where):
    # the parent's scan already covered every signature in these bytes, so the copy isn't searched again
    return Target(name=new_name, data=data, origin=f"{parent.name}, {where}", skip_checks=("hidden_files",))


@check("hidden_files", about="Files inside other files, and data added after a file's official end")
def hidden_files(target, context):
    type_key, description = identify(target.data)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    findings, thumbs, thumb_kinds, mpf = [], [], [], []

    after_end_at = None
    finder = END_FINDERS.get(type_key)
    end = finder(target.data) if finder else None
    if end is not None and target.data[end:].strip(b"\x00\r\n\t "):
        start = end
        if type_key == "jpg":
            # pictures a multi-picture (MPF) index lists after the end are normal, but only when each
            # one sits exactly where the index says; anything else after the end still gets the warning
            listed = mpf_pictures(target.data)
            for number, (where, size) in enumerate(listed, 2):
                if where != start:
                    break   # not where the index says: trust it no further
                mpf.append((where, where + size))
                new_name = f"{stem}_mpf{number}.jpg"
                findings.append(Finding(Kind.NOTE, f"picture {number} of {len(listed) + 1} in a multi-picture file "
                                        f"(MPF), {size:,} bytes: phones and 3D cameras keep extra pictures here "
                                        "(a depth map, an HDR gain map, a stereo twin)", check="hidden_files",
                                        where=f"offset 0x{where:x}"))
                # a picture of its own, scanned in full (hidden files too), since nothing here looks inside it
                findings.append(Finding(Kind.DATA, f"the picture: {new_name}", check="hidden_files",
                                        data=Target(name=new_name, data=target.data[where:where + size],
                                                    origin=f"{target.name}, MPF picture {number}")))
                start = where + size
        extra = target.data[start:]
        if extra.strip(b"\x00\r\n\t "):
            after_end_at = start
            kind = identify(extra)
            extension = kind[0] if kind[0] not in ("unknown", "text") else ("txt" if kind[0] == "text" else "bin")
            new_name = f"{stem}_after_end.{extension}"
            what = f", which is a {kind[1]}" if kind[0] not in ("unknown", "text") else ""
            after = ("after the last picture of the multi-picture file (MPF)" if mpf
                     else f"after the end of the {description}")
            findings.append(Finding(Kind.WARNING, f"{len(extra):,} bytes of extra data {after}{what}",
                                    check="hidden_files", where=f"offset 0x{start:x}"))
            findings.append(Finding(Kind.DATA, f"the extra data: {new_name}", check="hidden_files",
                                    data=_child(target, new_name, extra, f"after the end, offset 0x{start:x}")))

    if type_key not in ARCHIVES:
        app_segments = _app_segments(target.data) if type_key == "jpg" else []
        all_hits = [match for match in _INSIDE.finditer(target.data)
                    if match.start() > 0 and match.start() != after_end_at
                    and not any(low <= match.start() < high for low, high in mpf)]   # MPF pictures scan themselves
        hits = []
        for match in all_hits:
            extension = INSIDE_SIGNATURES[match.lastindex - 1][1]
            if extension == "jpg" and any(start <= match.start() < start + len(body) for start, _, body in app_segments):
                thumbs.append(match)   # a JPEG inside the photo's own header is a thumbnail (EXIF's, Photoshop's...)
            else:
                hits.append(match)
        for number, match in enumerate(thumbs, 1):
            offset = match.start()
            thumbnail = target.data[offset:]
            end = jpeg_end(thumbnail)
            thumbnail = thumbnail[:end] if end else thumbnail
            kind = _thumbnail_kind(app_segments, offset)
            thumb_kinds.append(kind)
            # numbered from the second on, so two thumbnails (EXIF's and Photoshop's) don't overwrite each other
            new_name = f"{stem}.thumbnail{number if number > 1 else ''}.jpg"
            findings.append(Finding(Kind.NOTE, f"{kind}, {len(thumbnail):,} bytes: compare it with the photo, "
                                    "an edited photo can keep its old thumbnail", check="hidden_files",
                                    where=f"offset 0x{offset:x}"))
            findings.append(Finding(Kind.DATA, f"the thumbnail: {new_name}", check="hidden_files", save_as=new_name,
                                    data=_child(target, new_name, thumbnail, kind)))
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
        if any(finding.kind is Kind.WARNING for finding in findings):
            # only for something suspicious: a thumbnail or an MPF picture alone is normal
            findings.append(Finding(Kind.NEXT, f"To save what was found inside to disk: binwalk -e {target.name}",
                                    check="hidden_files"))
        inside = (sum(1 for finding in findings if finding.kind is Kind.DATA) - (after_end_at is not None)
                  - len(thumbs) - len(mpf))
        thumb_word = "EXIF thumbnail" if all(kind == "EXIF thumbnail" for kind in thumb_kinds) else "thumbnail"
        parts = ([f"{inside} file{'s' if inside != 1 else ''} inside"] if inside else []) + \
                ([f"{len(thumbs)} {thumb_word}{'s' if len(thumbs) != 1 else ''}"] if thumbs else []) + \
                ([f"{len(mpf)} MPF picture{'s' if len(mpf) != 1 else ''}"] if mpf else []) + \
                (["extra data after the end"] if after_end_at is not None else [])
        findings.insert(0, step("hidden_files", " and ".join(parts) + " (see below)" if parts
                                else "nothing followed (see below)"))
    return findings
