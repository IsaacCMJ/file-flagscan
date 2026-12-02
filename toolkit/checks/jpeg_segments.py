"""Check: walks a JPEG's segments: a summary line, its comments, APP segments nothing known
writes, and damage (Step 23).

How a JPEG is built
-------------------
A JPEG is a list of segments. Each starts with a two-byte marker, FF and then a byte that says
what it is, and most then give their own length in 2 bytes (counting those 2 bytes too):

    FF D8              start of image
    FF E0 len "JFIF"   APP0, the JFIF header. APP0 to APP15 (FF E0 to FF EF) are "application"
    FF E1 len "Exif"   segments; each starts with a name saying what wrote it
    FF FE len <text>   COM: a comment, free text, and a classic hiding place
    FF DB len ...      DQT: quantization tables
    FF C0 len ...      SOF0: the frame: height, width, and the kind (C0 baseline, C2 progressive)
    FF C4 len ...      DHT: Huffman tables
    FF DA len ...      SOS: start of scan; the compressed picture follows, with no length of its own
    FF D9              end of image; viewers stop reading here

The compressed picture runs until the next marker. Inside it a real FF byte is written FF 00, so
it can't be mistaken for a marker, and FF D0 to FF D7 are restart points. A progressive JPEG has
several scans, with tables between them. Data after the end marker is the hidden-files check's
job (Step 16), which also knows the extra pictures a phone's MPF index lists there.
"""
import os
import struct

from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check
from .decode import _preview, decode_findings
from .hidden_files import mpf_pictures

# APP segments the tool knows: the APP number, the name their data starts with, and a short name
KNOWN_APP = [
    (0, b"JFIF\x00", "JFIF"), (0, b"JFXX\x00", "JFXX"),
    (1, b"Exif\x00", "Exif"), (1, b"http://ns.adobe.com/xap/1.0/\x00", "XMP"),
    (1, b"http://ns.adobe.com/xmp/extension/\x00", "XMP extension"),
    (2, b"ICC_PROFILE\x00", "ICC"), (2, b"MPF\x00", "MPF"), (2, b"FPXR\x00", "FlashPix"),
    (12, b"Ducky", "Ducky"), (13, b"Photoshop 3.0\x00", "Photoshop"), (14, b"Adobe", "Adobe"),
]
FRAME_KINDS = {0xC0: "baseline", 0xC1: "extended", 0xC2: "progressive", 0xC3: "lossless"}
NAMES = {0xC4: "DHT", 0xCC: "DAC", 0xD9: "EOI", 0xDA: "SOS", 0xDB: "DQT", 0xDD: "DRI", 0xFE: "COM"}
PROBLEMS = {
    "damaged": "the segments can't be followed any further: the JPEG is damaged",
    "cut short": "the JPEG is cut short: a segment runs past the end of the file",
    "no end": "no end marker (FF D9): the JPEG is cut short, or its end was overwritten",
}


def _is_frame(marker):
    """SOF0 to SOF15, the frame header, except three markers in that range that are something else."""
    return 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC)


def app_name(number, body):
    """The short name of an APP segment the tool knows (JFIF, Exif, MPF...), or None."""
    for known_number, start, name in KNOWN_APP:
        if number == known_number and body.startswith(start):
            return name
    return None


def segment_name(marker, body):
    if 0xE0 <= marker <= 0xEF:
        name = app_name(marker - 0xE0, body)
        return f"APP{marker - 0xE0}" + (f" {name}" if name else "")
    if _is_frame(marker):
        return f"SOF{marker - 0xC0}"
    return NAMES.get(marker, f"FF{marker:02X}")


def _after_scan(data, position):
    """Where the compressed picture starting at `position` ends: the next real marker. A stuffed
    FF 00, a restart marker (FF D0 to FF D7) or a fill byte (FF FF) is still part of the picture."""
    while True:
        position = data.find(b"\xff", position)
        if position == -1 or position + 1 >= len(data):
            return None
        following = data[position + 1]
        if following in (0x00, 0xFF) or 0xD0 <= following <= 0xD7:
            position += 1
            continue
        return position


def read_segments(data):
    """Walk the segments after the start marker. Returns ([(offset, marker, body)], problem), where
    problem is None or (what went wrong, where): "damaged", "cut short" or "no end"."""
    segments, position = [], 2
    while position + 2 <= len(data):
        if data[position] != 0xFF:
            return segments, ("damaged", position)
        marker = data[position + 1]
        if marker == 0xFF:   # a fill byte before a marker
            position += 1
            continue
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:   # markers that carry no length
            segments.append((position, marker, b""))
            position += 2
            continue
        if marker == 0xD9:
            segments.append((position, marker, b""))
            return segments, None
        if position + 4 > len(data):
            return segments, ("cut short", position)
        length = struct.unpack(">H", data[position + 2:position + 4])[0]
        if length < 2 or position + 2 + length > len(data):
            return segments, ("cut short", position)
        segments.append((position, marker, data[position + 4:position + 2 + length]))
        position += 2 + length
        if marker == 0xDA:
            position = _after_scan(data, position)
            if position is None:
                return segments, ("no end", len(data))
    return segments, ("no end", len(data))


def _summary(names):
    """Runs of the same segment counted: DHT, DHT, DHT becomes DHT x3."""
    parts, index = [], 0
    while index < len(names):
        run = index
        while run < len(names) and names[run] == names[index]:
            run += 1
        parts.append(names[index] + (f" x{run - index}" if run - index > 1 else ""))
        index = run
    return ", ".join(parts)


def _label(body, limit=24):
    """An APP segment's own name for the report: its readable start, up to the first zero byte."""
    name = body.split(b"\x00", 1)[0][:limit]
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in name) or "no name"


@check("jpeg_segments", about="Walks a JPEG's segments: size and kind, comments (decoded), APP segments "
       "nothing known writes, and damage", types=("jpg",), title="JPEG segments")
def jpeg_segments(target, context):
    data = target.data
    segments, problem = read_segments(data)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    findings = []

    pictures = mpf_pictures(data)
    names = []
    for _, marker, body in segments:
        name = segment_name(marker, body)
        if name == "APP2 MPF" and pictures:
            name += f" ({len(pictures) + 1} pictures)"
        names.append(name)
    size = ""
    frame = next(((marker, body) for _, marker, body in segments if _is_frame(marker)), None)
    if frame and len(frame[1]) >= 5:
        height, width = struct.unpack(">HH", frame[1][1:5])
        size = f"{width} x {height} pixels, {FRAME_KINDS.get(frame[0], f'SOF{frame[0] - 0xC0}')}, "
    if names:
        findings.append(Finding(Kind.NOTE, f"{size}segments: {_summary(names)}", check="jpeg_segments"))

    for offset, marker, body in segments:
        where = f"{segment_name(marker, b'').split(' ')[0]} segment at offset 0x{offset:x}"
        if marker == 0xFE:
            # every comment is shown, then run through the decoders like a PNG text chunk
            findings.append(Finding(Kind.NOTE, f"comment: {_preview(body)}", check="jpeg_segments", where=where))
            findings += decode_findings(body, context, "jpeg_segments", lambda _: "JPEG comment")
        elif 0xE0 <= marker <= 0xEF and app_name(marker - 0xE0, body) is None:
            number = marker - 0xE0
            kind = identify(body)
            extension = kind[0] if kind[0] not in ("unknown", "text") else ("txt" if kind[0] == "text" else "bin")
            new_name = f"{stem}_app{number}_0x{offset:x}.{extension}"
            findings.append(Finding(Kind.NOTE, f"APP{number} segment '{_label(body)}' ({len(body):,} bytes): "
                                    "not one the tool knows, so its contents are scanned below",
                                    check="jpeg_segments", where=where))
            # the outer file's hidden-files check already searched these bytes, so the copy skips it
            findings.append(Finding(Kind.DATA, f"the segment's contents: {new_name}", check="jpeg_segments",
                                    data=Target(name=new_name, data=body, origin=f"{target.name}, APP{number} segment",
                                                skip_checks=("hidden_files",))))

    if problem:
        what, at = problem
        findings.append(Finding(Kind.WARNING, PROBLEMS[what], check="jpeg_segments", where=f"offset 0x{at:x}"))
    return findings
