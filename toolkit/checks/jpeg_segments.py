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

The walk itself lives in toolkit/jpeg.py, shared with the metadata and hidden-files checks. It
also steps over bytes that sit between segments and belong to none (junk): viewers skip them, so
this check warns about them and scans them as their own block.
"""
import os
import struct

from ..filetype import identify
from ..jpeg import app_name, read_segments, walk  # noqa: F401  (read_segments: other modules import it from here)
from ..model import Finding, Kind, Target
from . import check
from .decode import _preview, decode_findings
from .hidden_files import mpf_pictures

FRAME_KINDS = {0xC0: "baseline", 0xC1: "extended", 0xC2: "progressive", 0xC3: "lossless"}
NAMES = {0xC4: "DHT", 0xCC: "DAC", 0xD9: "EOI", 0xDA: "SOS", 0xDB: "DQT", 0xDD: "DRI", 0xFE: "COM"}
PROBLEMS = {
    "damaged": "the segments can't be followed any further: the JPEG is damaged",
    "cut short": "the JPEG is cut short: a segment runs past the end of the file",
    "no end": "no end marker (FF D9): the JPEG is cut short, or its end was overwritten",
}
SCAN_JUNK_FROM = 8   # junk this long or longer is also scanned as its own block


def _is_frame(marker):
    """SOF0 to SOF15, the frame header, except three markers in that range that are something else."""
    return 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC)


def segment_name(marker, body):
    if 0xE0 <= marker <= 0xEF:
        name = app_name(marker - 0xE0, body)
        return f"APP{marker - 0xE0}" + (f" {name}" if name else "")
    if _is_frame(marker):
        return f"SOF{marker - 0xC0}"
    return NAMES.get(marker, f"FF{marker:02X}")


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


def _extension(data):
    """The extension for a copy of some bytes: what they are, txt for text, bin for anything else."""
    kind = identify(data)[0]
    return kind if kind not in ("unknown", "text") else ("txt" if kind == "text" else "bin")


@check("jpeg_segments", about="Walks a JPEG's segments: size and kind, comments (decoded), APP segments "
       "nothing known writes, bytes between segments, and damage", types=("jpg",), title="JPEG segments")
def jpeg_segments(target, context):
    data = target.data
    walked = walk(data)
    segments, problem = walked.segments, walked.problem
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
        elif marker == 0xEA and app_name(10, body) == "comment":
            # PhotoStudio's Unicode comment: "UNICODE" and a zero byte, then UTF-16 text, high byte first
            text = body[8:].decode("utf-16-be", "replace").rstrip("\x00").encode("utf-8")
            findings.append(Finding(Kind.NOTE, f"comment: {_preview(text)}", check="jpeg_segments", where=where))
            findings += decode_findings(text, context, "jpeg_segments", lambda _: "JPEG comment")
        elif 0xE0 <= marker <= 0xEF and app_name(marker - 0xE0, body) is None:
            number = marker - 0xE0
            new_name = f"{stem}_app{number}_0x{offset:x}.{_extension(body)}"
            # the offset is in the note itself, so two segments that look alike still get a note each
            findings.append(Finding(Kind.NOTE, f"APP{number} segment '{_label(body)}' at 0x{offset:x} "
                                    f"({len(body):,} bytes): not one the tool knows, so its contents are scanned below",
                                    check="jpeg_segments"))
            # the outer file's hidden-files check already searched these bytes, so the copy skips it
            findings.append(Finding(Kind.DATA, f"the segment's contents: {new_name}", check="jpeg_segments",
                                    data=Target(name=new_name, data=body, origin=f"{target.name}, APP{number} segment",
                                                skip_checks=("hidden_files",))))

    for offset, junk in walked.junk:
        # bytes that belong to no segment: viewers skip them, which makes them a hiding place
        following = next((segment_name(marker, body) for at, marker, body in segments if at >= offset + len(junk)),
                         "next")
        findings.append(Finding(Kind.WARNING, f"{len(junk):,} bytes between segments, before the {following} segment: "
                                "viewers skip them, so they can hide data", check="jpeg_segments",
                                where=f"offset 0x{offset:x}"))
        if len(junk) >= SCAN_JUNK_FROM:
            new_name = f"{stem}_between_0x{offset:x}.{_extension(junk)}"
            findings.append(Finding(Kind.DATA, f"the bytes: {new_name}", check="jpeg_segments",
                                    data=Target(name=new_name, data=junk, origin=f"{target.name}, between segments",
                                                skip_checks=("hidden_files",))))

    if problem:
        what, at = problem
        findings.append(Finding(Kind.WARNING, PROBLEMS[what], check="jpeg_segments", where=f"offset 0x{at:x}"))
    return findings
