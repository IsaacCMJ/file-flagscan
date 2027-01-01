"""Check: files tucked inside other files, and data added after a file's official end.

Two classic hiding places. Most formats say where they finish (a PNG ends with its IEND chunk,
a JPEG with FF D9), and viewers stop reading there, so anything stuck on afterwards is invisible
when the file is opened. And every format starts with a signature, so finding one in the middle
of a file means another file probably starts there. Whatever is found is handed back as new
data, and the engine scans it as its own block.

A piece cut out at a signature stops where that file really ends, for the formats that say where
(a PNG after IEND, a JPEG after FF D9, a zip after its end record), in every kind of file (Step
36). Before, each piece ran to the end of the file it was cut from: three pictures on a 360 KB
disk made three pieces of about 360 KB, each scanned in full.

An archive piece stops where the archive ends too (Step 37): a gzip or 7z here, and the bzip2,
xz and tar pieces binwalk cuts out. A compressed stream has no end marker, so it is unpacked, up
to 1 GB, with the output thrown away; one that is damaged, cut short or bigger stops where
unpacking stopped (Isaac's choice). On a 210 MB disk, 35 gzip pieces had taken 5.9 GB, for
0.15 MB of gzips. A GIF piece stops after its trailer, found by walking its blocks, or where its
blocks stop adding up (Step 41): on the same disk, three pieces cut at "GIF89a" in documentation
had taken 155 MB each. An ELF program and an SQLite database stop where their own header says, or
where it stops adding up (Step 42). PDF and RAR pieces still run to the end.

On a disk image, the disk image check (which runs first) scans each file on the disk itself. A
signature inside one of those files isn't cut out again: one note names them (Step 36). See
DiskFiles below for how a file is found in the image.

Signatures are looked for one at a time, by their first bytes, which never change (Step 40): one
pattern for them all read about 7 MB a second, and a 210 MB disk took 32 seconds; bytes.find takes
1.2 seconds, and finds the same ones.
"""
import bisect
import bz2
import io
import lzma
import os
import re
import struct
import tarfile
import zlib
from dataclasses import dataclass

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
# The bytes each signature above always starts with, looked for with bytes.find (Step 40); the rest of
# its pattern is checked where they are found.
SIGNATURE_STARTS = {"png": b"\x89PNG\r\n\x1a\n", "jpg": b"\xff\xd8\xff", "gif": b"GIF8", "pdf": b"%PDF-",
                    "zip": b"PK\x03\x04", "gz": b"\x1f\x8b\x08", "7z": b"7z\xbc\xaf\x27\x1c",
                    "rar": b"Rar!\x1a\x07", "elf": b"\x7fELF", "sqlite": b"SQLite format 3\x00"}
_EACH = [(SIGNATURE_STARTS[extension], re.compile(pattern, re.DOTALL), number)
         for number, (pattern, extension, _) in enumerate(INSIDE_SIGNATURES, 1)]


@dataclass(frozen=True)
class Hit:
    """A signature found in the data (Step 40), read as a match of the one pattern for every signature
    was read before: start() is where it starts, and lastindex its number in INSIDE_SIGNATURES, from 1."""
    at: int
    lastindex: int

    def start(self):
        return self.at


def signature_hits(data):
    """Every signature in `data`, in order, as Hits. Where one signature's bytes hold another's start,
    only the first counts, as when one pattern looked for them all."""
    found = []
    for start, whole, number in _EACH:
        at = data.find(start)
        while at != -1:
            match = whole.match(data, at)
            if match:
                found.append((at, match.end(), number))
            at = data.find(start, at + 1)
    hits, free_from = [], 0
    for at, end, number in sorted(found):
        if at >= free_from:
            hits.append(Hit(at, number))
            free_from = end
    return hits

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


def zip_piece_end(data):
    """Where a zip that starts the data ends, when more follows it (Step 36): after the first end
    record that says the zip's own list of members ends right before it. zip_end takes the last end
    record in the data, which in a piece of a disk can belong to a later zip."""
    record = data.find(b"PK\x05\x06")
    while record != -1:
        if record + 22 <= len(data):
            size, start, comment = struct.unpack("<IIH", data[record + 12:record + 22])
            if start + size == record and record + 22 + comment <= len(data):
                return record + 22 + comment
        record = data.find(b"PK\x05\x06", record + 1)
    return None


def gif_walk(data):
    """Walk the blocks of a GIF that starts the data (Step 41): (where the walk ended, how). A GIF has no
    length anywhere, but every block says how long it is: the header and screen size, a colour table
    whose size the screen size gives, then extensions (21) and pictures (2C), each made of sub-blocks
    that start with their length and end with an empty one, and last the trailer byte (3B). "end": just
    after the trailer; "broken": just after a byte where no block can start, as in text that only
    mentions GIF89a; "short": the data ran out first."""
    if len(data) < 13:
        return len(data), "short"
    if data[:6] not in (b"GIF87a", b"GIF89a"):
        return 6, "broken"
    at = 13 + (3 << ((data[10] & 7) + 1) if data[10] & 0x80 else 0)   # after the global colour table
    while at < len(data):
        kind = data[at]
        if kind == 0x3B:
            return at + 1, "end"
        if kind == 0x21:   # an extension: its label, then sub-blocks
            at += 2
        elif kind == 0x2C:   # a picture: where it sits and its size, a colour table, then the compressed pixels
            if at + 10 > len(data):
                return len(data), "short"
            flags = data[at + 9]
            at += 10 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0) + 1   # the 1: LZW's starting code size
        else:
            return at + 1, "broken"
        while at < len(data) and data[at]:   # sub-blocks, up to the empty one
            at += data[at] + 1
        at += 1
    return len(data), "short"


def gif_end(data):
    """Where a GIF that starts the data ends, after its trailer byte; None when its blocks don't add
    up or the data is cut short (Step 41)."""
    at, how = gif_walk(data)
    return at if how == "end" else None


def stops_where_it_breaks(walk):
    """A piece's end from a walk of its blocks (Step 41): where it ends, or just after the byte where its
    blocks stopped adding up, as an archive piece stops where unpacking stopped (Isaac's choice in Step
    37). None when the data ran out first, so more of it is looked through, and the piece of a file
    that is only cut short runs to the end of the data."""
    def finder(data):
        at, how = walk(data)
        return None if how == "short" else at
    return finder


def elf_walk(data):
    """Read the header and tables of an ELF program that starts the data (Step 42): (where it ends, how).
    Its end is the furthest of its header, its two tables (program headers and section headers), and the
    bytes its segments and sections take, all of which its header and tables give. "end": that end;
    "broken": just after the header, when the header can't be a program's (a chance signature); "short":
    a table or the end lies past the data."""
    if len(data) < 64:
        return len(data), "short"
    if data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return 6, "broken"
    order, wide = ("<" if data[5] == 1 else ">"), data[4] == 2
    phoff, shoff = struct.unpack_from(order + ("QQ" if wide else "II"), data, 32 if wide else 28)
    ehsize, phentsize, phnum, shentsize, shnum = struct.unpack_from(order + "HHHHH", data, 52 if wide else 40)
    if (ehsize != (64 if wide else 52) or (phnum and phentsize != (56 if wide else 32))
            or (shnum and shentsize != (64 if wide else 40))):
        return (64 if wide else 52), "broken"
    if phoff + phnum * phentsize > len(data) or shoff + shnum * shentsize > len(data):
        return len(data), "short"
    end = max(ehsize, phoff + phnum * phentsize, shoff + shnum * shentsize)
    for number in range(phnum):   # a segment: where its bytes start in the file, and how many there are
        fields = struct.unpack_from(order + ("QQQQ" if wide else "IIII"), data, phoff + number * phentsize + (8 if wide else 4))
        end = max(end, fields[0] + fields[3])   # p_offset + p_filesz
    for number in range(shnum):   # a section, but not one that takes no room in the file (SHT_NOBITS, 8)
        at = shoff + number * shentsize
        if struct.unpack_from(order + "I", data, at + 4)[0] != 8:
            offset, size = struct.unpack_from(order + ("QQ" if wide else "II"), data, at + (24 if wide else 16))
            end = max(end, offset + size)
    return (end, "end") if end <= len(data) else (len(data), "short")


def elf_end(data):
    """Where an ELF program that starts the data ends; None when its header doesn't add up or the data
    is cut short (Step 42)."""
    at, how = elf_walk(data)
    return at if how == "end" else None


def sqlite_walk(data):
    """Read the 100-byte header of an SQLite database that starts the data (Step 42): (where it ends,
    how). Its end is its page size times its number of pages. "broken": just after a page size that
    can't be (a chance signature, as in a program that holds SQLite's own text); "short": the end lies
    past the data, or the number of pages isn't kept (SQLite keeps it right only while two other numbers
    in the header agree), so the end can't be told."""
    if len(data) < 100:
        return len(data), "short"
    if data[:16] != b"SQLite format 3\x00":
        return 16, "broken"
    size = struct.unpack_from(">H", data, 16)[0]
    size = 65536 if size == 1 else size
    if size < 512 or size & (size - 1):
        return 18, "broken"
    change, pages = struct.unpack_from(">II", data, 24)
    valid = struct.unpack_from(">I", data, 92)[0]
    if not pages or change != valid or size * pages > len(data):
        return len(data), "short"
    return size * pages, "end"


def sqlite_end(data):
    """Where an SQLite database that starts the data ends; None when that can't be told (Step 42)."""
    at, how = sqlite_walk(data)
    return at if how == "end" else None


# How a piece cut out at a signature finds its end (Step 36; a GIF since Step 41, an ELF program and an
# SQLite database since Step 42). Not PDFs: an edited PDF has an %%EOF per save, and a piece cut at the
# first one would lose the later saves.
PIECE_ENDS = {"png": png_end, "jpg": jpeg_end, "zip": zip_piece_end, "gif": stops_where_it_breaks(gif_walk),
              "elf": stops_where_it_breaks(elf_walk), "sqlite": stops_where_it_breaks(sqlite_walk)}
WINDOWS = (1 << 20, 1 << 24, 1 << 28)   # how much is looked through for an end, a step at a time

# Where an archive ends. A compressed stream (gzip, bzip2, xz) has no end marker: only unpacking it
# shows where it ends, so it is unpacked a piece at a time and the output thrown away. These were the
# binwalk check's (Step 27), which uses them to tell what is inside an archive; since Step 37 they
# also cut archive pieces.
PIECE_IN, PIECE_OUT = 65536, 1 << 20   # how a stream is fed in, and let out, while looking for its end
UNPACK_FOR_END = 1 << 30   # how much a piece's stream may unpack while its end is looked for (Step 37: 1 GB)
BROKEN = (zlib.error, OSError, EOFError, lzma.LZMAError)   # what the decompressors raise on damaged data


def _gzip():
    return zlib.decompressobj(16 + zlib.MAX_WBITS)   # one gzip member, its header and trailer checked too


def _unpack(view, make, cap, slowly=None):
    """Unpack the stream at the start of `view` with a new decompressor from `make`, throwing the
    output away, and say where it stopped: (where, why, made, last). `why` is "end" (the stream
    ends at `where`), "short" (the data ran out first), "cap" (more than `cap` bytes came out) or
    "damaged" (the decompressor found damage in what it was fed last, which starts at `last`). From
    `slowly` on, 64 KB are fed a byte at a time, so that damage can be placed to the byte."""
    worker, fed, made, last = make(), 0, 0, 0
    tail = hasattr(worker, "unconsumed_tail")   # zlib hands back what it didn't take in; bzip2 and xz keep it
    while fed < len(view):
        size = PIECE_IN
        if slowly is not None and fed < slowly + PIECE_IN:
            size = min(PIECE_IN, slowly - fed) if fed < slowly else 1
        last, chunk = fed, view[fed:fed + size]
        fed += len(chunk)
        try:
            made += len(worker.decompress(chunk, PIECE_OUT))
            while not worker.eof and made <= cap and (worker.unconsumed_tail if tail else not worker.needs_input):
                made += len(worker.decompress(worker.unconsumed_tail if tail else b"", PIECE_OUT))
        except BROKEN as problem:
            if "incorrect data check" in str(problem):
                fed += 4   # a gzip whose checksum is wrong: the 4 bytes after it, its length, still belong to it
            return min(fed, len(view)), "damaged", made, last
        if worker.eof:
            return fed - len(worker.unused_data), "end", made, last
        if made > cap:
            return fed - (len(worker.unconsumed_tail) if tail else 0), "cap", made, last
    return len(view), "short", made, last


def stream_end(data, cap, make):
    """Where the bzip2 or xz stream at the start of `data` ends (`make` gives the decompressor). None
    if it is damaged, cut short, or unpacks to more than `cap` bytes (then the archives check didn't
    open it either)."""
    where, why, made, _ = _unpack(memoryview(data), make, cap)
    return where if why == "end" and made <= cap else None


def gzip_end(data, cap):
    """The same for a gzip stream."""
    return stream_end(data, cap, _gzip)


def stream_stop(data, make, cap=None):
    """Where a piece holding the stream at the start of `data` stops (Step 37): where the stream ends,
    or else where unpacking stopped (Isaac's choice): just after the byte that showed damage, where
    more than `cap` bytes (UNPACK_FOR_END unless given) had come out, or the end of the data for a
    stream cut short."""
    cap = UNPACK_FOR_END if cap is None else cap
    view = memoryview(data)
    where, why, _, last = _unpack(view, make, cap)
    if why == "damaged":   # again, with what was fed last going in a byte at a time, to find the very byte
        where, _, _, _ = _unpack(view, make, cap, slowly=last)
    return where


def tar_end(data):
    """Where a tar's last member ends (only zeros follow, up to the end of the archive). None if the
    headers can't be followed."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            archive.getmembers()
            return archive.offset
    except (tarfile.TarError, EOFError, OSError, ValueError):
        return None


def tar_stop(data):
    """Where a tar piece stops: after the last member whose header can be read (reading stops at a
    damaged header), or after the first header's block when even that one can't be read."""
    return tar_end(data) or min(512, len(data))


def sevenzip_end(data):
    """Where a 7z archive ends: its first 32 bytes say where its last header starts and how long it is."""
    if len(data) < 32:
        return None
    next_offset, next_size = struct.unpack_from("<QQ", data, 12)
    end = 32 + next_offset + next_size
    return end if end <= len(data) else None


def sevenzip_stop(data):
    """Where a 7z piece stops: where the archive ends, or the end of the data when it is cut short."""
    return sevenzip_end(data) or len(data)


ARCHIVE_ENDS = {   # where an archive ends, or None: binwalk's check, for the types END_FINDERS don't cover
    "gz": gzip_end,
    "bz2": lambda data, cap: stream_end(data, cap, bz2.BZ2Decompressor),
    "xz": lambda data, cap: stream_end(data, cap, lzma.LZMADecompressor),
    "tar": lambda data, cap: tar_end(data),
    "7z": lambda data, cap: sevenzip_end(data),
}
# Where an archive piece stops (Step 37): its end, or where unpacking stopped. Looked for once, in a
# view of the rest of the data (a view copies nothing): unpacking again for each window would cost more.
ARCHIVE_STOPS = {
    "gz": lambda data: stream_stop(data, _gzip),
    "bz2": lambda data: stream_stop(data, bz2.BZ2Decompressor),
    "xz": lambda data: stream_stop(data, lzma.LZMADecompressor),
    "tar": tar_stop,
    "7z": sevenzip_stop,
}


def piece(data, offset, kind):
    """The piece of `data` from `offset` to where the file of this kind that starts there really
    ends. A PNG, JPEG, zip, GIF, ELF or SQLite end is looked for in the first megabyte, then in more, so a small
    picture near the start of a big disk doesn't mean copying the whole rest of the disk; the piece
    runs to the end of the data when no end is found. An archive stops at its end, or where
    unpacking stopped (Step 37). Any other kind runs to the end of the data."""
    finder = PIECE_ENDS.get(kind)
    if finder:
        for window in WINDOWS + (len(data),):
            end = finder(data[offset:offset + window])
            if end:
                return data[offset:offset + end]
            if offset + window >= len(data):
                break
    stop = ARCHIVE_STOPS.get(kind)
    if stop:
        return data[offset:offset + stop(memoryview(data)[offset:])]
    return data[offset:]


class DiskFiles:
    """Where the files the disk image check scans sit in the image itself (Step 36), so the checks
    that cut pieces out (this one and binwalk) can leave them alone: each is scanned already.

    A file on a disk starts at a multiple of 512 bytes (a sector). At each sector of the image, its
    first 32 bytes are looked up among the files' first 32, and a file found that way counts only
    when the whole file matches, byte for byte. A file kept in several fragments, or inside the file
    system's own records (a small NTFS file), isn't found, so what is in it is cut out as before: the
    worst case is the old behaviour, never a missed file. A file whose first 32 bytes are all the
    same (zeros) isn't looked for: those bytes are everywhere on a disk."""

    KEY = 32

    def __init__(self, image, files):
        firsts = {}
        for name, data in files:
            if len(data) >= self.KEY and data[:self.KEY].count(data[0]) != self.KEY:
                firsts.setdefault(data[:self.KEY], []).append((name, data))
        view, spans = memoryview(image), []
        for start in range(0, len(image) - self.KEY + 1, 512) if firsts else ():
            for name, data in firsts.get(image[start:start + self.KEY], ()):
                if view[start:start + len(data)] == data:
                    spans.append((start, start + len(data), name))
        self.spans = sorted(spans)
        self._starts = [start for start, _, _ in self.spans]

    def holding(self, offset):
        """(start, end, name) of a file that holds `offset`, or None."""
        for index in range(bisect.bisect_right(self._starts, offset) - 1, -1, -1):   # the nearest first:
            start, end, name = self.spans[index]   # a tar on the disk can hold another of the files
            if offset < end:
                return start, end, name
        return None


def disk_files(target, context):
    """A DiskFiles for the files the disk image check handed over from this same file, or None when
    it handed over none (it hasn't run, or this isn't a disk image)."""
    files = [(finding.data.name, finding.data.data) for owner, finding in context.found
             if owner is target and finding.check == "disk_image" and finding.kind is Kind.DATA and finding.data]
    return DiskFiles(target.data, files) if files else None


def skipped_names(skipped, unit, at):
    """The files in a note about skipped pieces (Step 36), from [(offset, (start, end, name))]:
    "/photos/cat.png (offset 0x2000)", or "/docs/notes.zip (2 signatures, the first at offset
    0x2c00)" for a file holding several; up to 10 files, then "and N more"."""
    groups = {}
    for offset, (_, _, name) in skipped:
        groups.setdefault(name, []).append(offset)
    first = "the first " + ("" if at == "at" else "at ")   # "offset 0x2c00" or binwalk's "at 0x2c00"
    shown = [f"{name} ({at} 0x{offsets[0]:x})" if len(offsets) == 1
             else f"{name} ({len(offsets)} {unit}s, {first}{at} 0x{offsets[0]:x})"
             for name, offsets in list(groups.items())[:10]]
    return ", ".join(shown) + (f" and {len(groups) - 10:,} more" if len(groups) > 10 else "")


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
    findings, thumbs, thumb_kinds, mpf, skipped = [], [], [], [], []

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
        all_hits = [match for match in signature_hits(target.data)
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
        disk = disk_files(target, context) if hits else None
        if disk:   # signatures in files the disk image check scans itself aren't cut out again (Step 36)
            held = [(match, disk.holding(match.start())) for match in hits]
            skipped = [(match.start(), span) for match, span in held if span]
            hits = [match for match, span in held if not span]
        if skipped:
            whole = len({span for _, span in skipped}) == len(skipped) and all(offset == span[0] for offset, span in skipped)
            are = ("is" if len(skipped) == 1 else "are") + ("" if whole else " in")
            files = "a file" if len(skipped) == 1 else "files"
            findings.append(Finding(Kind.NOTE, f"{_plural(len(skipped), 'file')} inside {are} {files} the disk image check "
                                    f"scans itself, so {'it isn' if len(skipped) == 1 else 'they aren'}'t cut out again: "
                                    f"{skipped_names(skipped, 'signature', 'offset')}", check="hidden_files"))
        most = context.config.get("limits", {}).get("hidden", DEFAULT_MAX_HIDDEN)
        for match in hits[:most]:
            _, extension, inner_description = INSIDE_SIGNATURES[match.lastindex - 1]
            offset = match.start()
            new_name = f"{stem}_0x{offset:x}.{extension}"
            findings.append(Finding(Kind.WARNING, f"{inner_description} found inside", check="hidden_files",
                                    where=f"offset 0x{offset:x}"))
            findings.append(Finding(Kind.DATA, f"the file inside: {new_name}", check="hidden_files",
                                    data=_child(target, new_name, piece(target.data, offset, extension),
                                                f"offset 0x{offset:x}")))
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
        said = ", ".join(filter(None, [" and ".join(parts), f"{len(skipped)} skipped" if skipped else ""]))
        findings.insert(0, step("hidden_files", said + " (see below)" if said else "nothing followed (see below)"))
    return findings


def _plural(count, word):
    return f"{count:,} {word}{'s' if count != 1 else ''}"
