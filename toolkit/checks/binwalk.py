"""Check: files inside files that the hidden-files check doesn't know, found by binwalk (Step 27).

What binwalk is
---------------
Every file format starts with a signature (a PNG with 89 50 4E 47, a bzip2 stream with "BZh").
The hidden-files check (Step 16) looks for 10 of them in the middle of a file. binwalk knows
hundreds: filesystems, firmware, bzip2, xz and LZMA streams, tar, keys and certificates. It
reads the file and prints a table: where each signature was found, and what it is.

"Both run; the tool fills the gaps" (Isaac's choice)
----------------------------------------------------
binwalk also reports plenty that isn't news. Each find is checked against what the scan already
knows about this file, and left out when it is:
  * the file itself, at offset 0, when flagscan already knows its type;
  * at an offset where the hidden-files check already found something (a file inside, data after
    the end, a thumbnail);
  * a known part of a known file: a PNG's own compressed pixels and its EXIF, a JPEG's EXIF, a
    PDF's compressed pages, a zip's own member headers and end record, a disk image's partitions
    and file systems (Step 28: the disk check reads them, and the files in them, through Sleuth
    Kit; cut out, a partition would be read twice). A known file is this file,
    or one hidden-files found inside it, up to where that file really ends. Inside an archive
    flagscan opens (zip, gzip, bzip2, xz, tar), every find is left to the archives check, which
    opens what's inside: binwalk would only see the members again, or chance matches in the
    compressed data. So are finds inside a 7z or RAR archive: flagscan doesn't open those, but
    their insides are compressed, so binwalk can only match by chance there. Where an archive
    ends is worked out (by unpacking a gzip, bzip2 or xz stream, by reading a tar's or a 7z's
    headers), so a file stuck on after the end is still found; a RAR counts to the end of the file;
  * not a file at all: a copyright line, a Unix path, a table of constants a program carries, or
    text that only describes text (an HTML page, an XML document, a script's first line), which
    the strings check and the text checks already read;
  * in a program (ELF, Windows .exe), anything flagscan can't open: machine code matches binwalk's
    short firmware signatures by chance (one ordinary Linux program gave over a dozen made-up
    "ESP32 firmware images").
  * on a disk image, inside a file the disk image check scans itself (Step 36): one note names
    those files, as hidden files does (see DiskFiles in hidden_files.py).
Every other find gets a note, and what flagscan can open itself (a bzip2 stream, a tar, a picture)
is also cut out from where it starts to the end of the file and scanned as its own block (Isaac's
choice "note + scan what it opens"), at most 20 per file ('hidden' under [limits]). A PNG, JPEG or
zip piece stops where that file really ends (Step 36).

A piece cut out of a file binwalk already read isn't read again: its bytes were searched as part
of that file, so binwalk would only repeat the same finds. Such pieces (hidden-files' finds, a
JPEG's odd segments, binwalk's own cut-outs) say so with "hidden_files" in their skip_checks.

binwalk runs through the tool adapter (toolkit/tools.py), here or inside WSL, on every file in
every scan (Isaac's choice): about 1.5 seconds each from Windows, 1.1 seconds in WSL.
"""
import bz2
import io
import lzma
import os
import re
import struct
import tarfile
import zlib

from .. import tools
from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check, step
from .archives import DEFAULT_UNPACK_MB
from .hidden_files import ARCHIVES, DEFAULT_MAX_HIDDEN, END_FINDERS, disk_files, piece, skipped_names

ROW = re.compile(r"^(\d+)\s+0x[0-9A-Fa-f]+\s+(\S.*?)\s*$", re.MULTILINE)   # DECIMAL  HEXADECIMAL  DESCRIPTION
HEADER = "DESCRIPTION"   # binwalk prints its table's header even when it finds nothing (an empty file too)
COLOURS = re.compile(r"\x1b\[[0-9;]*m")   # terminal colour codes, in case a binwalk version prints them
OFFSET = re.compile(r"^offset 0x([0-9a-f]+)$")                            # how hidden-files says where
# A known file's own parts, by its type: what binwalk reports inside every such file.
OWN_PARTS = {
    "png": re.compile(r"(Zlib compressed data|TIFF image data)"),   # its compressed pixels and text; its EXIF
    "jpg": re.compile(r"TIFF image data"),                          # its EXIF
    "pdf": re.compile(r"Zlib compressed data"),                     # its compressed pages, fonts and pictures
    "zip": re.compile(r"(Zip archive data|End of Zip archive)"),    # its own members' headers and end record
    # a disk image's partitions and file systems, which the disk_image check reads (Step 28)
    "disk": re.compile(r".*(filesystem|file system|boot (record|sector)|partition)", re.IGNORECASE),
}
# Signatures that mark text or a table of numbers, never the start of a file flagscan could open.
NOT_FILES = re.compile(r"(Copyright string|Unix path|Neighborly text|HTML document (header|footer)|XML document|"
                       r"Executable script)|(hash constants|index table|polynomial table|S-Box)", re.IGNORECASE)
PROGRAMS = {"elf", "exe"}
UNOPENED = ("unknown", "text")   # identify() names these when it doesn't know the bytes as a file
WINDOW = 65536   # enough of a file's first bytes for identify() to name its type by its signature
# The advice in flagscan.toml that this check carries out: "binwalk <file>", but not "binwalk -e",
# which saves what it finds to disk (see ALREADY_DONE_BY in advisor.py).
RUN_IT = re.compile(r":\s*binwalk\s+(?!-e\b)")
PIECE_IN, PIECE_OUT = 65536, 1 << 20   # how a stream is fed in, and let out, while looking for its end


def read_table(output):
    """binwalk's table as [(offset, description)], in the order printed."""
    return [(int(offset), description) for offset, description in ROW.findall(COLOURS.sub("", output))]


def _kind_at(data, offset):
    """What flagscan calls the file that starts at `offset`, judged by its first bytes (copying the
    whole rest of a big file for every find would be slow)."""
    return identify(data[offset:offset + WINDOW])[0]


def _found_by_hidden_files(target, context):
    """The offsets where the hidden-files check reported something in this same file."""
    offsets = set()
    for owner, finding in context.found:
        match = OFFSET.match(finding.where) if owner is target and finding.check == "hidden_files" else None
        if match:
            offsets.add(int(match.group(1), 16))
    return offsets


def gzip_end(data, cap):
    """Where the gzip stream at the start of `data` ends. It is unpacked a piece at a time and the
    output thrown away: only the end is wanted. None if it is damaged, cut short, or unpacks to
    more than `cap` bytes (then the archives check didn't open it either)."""
    worker, view, fed, made = zlib.decompressobj(16 + zlib.MAX_WBITS), memoryview(data), 0, 0
    try:
        while fed < len(data) and not worker.eof and made <= cap:
            piece = view[fed:fed + PIECE_IN]
            fed += len(piece)
            made += len(worker.decompress(piece, PIECE_OUT))
            while worker.unconsumed_tail and not worker.eof and made <= cap:
                made += len(worker.decompress(worker.unconsumed_tail, PIECE_OUT))
    except zlib.error:
        return None
    return fed - len(worker.unused_data) if worker.eof and made <= cap else None


def stream_end(data, cap, make):
    """The same for a bzip2 or xz stream (`make` gives the decompressor)."""
    worker, view, fed, made = make(), memoryview(data), 0, 0
    try:
        while not worker.eof and made <= cap:
            if worker.needs_input:
                if fed >= len(data):
                    return None   # cut short
                piece = view[fed:fed + PIECE_IN]
                fed += len(piece)
            else:
                piece = b""   # more output is waiting for the input already given
            made += len(worker.decompress(piece, PIECE_OUT))
    except (OSError, EOFError, lzma.LZMAError):
        return None
    return fed - len(worker.unused_data) if worker.eof and made <= cap else None


def tar_end(data):
    """Where a tar's last member ends (only zeros follow, up to the end of the archive). None if the
    headers can't be followed."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            archive.getmembers()
            return archive.offset
    except (tarfile.TarError, EOFError, OSError, ValueError):
        return None


def sevenzip_end(data):
    """Where a 7z archive ends: its first 32 bytes say where its last header starts and how long it is."""
    if len(data) < 32:
        return None
    next_offset, next_size = struct.unpack_from("<QQ", data, 12)
    end = 32 + next_offset + next_size
    return end if end <= len(data) else None


ARCHIVE_ENDS = {   # where an archive ends, for the types hidden-files' END_FINDERS don't cover
    "gz": gzip_end,
    "bz2": lambda data, cap: stream_end(data, cap, bz2.BZ2Decompressor),
    "xz": lambda data, cap: stream_end(data, cap, lzma.LZMADecompressor),
    "tar": lambda data, cap: tar_end(data),
    "7z": lambda data, cap: sevenzip_end(data),
}


def _extent(data, start, type_key, cap):
    """Where a known file of this type that starts at `start` really ends; the end of the data
    when that can't be worked out."""
    if type_key in END_FINDERS:
        end = END_FINDERS[type_key](data[start:])
    elif type_key in ARCHIVE_ENDS:
        end = ARCHIVE_ENDS[type_key](data[start:], cap)
    else:
        end = None
    return start + end if end else len(data)


def _known_files(target, type_key, offsets):
    """The files the scan already knows are in this one, as [(start, type)]: this file, and each
    one the hidden-files check found inside it that flagscan recognises."""
    known = [(0, type_key)] if type_key not in UNOPENED else []
    for offset in sorted(offsets):
        inner = _kind_at(target.data, offset)
        if inner not in UNOPENED:
            known.append((offset, inner))
    return known


def _already_known(offset, description, known, end_of):
    """Whether a find is a known part of a known file: anything inside an archive, or one of the
    parts binwalk always reports inside a file of that type. `end_of(start, type)` says where a
    known file ends: it is only asked when the answer matters, because for an archive it can mean
    unpacking it."""
    for start, kind in known:
        own = OWN_PARTS.get(kind)
        if offset < start or not (kind in ARCHIVES or (own and own.match(description))):
            continue
        if offset < end_of(start, kind):
            return True
    return False


def _own_advice(target, context, type_key):
    """When binwalk can't run, the advice to run it by hand stays, given as this check's own: the
    advisor drops the general line once this check has run (see ALREADY_DONE_BY in advisor.py)."""
    lines = context.config.get("next_actions", {}).get(type_key, [])
    return [Finding(Kind.NEXT, line.replace("{file}", target.name), check="binwalk")
            for line in lines if RUN_IT.search(line)]


@check("binwalk", about="Files inside files that the hidden-files check doesn't know (bzip2, xz, tar, filesystems...), "
       "found by binwalk", needs=("binwalk",), title="Binwalk")
def binwalk(target, context):
    if "hidden_files" in target.skip_checks:   # a piece cut out of a file whose bytes were all searched
        return [step("binwalk", "skipped: already done on the file this came from")]
    type_key, _ = identify(target.data)
    seconds = tools.seconds_from(context)
    result = tools.run("binwalk", ["in.bin"], {"in.bin": target.data}, seconds)
    if not result.ran:
        return ([step("binwalk", "skipped: binwalk isn't installed"), tools.skipped("binwalk", "binwalk")]
                + _own_advice(target, context, type_key))
    if result.timed_out:
        return [step("binwalk", f"stopped after {seconds} seconds (see below)"), tools.stopped("binwalk", "binwalk", seconds)]
    if result.code is None:   # it couldn't be started at all
        return [step("binwalk", "skipped: binwalk couldn't be started (see below)"),
                Finding(Kind.WARNING, f"binwalk couldn't be started: {result.output}", check="binwalk")]
    table = read_table(result.output)
    lines = [line.strip() for line in result.output.splitlines() if line.strip()]
    said = lines[-1][:200] if lines else "no reason given"
    if result.code != 0 and not table:
        return [step("binwalk", "couldn't read the file (see below)"),
                Finding(Kind.NOTE, f"binwalk couldn't read the file: {said}", check="binwalk")]
    if not table and HEADER not in result.output:   # not the table binwalk 2 prints: never "nothing found"
        return [step("binwalk", "couldn't read its answer (see below)"),
                Finding(Kind.WARNING, f"binwalk gave an answer flagscan can't read (a different version of binwalk?): "
                        f"{said}", check="binwalk")]
    if not table:
        return [step("binwalk", "nothing found")]

    offsets = _found_by_hidden_files(target, context)
    known = _known_files(target, type_key, offsets)
    cap = int(context.config.get("limits", {}).get("unpack_mb", DEFAULT_UNPACK_MB) * 1024 * 1024)
    ends = {}

    def end_of(start, kind):
        if start not in ends:
            ends[start] = _extent(target.data, start, kind, cap)
        return ends[start]

    new, skipped, disk = [], [], None
    for offset, description in table:
        if offset in offsets or (offset == 0 and type_key not in UNOPENED):
            continue   # hidden-files found it already, or it is this file itself
        if NOT_FILES.search(description) or _already_known(offset, description, known, end_of):
            continue
        if disk is None:   # found when first needed: on a big disk image, finding its files takes a moment
            disk = disk_files(target, context) or False
        span = disk.holding(offset) if disk else None
        if span:   # in a file the disk image check scans itself (Step 36)
            skipped.append((offset, span))
            continue
        kind = _kind_at(target.data, offset)
        if type_key in PROGRAMS and kind in UNOPENED:
            continue   # in machine code, a signature flagscan can't follow is most likely chance
        new.append((offset, description, kind))
    left = ([] if not skipped else
            [Finding(Kind.NOTE, f"binwalk: {len(skipped)} find{' is' if len(skipped) == 1 else 's are'} in "
                     f"{'a file' if len(skipped) == 1 else 'files'} the disk image check scans itself, so "
                     f"{'it isn' if len(skipped) == 1 else 'they aren'}'t cut out again: "
                     f"{skipped_names(skipped, 'find', 'at')}", check="binwalk")])
    also = f", {len(skipped)} skipped" if skipped else ""
    if not new:
        return [step("binwalk", ("nothing new in its only find" if len(table) == 1
                                 else f"nothing new in its {len(table)} finds") + also + (" (see below)" if also else ""))] + left

    most = context.config.get("limits", {}).get("hidden", DEFAULT_MAX_HIDDEN)
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    findings = [step("binwalk", f"{len(new)} find{'s' if len(new) != 1 else ''} hidden files didn't make{also} (see below)")]
    findings += left
    cut = set()
    for offset, description, kind in new[:most]:
        findings.append(Finding(Kind.NOTE, f"binwalk: {description} (at 0x{offset:x})", check="binwalk"))
        if kind not in UNOPENED and offset > 0 and offset not in cut:   # two signatures at one offset: one piece
            cut.add(offset)
            new_name = f"{stem}_binwalk_0x{offset:x}.{kind}"
            findings.append(Finding(Kind.DATA, f"cut out: {new_name}", check="binwalk",
                                    data=Target(name=new_name, data=piece(target.data, offset, kind),
                                                origin=f"{target.name}, binwalk at offset 0x{offset:x}",
                                                skip_checks=("hidden_files", "binwalk"))))
    if len(new) > most:
        findings.append(Finding(Kind.NOTE, f"{len(new) - most} more binwalk finds were not shown or followed "
                                f"(the limit is {most}: 'hidden' under [limits] in flagscan.toml)", check="binwalk"))
    return findings
