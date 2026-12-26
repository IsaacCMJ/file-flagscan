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
zip piece stops where that file really ends (Step 36), and a gzip, bzip2, xz, tar or 7z piece where
the archive ends, or where unpacking stopped (Step 37).

A piece cut out of a file binwalk already read isn't read again: its bytes were searched as part
of that file, so binwalk would only repeat the same finds. Such pieces (hidden-files' finds, a
JPEG's odd segments, binwalk's own cut-outs) say so with "hidden_files" in their skip_checks.

binwalk runs through the tool adapter (toolkit/tools.py), here or inside WSL, on every file in
every scan (Isaac's choice).

Files read together (Step 45)
-----------------------------
Most of each run is binwalk starting: it loads its modules and their plugins every time, about 0.6
seconds in WSL and 1.5 from Windows, while reading ten small files in one run takes no longer than
reading one. So when binwalk is about to read a file, the files waiting in the same scan that it will
read too (the engine's Context.waiting) share the run, up to TOGETHER_MOST files and TOGETHER_BYTES in
all; each one's part of the answer waits on it (Target.prepared) until its turn comes. Given more than
one file, binwalk adds a few lines naming each (Scan Time, Target File, MD5 Checksum, Signatures), and
nothing else changes: it keeps nothing from one file to the next. Those lines are taken out, which
leaves exactly what a run on that file alone prints. A run that ends badly, writes anything as an
error, or doesn't give one part for each file isn't used: its files run alone, as before, and aren't
tried together again. A file bigger than TOGETHER_BYTES runs alone too.
"""
import os
import re

from .. import tools
from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check, step
from .archives import DEFAULT_UNPACK_MB
from .hidden_files import ARCHIVE_ENDS, ARCHIVES, DEFAULT_MAX_HIDDEN, END_FINDERS, disk_files, piece, skipped_names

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
TOGETHER_MOST = 100                 # the most files one run of binwalk reads (Step 45)
TOGETHER_BYTES = 16 * 1024 * 1024   # and the most bytes in all
SCAN_TIME = re.compile(rb"^Scan Time:", re.MULTILINE)   # where binwalk starts its part for each of several files
TARGET_FILE = re.compile(rb"^Target File:[ \t]*(.*?)[ \t]*$", re.MULTILINE)   # the file that part is for
ALONE = "run alone"   # what waits on a file whose shared run wasn't used: a run of its own


def read_table(output):
    """binwalk's table as [(offset, description)], in the order printed."""
    return [(int(offset), description) for offset, description in ROW.findall(COLOURS.sub("", output))]


def _answer(target, context, seconds):
    """binwalk's answer for this file: its part of a run it shared, if one waits on it, or else a run of its own,
    shared with the files waiting in the scan that binwalk will read too, where they can (Step 45)."""
    ready = target.prepared.pop("binwalk", None)
    if isinstance(ready, tools.Result):
        return ready
    others = [] if ready == ALONE else _sharing(target, context)
    if others:
        files = {"in.bin": target.data}
        files.update((f"{number}.bin", other.data) for number, other in enumerate(others, 1))
        parts = _parts(tools.run("binwalk", list(files), files, seconds), files)
        for number, other in enumerate(others, 1):
            other.prepared["binwalk"] = parts[f"{number}.bin"] if parts else ALONE
        if parts:
            return parts["in.bin"]
    return tools.run("binwalk", ["in.bin"], {"in.bin": target.data}, seconds)


def _sharing(target, context):
    """The files waiting in the scan that can share this file's run of binwalk, oldest first: those binwalk will
    read too with no answer waiting on them, while the run holds at most TOGETHER_MOST files and TOGETHER_BYTES in
    all. Outside a scan, or for a file bigger than that, none."""
    if context.waiting is None or len(target.data) > TOGETHER_BYTES:
        return []
    others, total = [], len(target.data)
    for other in context.waiting():
        if len(others) + 1 >= TOGETHER_MOST:
            break
        if "hidden_files" in other.skip_checks or "binwalk" in other.prepared or total + len(other.data) > TOGETHER_BYTES:
            continue   # a piece binwalk leaves alone (see the check), one with an answer waiting, or too big to fit
        others.append(other)
        total += len(other.data)
    return others


def _parts(result, names):
    """{name: Result} from one run of binwalk on the files `names`: each one's part of the answer, as a run on that
    file alone prints it. None when the run can't stand for a run on each: it didn't end well, wrote anything as an
    error, or its answer isn't one part for each file."""
    if (not result.ran or result.timed_out or result.code != 0
            or result.output != result.stdout.decode("utf-8", "replace")):   # anything in its error output
        return None
    answer = result.stdout
    starts = [match.start() for match in SCAN_TIME.finditer(answer)]
    if len(starts) != len(names) or answer[:starts[0]].strip():
        return None
    parts = {}
    for start, end in zip(starts, starts[1:] + [len(answer) + 1]):
        # a part: the lines naming the file, a blank line, then the table as a run on that file alone prints it,
        # which starts with a line break; the line break before the next part's "Scan Time" is that part's
        named, gap, table = answer[start:end - 1].partition(b"\n\n")
        file_name = TARGET_FILE.search(named)
        name = file_name.group(1).rsplit(b"/", 1)[-1].decode("utf-8", "replace") if file_name else None
        if not gap or name not in names or name in parts:
            return None
        alone = b"\n" + table
        parts[name] = tools.Result("binwalk", ran=True, code=0, output=alone.decode("utf-8", "replace"),
                                   where=result.where, stdout=alone)
    return parts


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


def _extent(data, start, type_key, cap):
    """Where a known file of this type that starts at `start` really ends; the end of the data
    when that can't be worked out. An archive's end is worked out in a view of the data, which
    copies nothing (ARCHIVE_ENDS, in hidden_files.py since Step 37)."""
    if type_key in END_FINDERS:
        end = END_FINDERS[type_key](data[start:])
    elif type_key in ARCHIVE_ENDS:
        end = ARCHIVE_ENDS[type_key](memoryview(data)[start:], cap)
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
    result = _answer(target, context, seconds)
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
